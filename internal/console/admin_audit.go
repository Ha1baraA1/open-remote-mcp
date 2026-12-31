package console

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

func loadUsers[T any](ctx context.Context, db *store.Store, rows []T, owner func(T) string) (map[string]store.User, error) {
	ids := mapRows(rows, owner)
	slices.Sort(ids)
	return db.UsersByIDs(ctx, slices.Compact(ids))
}

func loadClientNames[T any](ctx context.Context, db *store.Store, rows []T, client func(T) string) (map[string]string, error) {
	names := make(map[string]string, len(rows))
	if len(rows) == 0 {
		return names, nil
	}
	var oauthIDs, tokenIDs []string
	for _, row := range rows {
		id := client(row)
		if id == "" {
			continue
		}
		if tokenID, ok := strings.CutPrefix(id, store.PATClientPrefix); ok {
			if tokenID != "" {
				tokenIDs = append(tokenIDs, tokenID)
			}
		} else {
			oauthIDs = append(oauthIDs, id)
		}
	}
	slices.Sort(oauthIDs)
	oauthIDs = slices.Compact(oauthIDs)
	slices.Sort(tokenIDs)
	tokenIDs = slices.Compact(tokenIDs)
	if len(oauthIDs) > 0 {
		found, err := db.ClientNamesByIDs(ctx, oauthIDs)
		if err != nil {
			return nil, err
		}
		for id, name := range found {
			names[id] = name
		}
	}
	if len(tokenIDs) > 0 {
		found, err := db.AccessTokenNamesByIDs(ctx, tokenIDs)
		if err != nil {
			return nil, err
		}
		for tokenID, name := range found {
			names[store.PATClientPrefix+tokenID] = name
		}
	}
	return names, nil
}

// Audit responses deliberately use explicit metadata-only rows. In particular,
// no device credentials, agent configuration, job arguments, output or token
// restrictions are marshalled into a cross-account response.
type auditDeviceRow struct {
	ID               string                 `json:"id"`
	OwnerUserID      string                 `json:"ownerUserId"`
	OwnerDisplayName string                 `json:"ownerDisplayName"`
	Enabled          bool                   `json:"enabled"`
	Platform         string                 `json:"platform,omitempty"`
	Online           bool                   `json:"online"`
	ConnectedAt      *time.Time             `json:"connectedAt,omitempty"`
	OfflineSince     *time.Time             `json:"offlineSince"`
	UpdateStatus     *auditDeviceUpdate     `json:"updateStatus,omitempty"`
	InstanceConflict *auditInstanceConflict `json:"instanceConflict,omitempty"`
	LastSeenAt       *time.Time             `json:"lastSeenAt,omitempty"`
	CreatedAt        time.Time              `json:"createdAt,omitempty"`
	UpdatedAt        time.Time              `json:"updatedAt,omitempty"`
}

type auditDeviceUpdate struct {
	TargetVersion string                `json:"targetVersion"`
	Phase         tunnelhub.UpdatePhase `json:"phase"`
	LastAbort     *auditUpdateAbort     `json:"lastAbort,omitempty"`
}

type auditUpdateAbort struct {
	Version string    `json:"version"`
	Stage   string    `json:"stage"`
	Reason  string    `json:"reason"`
	At      time.Time `json:"at"`
}

type auditInstanceConflict struct {
	ReplacedAt time.Time `json:"replacedAt"`
}

func (s *Server) auditDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.db.Devices(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return
	}
	rows := make([]auditDeviceRow, 0, len(devices))
	live := s.devices.LiveSnapshot()
	for _, d := range devices {
		row := auditDeviceRow{ID: d.ID, OwnerUserID: d.OwnerUserID, Enabled: d.Enabled,
			LastSeenAt: d.LastSeenAt, OfflineSince: d.LastSeenAt, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
		if d.Agent != nil {
			row.Platform = d.Agent.OS
		}
		if d.AgentUpdate != nil {
			row.UpdateStatus = &auditDeviceUpdate{TargetVersion: d.AgentUpdate.Version, Phase: tunnelhub.UpdateIdle}
		}
		state := ownedDeviceLive(d, live[d.ID])
		if d.Enabled && state.Online {
			row.Online, row.ConnectedAt, row.OfflineSince = true, state.ConnectedAt, nil
			row.Platform = state.Platform
			if state.Update != nil {
				row.UpdateStatus = &auditDeviceUpdate{TargetVersion: state.Update.TargetVersion, Phase: state.Update.Phase}
				if a := state.Update.LastAbort; a != nil {
					row.UpdateStatus.LastAbort = &auditUpdateAbort{Version: a.Version, Stage: a.Stage, Reason: a.Reason, At: a.At}
				}
			}
		} else if d.LastSeenAt != nil && state.OfflineSince != nil {
			row.OfflineSince = state.OfflineSince
		}
		if state.InstanceConflict != nil {
			row.InstanceConflict = &auditInstanceConflict{ReplacedAt: state.InstanceConflict.ReplacedAt}
		}
		rows = append(rows, row)
	}
	users, err := loadUsers(r.Context(), s.db, rows, func(row auditDeviceRow) string { return row.OwnerUserID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return
	}
	for i := range rows {
		rows[i].OwnerDisplayName = users[rows[i].OwnerUserID].DisplayName
	}
	s.audit(r, "audit.devices", "ok")
	writeJSON(w, http.StatusOK, map[string][]auditDeviceRow{"devices": rows})
}

func (s *Server) auditJobs(w http.ResponseWriter, r *http.Request) {
	s.executionRecords(w, r, true)
}

type auditApprovalRow struct {
	ID               string    `json:"id"`
	OwnerUserID      string    `json:"ownerUserId"`
	OwnerDisplayName string    `json:"ownerDisplayName"`
	Mode             string    `json:"mode"`
	DeviceID         string    `json:"deviceId"`
	ToolName         string    `json:"toolName"`
	ClientID         string    `json:"clientId"`
	ClientName       string    `json:"clientName"`
	OnTimeout        string    `json:"onTimeout"`
	ExpiresAt        time.Time `json:"expiresAt"`
}

func approvalMetadata(p toolpolicy.ApprovalItem, displayName, clientName string) auditApprovalRow {
	return auditApprovalRow{ID: p.ID, OwnerUserID: p.OwnerUserID, OwnerDisplayName: displayName,
		Mode: p.Mode, DeviceID: p.DeviceID, ToolName: p.ToolName, ClientID: p.ClientID,
		ClientName: cmp.Or(clientName, p.ClientID), OnTimeout: p.OnTimeout, ExpiresAt: p.ExpiresAt}
}

func (s *Server) auditApprovals(w http.ResponseWriter, r *http.Request) {
	pending, err := s.approvals.ListAudit(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	users, err := loadUsers(r.Context(), s.db, pending, func(p toolpolicy.ApprovalItem) string { return p.OwnerUserID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	clients, err := loadClientNames(r.Context(), s.db, pending, func(p toolpolicy.ApprovalItem) string { return p.ClientID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	rows := mapRows(pending, func(p toolpolicy.ApprovalItem) auditApprovalRow {
		return approvalMetadata(p, users[p.OwnerUserID].DisplayName, clients[p.ClientID])
	})
	s.audit(r, "audit.approvals", "ok")
	writeJSON(w, http.StatusOK, map[string][]auditApprovalRow{"approvals": rows})
}

type auditTokenRow struct {
	ID               string     `json:"id"`
	OwnerUserID      string     `json:"ownerUserId"`
	OwnerDisplayName string     `json:"ownerDisplayName"`
	Name             string     `json:"name"`
	GrantID          string     `json:"grantId"`
	CreatedAt        time.Time  `json:"createdAt"`
	ExpiresAt        *time.Time `json:"expiresAt,omitempty"`
	LastUsedAt       *time.Time `json:"lastUsedAt,omitempty"`
}

func tokenMetadata(t store.AccessToken, displayName string) auditTokenRow {
	return auditTokenRow{ID: t.ID, OwnerUserID: t.OwnerUserID, OwnerDisplayName: displayName,
		Name: t.Name, GrantID: t.GrantID, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt}
}

func (s *Server) auditTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.db.AccessTokens(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	users, err := loadUsers(r.Context(), s.db, tokens, func(t store.AccessToken) string { return t.OwnerUserID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	rows := make([]auditTokenRow, 0, len(tokens))
	now := s.now()
	for _, t := range tokens {
		if t.ExpiresAt == nil || t.ExpiresAt.After(now) {
			rows = append(rows, tokenMetadata(t, users[t.OwnerUserID].DisplayName))
		}
	}
	s.audit(r, "audit.tokens", "ok")
	writeJSON(w, http.StatusOK, map[string][]auditTokenRow{"tokens": rows})
}

type auditGrantRow struct {
	grantMetadata
	ClientID   string `json:"clientId"`
	ClientName string `json:"clientName"`
}

type grantMetadata struct {
	ID                string    `json:"id"`
	OwnerUserID       string    `json:"ownerUserId"`
	OwnerDisplayName  string    `json:"ownerDisplayName"`
	IssuedAt          time.Time `json:"issuedAt"`
	LastUsedAt        time.Time `json:"lastUsedAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
	AbsoluteExpiresAt time.Time `json:"absoluteExpiresAt"`
	Refreshable       bool      `json:"refreshable"`
}

func grantMetadataFor(g store.Authorization) grantMetadata {
	return grantMetadata{ID: g.ID, OwnerUserID: g.UserID, OwnerDisplayName: g.DisplayName,
		IssuedAt: g.IssuedAt, LastUsedAt: g.LastUsedAt, ExpiresAt: g.ExpiresAt,
		AbsoluteExpiresAt: g.AbsoluteExpiresAt, Refreshable: g.Refreshable}
}

func (s *Server) auditGrants(w http.ResponseWriter, r *http.Request) {
	grants, err := s.db.Grants(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "grants_unavailable")
		return
	}
	rows := mapRows(grants, func(g store.Authorization) auditGrantRow {
		return auditGrantRow{grantMetadata: grantMetadataFor(g), ClientID: g.Client.ID, ClientName: g.Client.Name}
	})
	s.audit(r, "audit.grants", "ok")
	writeJSON(w, http.StatusOK, map[string][]auditGrantRow{"grants": rows})
}
