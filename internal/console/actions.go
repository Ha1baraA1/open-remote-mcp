package console

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
)

type approvalRow struct {
	auditApprovalRow
	ReasonCode         string               `json:"reasonCode"`
	Arguments          string               `json:"arguments"`
	ArgumentsTruncated bool                 `json:"argumentsTruncated,omitempty"`
	ArgumentsBytes     int64                `json:"argumentsBytes,omitempty"`
	Scope              device.ApprovalScope `json:"scope,omitzero"`
	CredentialBound    bool                 `json:"credentialBound,omitempty"`
}

func (s *Server) approvalsData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	items, err := s.approvals.ListForUser(r.Context(), info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	clients, err := loadClientNames(r.Context(), s.db, items, func(p toolpolicy.ApprovalItem) string { return p.ClientID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	rows := make([]approvalRow, 0, len(items))
	for _, item := range items {
		rows = append(rows, approvalRow{
			auditApprovalRow: approvalMetadata(item, info.user, clients[item.ClientID]),
			ReasonCode:       item.ReasonCode,
			Arguments:        string(item.Args), ArgumentsTruncated: item.ArgsTruncated, ArgumentsBytes: item.ArgsBytes, Scope: item.Scope,
			CredentialBound: item.CredentialBound,
		})
	}
	writeJSON(w, http.StatusOK, map[string][]approvalRow{"approvals": rows})
}

func (s *Server) approvalHistory(w http.ResponseWriter, r *http.Request) {
	query, ok := queryValues(r, "limit", "cursor", "id", "q")
	if !ok {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	limit := 100
	if raw := query.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		limit = n
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	items, cursor, err := s.db.ApprovalHistory(r.Context(), info.userID, store.ApprovalHistoryFilter{
		Limit: limit, Cursor: query.Get("cursor"), ID: query.Get("id"), Query: query.Get("q"),
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalid) {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		} else {
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Items      []store.ApprovalHistoryEntry `json:"items"`
		NextCursor string                       `json:"nextCursor,omitempty"`
	}{items, cursor})
}

func (s *Server) resolveApproval(w http.ResponseWriter, r *http.Request) {
	decision, ok := readField[string](w, r, "decision")
	if !ok {
		return
	}
	if decision != "approve" && decision != "deny" {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	id := r.PathValue("id")
	item, err := s.approvals.ResolveForActor(r.Context(), s.db.CheckActor, actor, id, decision == "approve")
	if err != nil {
		if s.writeActorError(w, r, err) {
			return
		}
		switch {
		case errors.Is(err, store.ErrNotFound), errors.Is(err, jobs.ErrNotFound), errors.Is(err, jobs.ErrDenied):
			s.auditError(w, r, "approval.resolve", "denied", http.StatusNotFound, "approval_unavailable", "owner_user_id", actor.UserID)
		case errors.Is(err, store.ErrInvalid):
			writeError(w, r, http.StatusForbidden, codeForbidden)
		default:
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	attrs := []any{"owner_user_id", item.OwnerUserID, "request_id", item.RequestID, "grant_id", item.GrantID,
		"client_id", item.ClientID, "device_id", item.DeviceID, "tool_name", item.ToolName, "approval_source", "human"}
	if item.Mode == "async" {
		attrs = append(attrs, "job_id", item.ID)
	}
	s.audit(r, "approval."+decision, "ok", attrs...)
	notice := "approval_approved"
	if decision == "deny" {
		notice = "approval_denied"
	}
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: notice})
}

type grantRow struct {
	grantMetadata
	Email         string             `json:"email"`
	DeviceScope   device.DeviceScope `json:"deviceScope"`
	ScopeRevision string             `json:"scopeRevision"`
	Client        grantClientRow     `json:"client"`
}

type grantClientRow struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Static       bool     `json:"static"`
	AuthMethod   string   `json:"authMethod"`
	RedirectURIs []string `json:"redirectUris"`
	GrantTypes   []string `json:"grantTypes"`
}

func (s *Server) grantsData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	grants, err := s.db.GrantsOwned(r.Context(), info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "grants_unavailable")
		return
	}
	devices, err := s.scopeDevices(r.Context(), info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "grants_unavailable")
		return
	}
	rows := make([]grantRow, 0, len(grants))
	for _, grant := range grants {
		client := grant.Client
		rows = append(rows, grantRow{
			grantMetadata: grantMetadataFor(grant),
			Email:         grant.Email,
			DeviceScope:   grant.DeviceScope,
			ScopeRevision: device.GrantScopeRevision(grant.ID, grant.DeviceScope),
			Client: grantClientRow{
				ID: client.ID, Name: client.Name, Static: client.Static, AuthMethod: client.AuthMethod,
				RedirectURIs: client.RedirectURIs, GrantTypes: client.GrantTypes,
			},
		})
	}
	writeJSON(w, http.StatusOK, struct {
		MCPURL  string           `json:"mcpUrl"`
		Grants  []grantRow       `json:"grants"`
		Devices []scopeDeviceRow `json:"devices"`
	}{s.mcpURL(), rows, devices})
}

func (s *Server) updateGrantDeviceScope(w http.ResponseWriter, r *http.Request) {
	const action = "grant.scope"
	scope, expectedRev, ok := readDeviceScope(w, r)
	if !ok {
		s.audit(r, action, "error")
		return
	}
	id := r.PathValue("id")
	if id == "" || len(id) > 128 {
		s.auditError(w, r, action, "denied", http.StatusNotFound, codeNotFound)
		return
	}
	actor := s.actor(r)
	nextRev, changed, narrowed, err := s.db.SetOAuthGrantDeviceScopeForActor(r.Context(), id, expectedRev, scope, actor)
	if err != nil {
		if s.writeActorError(w, r, err) {
			return
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.auditError(w, r, action, "denied", http.StatusNotFound, codeNotFound)
		case errors.Is(err, store.ErrConflict):
			s.auditError(w, r, action, "denied", http.StatusConflict, "device_scope_conflict", "owner_user_id", actor.UserID, "grant_id", id)
		case errors.Is(err, store.ErrInvalid):
			s.auditError(w, r, action, "error", http.StatusBadRequest, codeInvalidRequest)
		default:
			s.auditError(w, r, action, "error", http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	var warnings []string
	if narrowed {
		s.queue.CancelGrantDevices(id, scope.Allows)
		warnings = s.invalidateGrantDeviceJobs(r, actor.UserID, id, scope.Allows)
	}
	if changed {
		s.events.GrantScopeUpdated(actor.UserID, id)
	}
	s.audit(r, action, "ok", "owner_user_id", actor.UserID, "grant_id", id)
	writeJSON(w, http.StatusOK, scopeActionResult{OK: true, NoticeCode: "grant_scope_updated", ScopeRevision: nextRev, Warnings: warnings})
}

func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor := s.actor(r)
	if err := s.db.RevokeOAuthGrantForActor(r.Context(), id, actor); err != nil {
		if !s.writeActorError(w, r, err) {
			if errors.Is(err, store.ErrInvalid) {
				s.auditError(w, r, "grant.revoke", "denied", http.StatusNotFound, codeNotFound)
			} else {
				s.auditError(w, r, "grant.revoke", "error", http.StatusServiceUnavailable, codeActionUnconfirmed)
			}
		}
		return
	}
	s.queue.CancelGrant(id)
	s.events.GrantRevoked(actor.UserID, id, "console_revoke")
	warnings := s.invalidateGrantJobs(r, actor.UserID, id)
	s.audit(r, "grant.revoke", "ok", "owner_user_id", actor.UserID, "grant_id", id)
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "grant_revoked", Warnings: warnings})
}

func (s *Server) maintenanceData(w http.ResponseWriter, r *http.Request) {
	paused, err := s.db.Paused(r.Context())
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "maintenance_unavailable")
		return
	}
	data := struct {
		InstanceHost   string `json:"instanceHost"`
		Paused         bool   `json:"paused"`
		DebugAvailable bool   `json:"debugAvailable"`
		debugLogView
	}{InstanceHost: s.instanceHost, Paused: paused, DebugAvailable: s.cfg.DebugLogs != nil, debugLogView: s.debugLogSnapshot()}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) setMaintenancePaused(w http.ResponseWriter, r *http.Request) {
	paused, ok := readField[bool](w, r, "paused")
	if !ok {
		return
	}
	var warnings []string
	notice, action := "resumed", "maintenance.resume"
	if paused {
		notice, action = "paused", "maintenance.pause"
	}
	snapshots, err := s.db.SetPausedForActorWithJobs(r.Context(), paused, s.actor(r), s.queue.CancelAll)
	if !s.maintenanceWriteOK(w, r, action, err) {
		return
	}
	if paused {
		warnings = s.invalidateJobSnapshots(r, "", snapshots)
	}
	s.events.ResyncAll()
	s.audit(r, action, "ok")
	writeJSON(w, http.StatusOK, struct {
		Paused     bool     `json:"paused"`
		NoticeCode string   `json:"noticeCode"`
		Warnings   []string `json:"warnings,omitempty"`
	}{paused, notice, warnings})
}

func (s *Server) setMaintenanceLogLevel(w http.ResponseWriter, r *http.Request) {
	const action = "maintenance.log_level"
	requested, ok := readField[string](w, r, "level")
	if !ok {
		return
	}
	var level slog.Level
	switch requested {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	default:
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if !s.maintenanceWriteOK(w, r, action, s.db.CheckActor(r.Context(), s.actor(r))) {
		return
	}
	if s.cfg.DebugLogs == nil {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return
	}
	state := s.setDebugLogLevel(level)
	s.events.ResyncAll()
	s.audit(r, action, "ok", "log_level", level.String())
	writeJSON(w, http.StatusOK, struct {
		debugLogView
		NoticeCode string `json:"noticeCode"`
	}{state, "log_" + requested})
}

func (s *Server) revokeAll(w http.ResponseWriter, r *http.Request) {
	const action = "maintenance.revoke_all"
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	impact, err := s.db.RevokeAllForActor(r.Context(), s.actor(r))
	if !s.maintenanceWriteOK(w, r, action, err) {
		return
	}
	warnings := s.invalidateTokens(r, impact)
	s.events.ResyncAll()
	s.audit(r, action, "ok", "scope", "instance")
	writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "revoke_all", Warnings: warnings})
}

func (s *Server) maintenanceWriteOK(w http.ResponseWriter, r *http.Request, action string, err error) bool {
	if err == nil {
		return true
	}
	if s.writeActorError(w, r, err) {
		s.audit(r, action, "denied")
	} else if errors.Is(err, store.ErrInvalid) {
		s.auditError(w, r, action, "denied", http.StatusForbidden, codeForbidden)
	} else {
		s.auditError(w, r, action, "error", http.StatusServiceUnavailable, codeActionUnconfirmed)
	}
	return false
}

func (s *Server) invalidateGrantJobs(r *http.Request, owner, grantID string) []string {
	return s.finishJobInvalidation(r, owner, grantID, func(ctx context.Context) error {
		return s.jobs.Invalidate(ctx, grantID, "")
	})
}

func (s *Server) invalidateGrantDeviceJobs(r *http.Request, owner, grantID string, keep func(string) bool) []string {
	return s.finishJobInvalidation(r, owner, grantID, func(ctx context.Context) error {
		return s.jobs.InvalidateGrantDevices(ctx, grantID, keep)
	})
}

func (s *Server) invalidateJobSnapshots(r *http.Request, userID string, snapshots []store.Job) []string {
	return s.finishJobInvalidation(r, userID, "", func(ctx context.Context) error {
		return s.jobs.InvalidateSnapshots(ctx, snapshots)
	})
}

func (s *Server) finishJobInvalidation(r *http.Request, owner, grantID string, invalidate func(context.Context) error) []string {
	if s.jobs == nil {
		return nil
	}
	// Credential authorization has committed, so cancellation of the HTTP
	// request must not prevent reconciliation.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()
	if invalidate(ctx) == nil {
		return nil
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	attrs := []any{"event", "audit", "audit_type", "console.jobs.invalidate", "outcome", "error",
		"user_id", info.userID, "auth_type", s.authMode, "error_code", warningJobInvalidationDeferred}
	if owner != "" {
		attrs = append(attrs, "owner_user_id", owner)
	}
	if grantID != "" {
		attrs = append(attrs, "grant_id", grantID)
	}
	s.log.ErrorContext(ctx, "console job invalidation deferred", attrs...)
	s.jobs.Wake()
	return []string{warningJobInvalidationDeferred}
}
