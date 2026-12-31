package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/secrets"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const maxAccessTokenTTLDays = 3650

type patSecret struct {
	tokenID, name, grantID, token string
}

type accessTokenRow struct {
	auditTokenRow
	DeviceScope   device.DeviceScope `json:"deviceScope"`
	ScopeRevision string             `json:"scopeRevision"`
	AllowedTools  []string           `json:"allowedTools"`
	Expired       bool               `json:"expired"`
}

type accessTokenToolGroup struct {
	ID    string   `json:"id"`
	Tools []string `json:"tools"`
}

func (s *Server) accessTokensData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	tokens, err := s.db.AccessTokensOwned(r.Context(), info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "tokens_unavailable")
		return
	}
	devices, err := s.scopeDevices(r.Context(), info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "tokens_unavailable")
		return
	}
	ownedDevices, err := s.db.DevicesOwned(r.Context(), info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "tokens_unavailable")
		return
	}
	live := s.devices.LiveSnapshot()
	capSeen := make(map[string]struct{})
	var capTools []string
	for _, d := range ownedDevices {
		for _, m := range declaredDeviceCapabilities(d, ownedDeviceLive(d, live[d.ID])) {
			toolName := device.CapabilityToolName(m.Name)
			if _, ok := capSeen[toolName]; !ok {
				capSeen[toolName] = struct{}{}
				capTools = append(capTools, toolName)
			}
		}
	}
	slices.Sort(capTools)
	now := s.now()
	rows := mapRows(tokens, func(t store.AccessToken) accessTokenRow {
		return accessTokenRow{
			auditTokenRow: tokenMetadata(t, info.user),
			DeviceScope:   t.DeviceScope,
			ScopeRevision: device.AccessTokenScopeRevision(t.ID, t.GrantID, t.DeviceScope),
			AllowedTools:  nonNil(t.AllowedTools),
			Expired:       t.ExpiresAt != nil && !now.Before(*t.ExpiresAt),
		}
	})
	toolGroups := mapRows(device.ToolGroups(), func(g device.ToolGroup) accessTokenToolGroup {
		return accessTokenToolGroup(g)
	})
	toolGroups = append(toolGroups, accessTokenToolGroup{
		ID:    "capabilities",
		Tools: append([]string{device.ToolRunCapability}, capTools...),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"tokens": rows, "devices": devices, "toolGroups": toolGroups,
	})
}

type patIssued struct {
	TokenID    string   `json:"tokenId"`
	SecretKey  string   `json:"secretKey"`
	SecretPath string   `json:"secretPath"`
	NoticeCode string   `json:"noticeCode"`
	Warnings   []string `json:"warnings,omitempty"`
}

var tokenCreateProblems = problemRules{
	{store.ErrInvalid, http.StatusBadRequest, codeInvalidRequest},
	{store.ErrLimit, http.StatusConflict, "access_token_limit"},
	{secrets.ErrBusy, http.StatusServiceUnavailable, "token_reveal_busy"},
}

type createAccessTokenRequest struct {
	Name          string             `json:"name"`
	ExpiresInDays int                `json:"expiresInDays"`
	DeviceScope   device.DeviceScope `json:"deviceScope"`
	AllowedTools  []string           `json:"allowedTools"`
}

var tokenCreateFieldRules = scopeFieldRules(reflect.TypeFor[createAccessTokenRequest](), "name", "deviceScope")

func (s *Server) createAccessToken(w http.ResponseWriter, r *http.Request) {
	const action = "token.create"
	var input createAccessTokenRequest
	if !readJSONWithOptions(w, r, &input, strictjson.Options{
		RejectNullFields: []string{"expiresInDays", "allowedTools"},
		FieldRules:       tokenCreateFieldRules,
	}) {
		return
	}
	name := strings.TrimSpace(input.Name)
	if !store.ValidAccessTokenName(name) {
		s.audit(r, action, "error")
		writeError(w, r, http.StatusBadRequest, "access_token_name_invalid")
		return
	}
	if input.ExpiresInDays < 0 || input.ExpiresInDays > maxAccessTokenTTLDays {
		s.audit(r, action, "error")
		writeError(w, r, http.StatusBadRequest, "access_token_expiry_invalid")
		return
	}
	if err := input.DeviceScope.Validate(); err != nil {
		s.audit(r, action, "error")
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	actor := s.actor(r)

	var created store.AccessToken
	key, err := s.issuePATSecret(info.userID, "", func() (store.AccessToken, string, error) {
		token, raw, err := s.db.CreateAccessTokenForActor(r.Context(), store.CreateAccessTokenInput{
			Name:              name,
			OwnerUserID:       info.userID,
			ExpectedUserEpoch: info.userTokenEpoch,
			DeviceScope:       input.DeviceScope,
			AllowedTools:      input.AllowedTools,
			TTL:               time.Duration(input.ExpiresInDays) * 24 * time.Hour,
		}, actor)
		if err == nil {
			created = token
		}
		return token, raw, err
	})
	if created.ID != "" {
		s.events.AccessTokensChanged(info.userID)
	}
	if err == nil {
		s.audit(r, action, "ok", "owner_user_id", info.userID, "token_id", created.ID, "grant_id", created.GrantID)
		s.writePATIssued(w, http.StatusCreated, created.ID, key, "access_token_created", nil)
		return
	}
	if s.writeActorError(w, r, err) {
		return
	}
	status, code := tokenCreateProblems.resolve(err, http.StatusServiceUnavailable, codeActionUnconfirmed)
	s.audit(r, action, "error")
	writeError(w, r, status, code)
}

func (s *Server) updateAccessTokenDeviceScope(w http.ResponseWriter, r *http.Request) {
	const action = "token.scope"
	scope, expectedRev, ok := readDeviceScope(w, r)
	if !ok {
		s.audit(r, action, "error")
		return
	}
	id := r.PathValue("id")
	if !store.ValidAccessTokenID(id) {
		s.audit(r, action, "error")
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return
	}
	actor := s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "token_id", id}
	grantID, nextRev, changed, narrowed, err := s.db.SetAccessTokenDeviceScopeForActor(r.Context(), id, expectedRev, scope, actor)
	if err != nil {
		if s.writeActorError(w, r, err) {
			return
		}
		switch {
		case errors.Is(err, store.ErrNotFound):
			s.auditError(w, r, action, "denied", http.StatusNotFound, codeNotFound, attrs...)
		case errors.Is(err, store.ErrConflict):
			s.auditError(w, r, action, "denied", http.StatusConflict, "device_scope_conflict", attrs...)
		case errors.Is(err, store.ErrInvalid):
			s.auditError(w, r, action, "error", http.StatusBadRequest, codeInvalidRequest, attrs...)
		default:
			s.auditError(w, r, action, "error", http.StatusServiceUnavailable, codeActionUnconfirmed, attrs...)
		}
		return
	}
	var warnings []string
	if narrowed {
		s.queue.CancelGrantDevices(grantID, scope.Allows)
		warnings = s.invalidateGrantDeviceJobs(r, actor.UserID, grantID, scope.Allows)
	}
	if changed {
		s.events.AccessTokensChanged(actor.UserID)
	}
	s.audit(r, action, "ok", append(attrs, "grant_id", grantID)...)
	writeJSON(w, http.StatusOK, scopeActionResult{OK: true, NoticeCode: "access_token_scope_updated", ScopeRevision: nextRev, Warnings: warnings})
}

func (s *Server) changeAccessToken(w http.ResponseWriter, r *http.Request) {
	revoke := r.Method == http.MethodDelete
	action := "token.rotate"
	if revoke {
		action = "token.revoke"
	} else if !readJSON(w, r, &struct{}{}) {
		return
	}
	id := r.PathValue("id")
	if !store.ValidAccessTokenID(id) {
		s.audit(r, action, "error")
		writeError(w, r, http.StatusNotFound, "token_unavailable")
		return
	}
	actor := s.actor(r)
	var updated store.AccessToken
	var key, oldGrantID string
	var warnings []string
	var err error
	if revoke {
		oldGrantID, err = s.db.RevokeAccessTokenForActor(r.Context(), id, actor.UserID, actor)
		if err == nil {
			s.patSecrets.RevokeOwned(id, actor.UserID)
			warnings = s.cancelPATGrant(r, actor.UserID, oldGrantID)
		}
	} else {
		epoch := r.Context().Value(requestKey{}).(requestInfo).userTokenEpoch
		key, err = s.issuePATSecret(actor.UserID, id, func() (store.AccessToken, string, error) {
			token, raw, previous, err := s.db.RotateAccessTokenForActor(r.Context(), id, actor.UserID, epoch, actor)
			if err == nil {
				updated, oldGrantID = token, previous
			}
			return token, raw, err
		})
		// A committed rotation must cancel the old grant even if concurrent
		// revocation invalidated the one-time reveal.
		if oldGrantID != "" {
			warnings = s.cancelPATGrant(r, actor.UserID, oldGrantID)
		}
	}
	attrs := []any{"owner_user_id", actor.UserID, "token_id", id}
	switch {
	case !revoke && errors.Is(err, secrets.ErrBusy):
		s.auditError(w, r, action, "error", http.StatusServiceUnavailable, "token_reveal_busy", attrs...)
	case errors.Is(err, store.ErrInvalid):
		s.auditError(w, r, action, "denied", http.StatusNotFound, "token_unavailable", attrs...)
	case err != nil:
		if s.writeActorError(w, r, err) {
			return
		}
		if !revoke {
			s.audit(r, action, "error", append(attrs, "error_code", codeActionUnconfirmed)...)
		}
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
	case revoke:
		s.audit(r, action, "ok", append(attrs, "grant_id", oldGrantID)...)
		writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "access_token_revoked", Warnings: warnings})
	default:
		s.audit(r, action, "ok", append(attrs, "grant_id", updated.GrantID)...)
		s.writePATIssued(w, http.StatusOK, updated.ID, key, "access_token_rotated", warnings)
	}
}

func (s *Server) cancelPATGrant(r *http.Request, owner, grantID string) []string {
	s.events.AccessTokensChanged(owner)
	s.queue.CancelGrant(grantID)
	return s.invalidateGrantJobs(r, owner, grantID)
}

func (s *Server) issuePATSecret(owner, existingID string, issue func() (store.AccessToken, string, error)) (string, error) {
	return s.patSecrets.IssueWithEpochs(existingID, owner, s.now, func() (string, patSecret, secrets.Epochs, error) {
		meta, rawToken, err := issue()
		secret := patSecret{tokenID: meta.ID, name: meta.Name, grantID: meta.GrantID, token: rawToken}
		return meta.ID, secret, secrets.Epochs{Global: meta.Epoch, User: meta.UserEpoch}, err
	})
}

func (s *Server) writePATIssued(w http.ResponseWriter, status int, id, key, notice string, warnings []string) {
	writeJSON(w, status, patIssued{TokenID: id, SecretKey: key, SecretPath: "/tokens/secret/" + key, NoticeCode: notice, Warnings: warnings})
}

func (s *Server) revealAccessToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	secret, ok := claimSecret(w, r, &s.patSecrets, s.now)
	if !ok {
		return
	}
	mcpURL := s.mcpURL()
	curlExample := fmt.Sprintf(
		"curl -sS -X POST %q \\\n  -H 'Content-Type: application/json' \\\n  -H 'Accept: application/json, text/event-stream' \\\n  -H \"Authorization: Bearer ${REMOTE_MCP_TOKEN}\" \\\n  -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"ping\",\"arguments\":{}}}'",
		mcpURL,
	)
	clientConfig, _ := json.MarshalIndent(map[string]any{
		"mcpServers": map[string]any{
			"ha1bara-remote-mcp": map[string]any{
				"type": "http",
				"url":  mcpURL,
				"headers": map[string]string{
					"Authorization": "Bearer ${REMOTE_MCP_TOKEN}",
				},
			},
		},
	}, "", "  ")
	writeJSON(w, http.StatusOK, map[string]string{
		"tokenId":         secret.tokenID,
		"name":            secret.name,
		"grantId":         secret.grantID,
		"token":           secret.token,
		"mcpUrl":          mcpURL,
		"envSnippet":      "export REMOTE_MCP_TOKEN=" + strconv.Quote(secret.token),
		"curlExample":     curlExample,
		"mcpClientConfig": string(clientConfig),
	})
}
