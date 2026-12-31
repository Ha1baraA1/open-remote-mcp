package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"golang.org/x/oauth2"
)

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

const replayNotificationTimeout = 5 * time.Second

func (s *Server) tokenForm(w http.ResponseWriter, r *http.Request, revoking bool) (store.Client, url.Values) {
	limiter := s.limits.token
	if revoking {
		limiter = s.limits.revoke
	}
	if !method(w, r, http.MethodPost) || !s.allowRequest(w, r, limiter) {
		return store.Client{}, nil
	}
	form := parseForm(w, r)
	if form == nil || revoking && form.Get("token") == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return store.Client{}, nil
	}
	// Local revocation works even when a client's metadata host is unavailable.
	client, err := s.authenticateClient(r, form, !revoking)
	if err != nil {
		clientError(w, err, true)
		return store.Client{}, nil
	}
	return client, form
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	client, form := s.tokenForm(w, r, false)
	if form == nil {
		return
	}
	grantType := form.Get("grant_type")
	if grantType != "authorization_code" && grantType != "refresh_token" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	if !slices.Contains(client.GrantTypes, grantType) {
		oauthError(w, http.StatusBadRequest, "unauthorized_client")
		return
	}
	resource := ""
	if form.Has("resource") {
		var ok bool
		resource, ok = s.resource(form.Get("resource"))
		if !ok {
			oauthError(w, http.StatusBadRequest, "invalid_target")
			return
		}
	}
	// Generate all randomness before consuming the code or rotating the token.
	jti, err := randomValue()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	var grant store.Grant
	var refresh string
	ctx := r.Context()
	switch grantType {
	case "authorization_code":
		code := form.Get("code")
		verifier := form.Get("code_verifier")
		redirect := form.Get("redirect_uri")
		if !validRandom(code) || !oidc.ValidPKCEVerifier(verifier) || !s.acceptsRedirect(client, redirect) {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		var grantID string
		grantID, err = randomValue()
		if err != nil {
			oauthError(w, http.StatusInternalServerError, "server_error")
			return
		}
		var refreshHash string
		if slices.Contains(client.GrantTypes, "refresh_token") {
			refresh, err = randomValue()
			if err != nil {
				oauthError(w, http.StatusInternalServerError, "server_error")
				return
			}
			refreshHash = hashValue(refresh)
		}
		grant, err = s.db.ExchangeCode(ctx, store.ExchangeCodeRequest{
			CodeHash: hashValue(code), ClientID: client.ID, RedirectURI: redirect,
			CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier), Resource: resource, GrantID: grantID,
			RefreshHash: refreshHash, AccessTTL: s.cfg.AccessTokenTTL,
		})
	case "refresh_token":
		old := form.Get("refresh_token")
		if !validRandom(old) {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		if form.Has("scope") && form.Get("scope") != scopeTools {
			oauthError(w, http.StatusBadRequest, "invalid_scope")
			return
		}
		switch client.AuthMethod {
		case "client_secret_basic", "client_secret_post":
			grant, err = s.db.RenewRefresh(ctx, hashValue(old), client.ID, resource, s.cfg.AccessTokenTTL)
			if err == nil {
				refresh = old
			}
		case "none":
			ring := s.cfg.Keyring
			next := nextRefreshToken(&ring.primaryRefreshKey, old)
			var rotation store.Rotation
			rotation, err = s.db.RotateRefresh(ctx, hashValue(old), hashValue(next), client.ID, resource, s.cfg.AccessTokenTTL)
			if err == nil {
				refresh = ring.activeRefreshToken(old, next, rotation.ActiveHash)
				if refresh == "" {
					oauthError(w, http.StatusBadRequest, "invalid_grant")
					return
				}
				grant = rotation.Grant
			}
		default:
			oauthError(w, http.StatusInternalServerError, "server_error")
			return
		}
	}
	if err != nil {
		s.recordReplayRevocation(ctx, client.ID, grantType, err)
		if errors.Is(err, store.ErrInvalid) {
			oauthError(w, http.StatusBadRequest, "invalid_grant")
		} else {
			oauthError(w, http.StatusInternalServerError, "server_error")
		}
		return
	}
	if !s.validGrant(grant, client.ID) {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	access, err := s.issueAccess(grant, jti, time.Now())
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	s.log.InfoContext(ctx, "oauth token issued", "event", "audit", "audit_type", "oauth.token",
		"user_id", grant.UserID, "owner_user_id", grant.UserID, "client_id", grant.ClientID, "grant_id", grant.GrantID,
		"auth_type", "oauth", "grant_type", grantType, "outcome", "ok")
	jsonResponse(w, http.StatusOK, tokenResponse{
		AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		ExpiresIn: int64(s.cfg.AccessTokenTTL.Seconds()), Scope: grant.Scope,
	})
}

func (s *Server) recordReplayRevocation(ctx context.Context, clientID, grantType string, err error) {
	ctx = context.WithoutCancel(ctx)
	event := GrantRevokeEvent{ClientID: clientID, Reason: "refresh_replay"}
	if grantType == "authorization_code" {
		event.Reason = "code_replay"
	}
	var code *store.CodeReplayError
	var refresh *store.RefreshReplayError
	var failed *store.ReplayRevocationError
	switch {
	case errors.As(err, &code):
		event.UserID, event.GrantID = code.UserID, code.GrantID
	case errors.As(err, &refresh):
		event.UserID, event.GrantID = refresh.UserID, refresh.GrantID
	case errors.As(err, &failed):
		s.log.ErrorContext(ctx, "oauth replay grant revocation failed", "event", "audit", "audit_type", "oauth.revoke",
			"user_id", failed.UserID, "owner_user_id", failed.UserID, "client_id", clientID, "grant_id", failed.GrantID,
			"auth_type", "oauth", "reason", event.Reason, "outcome", "error",
			"error", store.SanitizeDBError("revoke replayed OAuth grant", failed.Err))
		return
	default:
		return
	}
	s.log.WarnContext(ctx, "oauth replay revoked grant", "event", "audit", "audit_type", "oauth.revoke",
		"user_id", event.UserID, "owner_user_id", event.UserID, "client_id", event.ClientID, "grant_id", event.GrantID,
		"auth_type", "oauth", "reason", event.Reason, "outcome", "ok")
	notifyCtx, cancel := context.WithTimeout(ctx, replayNotificationTimeout)
	defer cancel()
	s.notifyGrantRevoked(notifyCtx, event)
}

func (s *Server) validGrant(grant store.Grant, clientID string) bool {
	return grant.ClientID == clientID && grant.UserID != "" && validRandom(grant.GrantID) && grant.Epoch >= 0 &&
		grant.UserEpoch >= 1 && grant.Scope == scopeTools && grant.Resource == s.cfg.BaseURL+"/mcp"
}

func (ring *Keyring) activeRefreshToken(old, next, activeHash string) string {
	if equalHash(hashValue(next), activeHash) {
		return next
	}
	// A retry can cross a root change after the token was rotated.
	for i := 1; i < len(ring.refreshKeys); i++ {
		candidate := nextRefreshToken(&ring.refreshKeys[i], old)
		if equalHash(hashValue(candidate), activeHash) {
			return candidate
		}
	}
	return ""
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	client, form := s.tokenForm(w, r, true)
	if form == nil {
		return
	}
	ctx := r.Context()
	raw := form.Get("token")
	event := GrantRevokeEvent{ClientID: client.ID, Reason: "revoke_endpoint"}
	var revoked bool
	var err error
	if validRandom(raw) {
		event.GrantID, event.UserID, revoked, err = s.db.RevokeRefreshGrant(ctx, hashValue(raw), client.ID)
	} else if claims, verifyErr := s.verifyAccess(raw); verifyErr == nil && claims.ClientID == client.ID {
		if _, err = s.checkAccessGrant(ctx, claims); err == nil {
			event.GrantID = claims.GrantID
			event.UserID, revoked, err = s.db.RevokeOAuthGrantByID(ctx, claims.GrantID, client.ID)
		}
	}
	if err != nil && !errors.Is(err, store.ErrInvalid) {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	if revoked {
		s.log.InfoContext(ctx, "oauth token revoked", "event", "audit", "audit_type", "oauth.revoke",
			"user_id", event.UserID, "owner_user_id", event.UserID, "client_id", event.ClientID, "grant_id", event.GrantID,
			"auth_type", "oauth", "reason", event.Reason, "outcome", "ok")
		s.notifyGrantRevoked(ctx, event)
	} else {
		s.log.InfoContext(ctx, "oauth token revocation did not change a grant", "event", "audit", "audit_type", "oauth.revoke",
			"client_id", client.ID, "auth_type", "oauth", "reason", "noop", "outcome", "ok")
	}
	secureHeaders(w)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) notifyGrantRevoked(ctx context.Context, event GrantRevokeEvent) {
	if s.onGrantRevoke != nil {
		s.onGrantRevoke(ctx, event)
	}
}
