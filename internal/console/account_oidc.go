package console

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const (
	oidcFlowTTL        = 9 * time.Minute
	oidcLoginPerIP     = 30
	oidcLoginGlobal    = 256
	oidcCallbackPerIP  = 30
	oidcCallbackGlobal = 256
)

func (s *Server) oidcCookieName(state string) string { return s.cookieName("oidc_" + state) }
func validOIDCState(state string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(state)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == state
}
func (s *Server) oidcRedirectURI(provider string) string {
	return s.cfg.Origin + "/auth/oidc/" + url.PathEscape(provider) + "/callback"
}
func (s *Server) startOIDCLogin(w http.ResponseWriter, r *http.Request, provider string) {
	if decision := s.oidcLoginLimit.Allow(s.now, s.clientIP(r)); !decision.Allowed {
		writeOIDCAuthRateLimit(w, r, decision)
		return
	}
	next := safeNextPath(r.URL.Query().Get("next"))
	if _, err := s.authenticateSession(r); err == nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	} else if !errors.Is(err, store.ErrInvalid) {
		writeSessionUnavailable(w, r)
		return
	}
	location, err := s.beginOIDC(w, r, provider, "login", store.Actor{}, next)
	if err != nil {
		s.oidcError(w, r, err)
		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}
func (s *Server) bindOIDC(w http.ResponseWriter, r *http.Request) {
	s.startAccountOIDC(w, r, "bind")
}
func (s *Server) reauthenticateOIDC(w http.ResponseWriter, r *http.Request) {
	if !s.requireBuiltin(w, r) {
		return
	}
	s.startAccountOIDC(w, r, "reauth")
}

func (s *Server) startAccountOIDC(w http.ResponseWriter, r *http.Request, purpose string) {
	var in struct {
		Next string `json:"next"`
	}
	if !readJSON(w, r, &in, "next") {
		return
	}
	if s.oidc == nil {
		s.oidcError(w, r, store.ErrInvalid)
		return
	}
	actor := s.actor(r)
	if err := s.db.CheckActor(r.Context(), actor); err != nil {
		s.oidcError(w, r, err)
		return
	}
	if decision := s.oidcAccountLimit.Allow(s.now, s.clientIP(r), actor.UserID); !decision.Allowed {
		writeRateLimitProblem(w, r, int(decision.RetryAfter/time.Second))
		return
	}
	provider := r.PathValue("provider")
	if purpose == "reauth" {
		if err := s.checkLinkedReauthProvider(r, provider, actor.UserID); err != nil {
			s.oidcError(w, r, err)
			return
		}
	}
	if in.Next == "" {
		in.Next = "/account"
	}
	location, err := s.beginOIDC(w, r, provider, purpose, actor, safeNextPath(in.Next))
	if err != nil {
		s.oidcError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"location": location})
}

func (s *Server) checkLinkedReauthProvider(r *http.Request, provider, userID string) error {
	configured, err := s.db.OIDCProvider(r.Context(), provider)
	if err != nil {
		return err
	}
	if !configured.AllowsPurpose("reauth", false) {
		return store.ErrInvalid
	}
	identities, err := s.db.ListOIDCIdentities(r.Context(), userID)
	if err != nil {
		return err
	}
	for _, identity := range identities {
		if identity.ProviderID == provider && identity.Issuer == configured.Issuer {
			return nil
		}
	}
	return store.ErrInvalid
}

func (s *Server) beginOIDC(w http.ResponseWriter, r *http.Request, provider, purpose string, actor store.Actor, next string) (string, error) {
	if s.oidc == nil {
		return "", store.ErrInvalid
	}
	state, nonce, verifier := randomToken(), randomToken(), randomToken()
	binding, flowID := randomToken(), randomToken()
	location, version, err := s.oidc.StartConsole(r.Context(), provider, state, nonce, verifier, s.oidcRedirectURI(provider), purpose, s.cfg.OAuthEnabled)
	if err != nil {
		return "", err
	}
	flow := store.OIDCFlow{
		ID: flowID, Purpose: purpose, ProviderID: provider, UserID: actor.UserID, SessionHash: actor.SessionHash,
		ProxyUsername: actor.ProxyUsername, ProxyReauthConfirmed: actor.ProxyReauthConfirmed,
		BindingHash: hashSessionID([]byte(binding)), State: state, Nonce: nonce, PKCEVerifier: verifier,
		NextPath: next, ProviderVersion: version, SessionEpoch: actor.SessionEpoch, ExpiresAt: s.now().Add(oidcFlowTTL),
	}
	if _, err = s.db.CreateOIDCFlow(r.Context(), flow, s.cfg.OAuthEnabled); err != nil {
		return "", err
	}
	s.setCookie(w, s.oidcCookieName(state), binding, oidcFlowTTL)
	return location, nil
}
func (s *Server) completeOIDC(w http.ResponseWriter, r *http.Request, provider string) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if decision := s.oidcCallbackLimit.Allow(s.now, s.clientIP(r)); !decision.Allowed {
		writeOIDCAuthRateLimit(w, r, decision)
		return
	}
	if s.oidc == nil || len(r.URL.RawQuery) > 16<<10 {
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !singleQueryValues(q) || q.Has("error") || q.Get("code") == "" || !validOIDCState(q.Get("state")) {
		http.Error(w, "authentication failed", http.StatusBadRequest)
		return
	}
	state := q.Get("state")
	name := s.oidcCookieName(state)
	c, err := r.Cookie(name)
	s.clearCookie(w, name)
	if err != nil || !validOIDCState(c.Value) {
		http.Error(w, "authentication failed", http.StatusForbidden)
		return
	}
	var info requestInfo
	var proxyUsername string
	if s.authMode == "proxy_header" {
		proxyUsername = r.Header.Get(s.proxyHeader)
		info, _ = r.Context().Value(requestKey{}).(requestInfo)
	} else {
		info, err = s.authenticateSession(r)
		if err != nil && !errors.Is(err, store.ErrInvalid) {
			writeSessionUnavailable(w, r)
			return
		}
	}
	r = r.WithContext(context.WithValue(r.Context(), requestKey{}, info))
	flow, err := s.db.ConsumeOIDCFlow(r.Context(), provider, state, hashSessionID([]byte(c.Value)), info.userID, info.sessionHash, proxyUsername, s.cfg.OAuthEnabled)
	if err != nil && !errors.Is(err, store.ErrInvalid) {
		writeSessionUnavailable(w, r)
		return
	}
	if err != nil || s.authMode == "proxy_header" && flow.Purpose == "login" {
		s.audit(r, "oidc.callback", "denied")
		http.Error(w, "authentication failed", http.StatusForbidden)
		return
	}
	resolve := store.OIDCResolve{Purpose: flow.Purpose, UserID: flow.UserID, SessionHash: flow.SessionHash, ProxyUsername: proxyUsername, SessionEpoch: flow.SessionEpoch, AuthStartedAt: flow.CreatedAt, AllowOAuthBind: s.cfg.OAuthEnabled}
	var sessionRaw []byte
	if flow.Purpose == "login" {
		sessionRaw = randomBytes32()
		resolve.NewSessionHash = hashSessionID(sessionRaw)
		resolve.SessionTTL = s.sessionTTL
	} else if flow.Purpose == "reauth" && s.authMode == "builtin" {
		resolve.RefreshReauth = true
	}
	result, err := s.oidc.CompleteConsole(r.Context(), provider, q.Get("code"), flow.Nonce, flow.PKCEVerifier, s.oidcRedirectURI(provider), flow.ProviderVersion, resolve)
	if err != nil {
		s.audit(r, "oidc.callback", "denied")
		s.oidcError(w, r, err)
		return
	}
	if flow.Purpose == "login" {
		s.setSessionCookie(w, sessionRaw)
	} else if resolve.RefreshReauth {
		s.events.SessionSudoUpdated(result.UserID, flow.SessionHash, result.ReauthenticatedAt.Add(reauthTTL))
	} else if flow.Purpose == "bind" {
		s.events.ResyncUser(result.UserID)
	}
	if info.userID == "" {
		info.userID = result.UserID
	}
	r = r.WithContext(context.WithValue(r.Context(), requestKey{}, info))
	s.audit(r, "oidc."+flow.Purpose, "ok", "owner_user_id", result.UserID)
	http.Redirect(w, r, safeNextPath(flow.NextPath), http.StatusSeeOther)
}

// oidcError separates upstream IdP failures (502) from opaque identity,
// admission, and reauthentication freshness rejections (403).
func (s *Server) oidcError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, plain := http.StatusServiceUnavailable, codeActionUnconfirmed, "authentication failed"
	problem := isAPI(r) || wantsJSON(r)
	switch {
	case errors.Is(err, store.ErrReauthRequired):
		if problem {
			s.writeReauthRequired(w, r)
			return
		}
		status, code, plain = http.StatusForbidden, codeReauthRequired, codeReauthRequired
	case errors.Is(err, store.ErrLimit):
		status, code, plain = http.StatusTooManyRequests, "limit_exceeded", "too many pending authentication requests"
	case errors.Is(err, oidc.ErrUnavailable):
		status, code, plain = http.StatusBadGateway, "upstream_unavailable", "identity provider unavailable"
	case errors.Is(err, store.ErrInvalid), errors.Is(err, store.ErrForbidden), errors.Is(err, store.ErrNotFound):
		status, code = http.StatusForbidden, "access_denied"
		plain = i18n.T(i18n.FromRequestOr(r, i18n.En), "console.oidc.invalid_identity")
	}
	if problem {
		writeError(w, r, status, code)
		return
	}
	http.Error(w, plain, status)
}
func (s *Server) unbindOIDC(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Issuer  string `json:"issuer"`
		Subject string `json:"subject"`
	}
	if !readJSON(w, r, &in, "issuer", "subject") {
		return
	}
	if in.Issuer == "" || in.Subject == "" {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	identities, err := s.db.ListOIDCIdentities(r.Context(), actor.UserID)
	if err != nil {
		writeSessionUnavailable(w, r)
		return
	}
	provider := r.PathValue("provider")
	for _, identity := range identities {
		if identity.ProviderID == provider && identity.Issuer == in.Issuer && identity.Subject == in.Subject {
			if err := s.db.UnlinkOIDCIdentity(r.Context(), in.Issuer, in.Subject, actor); err != nil {
				s.writeAccountError(w, r, "account.oidc.unbind", err)
				return
			}
			s.events.ResyncUser(actor.UserID)
			s.audit(r, "account.oidc.unbind", "ok", "owner_user_id", actor.UserID, "provider_id", provider)
			writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "identity_unbound"})
			return
		}
	}
	writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
}
