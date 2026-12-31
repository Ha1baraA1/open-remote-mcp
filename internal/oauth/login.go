package oauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// The dummy hash costs the same as a normal hash without identifying an account.
var dummyPasswordHash, _ = config.ParsePasswordHash("$pbkdf2-sha256$i=600000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")

var errPasswordDenied = errors.New("password authentication denied")

type loginProvider struct{ ID, Name string }
type loginPageData struct {
	Lang         i18n.Locale
	FlowID, CSRF string
	Username     string
	Providers    []loginProvider
	Failed       bool
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, flow store.Flow, binding, username string, failed bool) {
	if len(username) > 64 {
		username = username[:64]
	}
	data := loginPageData{
		Lang: i18n.FromRequestOr(r, i18n.En), Failed: failed,
		FlowID: flow.ID, CSRF: loginCSRF(flow.ID, binding), Username: username,
	}
	if s.oidcService != nil {
		configured, err := s.oidcService.ListForOAuth(r.Context())
		if err == nil {
			for _, p := range configured {
				if p.Enabled && p.EnabledForOAuth && oidc.ValidProviderID(p.ID) {
					data.Providers = append(data.Providers, loginProvider{p.ID, p.DisplayName})
				}
			}
		} else {
			s.log.WarnContext(r.Context(), "oauth provider list unavailable")
		}
	}
	secureHeaders(w)
	w.Header().Set("Referrer-Policy", "strict-origin")
	// OIDC POSTs redirect to the selected provider. All form actions in this
	// template are fixed same-origin paths; allowing the redirect avoids blocking
	// the provider navigation under Chromium's form-action redirect handling.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if failed {
		w.WriteHeader(http.StatusUnauthorized)
	}
	_ = pages.ExecuteTemplate(w, "login.html", data)
}

func (s *Server) loginFlow(w http.ResponseWriter, r *http.Request, authMethod string) (store.Flow, string, url.Values) {
	form, binding := s.flowForm(w, r, authMethod)
	if form == nil {
		return store.Flow{}, "", nil
	}
	flow, err := s.db.FlowByID(r.Context(), form.Get("flow_id"), hashValue(binding))
	if err != nil {
		s.loginFailure(w, r, authMethod, store.Flow{}, "", err, http.StatusInternalServerError)
		return store.Flow{}, "", nil
	}
	if flow.Phase == store.FlowConsent {
		s.loginError(w, r, authMethod, flow, "", http.StatusForbidden, "access_denied")
		return store.Flow{}, "", nil
	}
	return flow, binding, form
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	flow, binding, form := s.loginFlow(w, r, "password")
	if form == nil {
		return
	}
	limitUsername, _ := config.NormalizeUsername(form.Get("username"))
	if !s.allowRequest(w, r, s.cfg.PasswordLimiter, limitUsername) {
		s.auditLogin(r, "password", "rate_limited", flow, "", "temporarily_unavailable")
		return
	}
	attempt, err := s.db.BeginPasswordAttempt(r.Context(), flow, hashValue(binding))
	if err != nil {
		s.loginFailure(w, r, "password", flow, "", err, http.StatusInternalServerError)
		return
	}
	s.completePasswordLogin(w, r, flow, binding, form, attempt)
}

func (s *Server) completePasswordLogin(w http.ResponseWriter, r *http.Request, flow store.Flow, binding string, form url.Values, attempt int) {
	user, csrf, err := s.authenticatePasswordAttempt(r.Context(), flow, binding, form.Get("username"), form.Get("password"), attempt)
	if err != nil {
		if attempt == 5 {
			s.setBindingCookie(w, flow.ID, "", -1)
		}
		if !errors.Is(err, errPasswordDenied) {
			s.loginFailure(w, r, "password", flow, "", err, http.StatusInternalServerError)
			return
		}
		if attempt == 5 {
			s.loginError(w, r, "password", flow, "", http.StatusForbidden, "access_denied")
		} else {
			s.auditLogin(r, "password", "denied", flow, "", "access_denied")
			s.renderLogin(w, r, flow, binding, form.Get("username"), true)
		}
		return
	}
	flow.UserID = user.ID
	s.auditLogin(r, "password", "ok", flow, "", "")
	s.renderConsent(w, r, flow, csrf)
}

// A reserved fifth attempt must be closed on every unsuccessful path, even
// if the client disconnects while waiting for password verification or storage.
func (s *Server) authenticatePasswordAttempt(ctx context.Context, flow store.Flow, binding, username, password string, attempt int) (user store.User, csrf string, err error) {
	defer func() {
		if err == nil || attempt != 5 {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if cleanupErr := s.db.FailPasswordAttempt(cleanupCtx, flow.ID, hashValue(binding), attempt); cleanupErr != nil {
			s.log.WarnContext(cleanupCtx, "oauth password flow cleanup failed")
			err = cleanupErr
		}
	}()

	user, lookupErr := s.db.UserByUsername(ctx, username)
	passwordHash := dummyPasswordHash
	validUser := lookupErr == nil && user.Status == "active" && user.PasswordHash != ""
	if validUser {
		parsed, err := config.ParsePasswordHash(user.PasswordHash)
		if err == nil {
			passwordHash = parsed
		} else {
			validUser = false
		}
	}
	verified, verifyErr := passwordHash.VerifyContext(ctx, password)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrInvalid) || verifyErr != nil {
		return store.User{}, "", errors.New("password authentication unavailable")
	}
	if !validUser || !verified {
		return store.User{}, "", errPasswordDenied
	}
	csrf, err = randomValue()
	if err != nil {
		return store.User{}, "", err
	}
	if err := s.db.AuthenticatePasswordFlow(ctx, flow.ID, hashValue(binding), user.ID, user.PasswordHash, hashValue(csrf), user.TokenEpoch, attempt); err != nil {
		return store.User{}, "", err
	}
	return user, csrf, nil
}

func (s *Server) auditLogin(r *http.Request, method, outcome string, flow store.Flow, providerID, code string) {
	fields := []any{"event", "audit", "audit_type", "oauth.login", "method", method, "outcome", outcome}
	if flow.ClientID != "" {
		fields = append(fields, "client_id", flow.ClientID)
	}
	if flow.UserID != "" {
		fields = append(fields, "user_id", flow.UserID, "auth_type", "oauth")
	}
	if providerID != "" {
		fields = append(fields, "provider_id", providerID)
	}
	if code != "" {
		fields = append(fields, "error_code", code)
	}
	s.log.InfoContext(r.Context(), "oauth login", fields...)
}

func (s *Server) loginError(w http.ResponseWriter, r *http.Request, method string, flow store.Flow, providerID string, status int, code string) {
	outcome := "denied"
	if status >= http.StatusInternalServerError {
		outcome = "error"
	}
	s.auditLogin(r, method, outcome, flow, providerID, code)
	oauthError(w, status, code)
}

func (s *Server) loginFailure(w http.ResponseWriter, r *http.Request, method string, flow store.Flow, providerID string, err error, failureStatus int) {
	switch {
	case authorizationDenied(err):
		s.loginError(w, r, method, flow, providerID, http.StatusForbidden, "access_denied")
	case errors.Is(err, store.ErrReauthRequired):
		s.loginError(w, r, method, flow, providerID, http.StatusForbidden, "reauth_required")
	default:
		s.loginError(w, r, method, flow, providerID, failureStatus, "server_error")
	}
}

func (s *Server) loginOIDC(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	if !s.allowRequest(w, r, s.limits.oidcLogin) {
		s.auditLogin(r, "oidc", "rate_limited", store.Flow{}, "", "temporarily_unavailable")
		return
	}
	flow, binding, form := s.loginFlow(w, r, "oidc")
	if form == nil {
		return
	}
	providerID := r.PathValue("provider_id")
	if s.oidcService == nil || !oidc.ValidProviderID(providerID) || flow.PasswordAttempts >= 5 {
		s.loginError(w, r, "oidc", flow, "", http.StatusForbidden, "access_denied")
		return
	}
	state, nonce, err := randomPair()
	if err != nil {
		s.loginError(w, r, "oidc", flow, "", http.StatusInternalServerError, "server_error")
		return
	}
	ctx := r.Context()
	bindingHash := hashValue(binding)
	if err := s.db.ReserveOAuthOIDCFlow(ctx, flow, bindingHash, providerID, state, nonce); err != nil {
		s.loginFailure(w, r, "oidc", flow, "", err, http.StatusInternalServerError)
		return
	}
	callback := s.cfg.BaseURL + "/oidc/" + providerID + "/callback"
	authURL, version, err := s.oidcService.StartOAuth(ctx, providerID, state, nonce, upstreamVerifier(binding, state), callback)
	if err != nil {
		s.loginFailure(w, r, "oidc", flow, providerID, err, http.StatusBadGateway)
		return
	}
	if _, err := s.db.StartOIDCFlow(ctx, flow.ID, bindingHash, providerID, state, nonce, version); err != nil {
		s.loginFailure(w, r, "oidc", flow, providerID, err, http.StatusInternalServerError)
		return
	}
	secureHeaders(w)
	s.auditLogin(r, "oidc", "started", flow, providerID, "")
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) {
		return
	}
	if !s.allowRequest(w, r, s.limits.oidcCallback) {
		s.auditLogin(r, "oidc", "rate_limited", store.Flow{}, "", "temporarily_unavailable")
		return
	}
	providerID := r.PathValue("provider_id")
	if s.oidcService == nil || !oidc.ValidProviderID(providerID) || len(r.URL.RawQuery) > 16<<10 {
		s.loginError(w, r, "oidc", store.Flow{}, "", http.StatusBadRequest, "invalid_request")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	state, code := q.Get("state"), q.Get("code")
	denied := q.Get("error") == "access_denied" && !q.Has("code")
	hasCode := !q.Has("error") && code != "" && safeText(code, 8192)
	if err != nil || !singleValues(q) || !validRandom(state) || !denied && !hasCode {
		s.loginError(w, r, "oidc", store.Flow{}, "", http.StatusBadRequest, "invalid_request")
		return
	}
	ctx := r.Context()
	flow, err := s.db.FlowByState(ctx, state)
	if err != nil {
		s.loginFailure(w, r, "oidc", store.Flow{}, "", err, http.StatusInternalServerError)
		return
	}
	if flow.OIDCProviderID != providerID || !validRandom(flow.ID) {
		s.loginError(w, r, "oidc", store.Flow{}, "", http.StatusForbidden, "access_denied")
		return
	}
	binding := s.readBinding(r, flow.ID)
	bindingHash := hashValue(binding)
	if binding == "" || !equalHash(bindingHash, flow.BindingHash) {
		s.loginError(w, r, "oidc", store.Flow{}, providerID, http.StatusForbidden, "access_denied")
		return
	}
	if denied {
		s.denyOIDCLogin(w, r, flow, providerID, state, bindingHash)
		return
	}
	claim, err := randomValue()
	if err != nil {
		s.loginError(w, r, "oidc", flow, providerID, http.StatusInternalServerError, "server_error")
		return
	}
	claimed, err := s.db.ConsumeOAuthOIDCFlow(ctx, flow.ID, state, providerID, bindingHash, claim)
	if err != nil {
		s.loginFailure(w, r, "oidc", flow, providerID, err, http.StatusInternalServerError)
		return
	}
	callback := s.cfg.BaseURL + "/oidc/" + providerID + "/callback"
	identity, err := s.oidcService.CompleteOAuth(ctx, providerID, code, claimed.Nonce, upstreamVerifier(binding, state), callback, claimed.OIDCProviderVersion)
	if err != nil {
		s.loginFailure(w, r, "oidc", claimed, providerID, err, http.StatusBadGateway)
		return
	}
	csrf, err := randomValue()
	if err != nil {
		s.loginError(w, r, "oidc", claimed, providerID, http.StatusInternalServerError, "server_error")
		return
	}
	err = s.db.AuthenticateOIDCFlow(ctx, claimed.ID, claim, providerID, bindingHash, identity.UserID, identity.Email, identity.Issuer, identity.Subject, hashValue(csrf), identity.UserEpoch, claimed.OIDCProviderVersion)
	if err != nil {
		s.loginFailure(w, r, "oidc", claimed, providerID, err, http.StatusInternalServerError)
		return
	}
	claimed.UserID = identity.UserID
	s.auditLogin(r, "oidc", "ok", claimed, providerID, "")
	s.renderConsent(w, r, claimed, csrf)
}

func (s *Server) denyOIDCLogin(w http.ResponseWriter, r *http.Request, flow store.Flow, providerID, state, bindingHash string) {
	ctx := r.Context()
	client, err := s.db.Client(ctx, flow.ClientID)
	if err != nil {
		s.loginFailure(w, r, "oidc", flow, providerID, err, http.StatusInternalServerError)
		return
	}
	if !s.acceptsRedirect(client, flow.RedirectURI) {
		s.loginError(w, r, "oidc", flow, providerID, http.StatusForbidden, "access_denied")
		return
	}
	if err := s.db.DenyOAuthOIDCFlow(ctx, flow, bindingHash, providerID, state); err != nil {
		s.loginFailure(w, r, "oidc", flow, providerID, err, http.StatusInternalServerError)
		return
	}
	s.setBindingCookie(w, flow.ID, "", -1)
	s.auditLogin(r, "oidc", "denied", flow, providerID, "access_denied")
	s.redirectWith(w, r, flow.RedirectURI, "error", "access_denied", flow.State)
}
