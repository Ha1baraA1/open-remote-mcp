package oauth

import (
	"cmp"
	"embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

//go:embed templates/*.html
var oauthTemplatesFS embed.FS

var pages = template.Must(template.New("oauth").Funcs(template.FuncMap{"t": i18n.T}).ParseFS(oauthTemplatesFS, "templates/*.html"))

type consentDeviceView struct {
	ID             string
	Description    string
	VisibilityAria string
	DefaultHidden  bool
	DefaultChecked bool
}

type consentPageData struct {
	Lang                          i18n.Locale
	Name, ClientHost, RedirectURI string
	FlowID, CSRF, ScriptNonce     string
	Loopback, ShowScaleTools      bool
	Devices                       []consentDeviceView
}

type consentReturnPageData struct {
	Lang   i18n.Locale
	Target string
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodGet) || !s.allowRequest(w, r, s.limits.flow) {
		return
	}
	if len(r.URL.RawQuery) > 32<<10 {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !singleValues(q) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	redirect := q.Get("redirect_uri")
	resolved, err := s.resolveClient(r.Context(), q.Get("client_id"), redirect)
	if err != nil {
		clientError(w, err, false)
		return
	}
	client := resolved.client
	state := q.Get("state")
	if !s.acceptsRedirect(client, redirect) || !safeText(state, 8192) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if q.Get("response_type") != "code" {
		s.redirectWith(w, r, redirect, "error", "unsupported_response_type", state)
		return
	}
	if !slices.Contains(client.GrantTypes, "authorization_code") {
		s.redirectWith(w, r, redirect, "error", "unauthorized_client", state)
		return
	}
	if q.Get("code_challenge_method") != "S256" || !validRandom(q.Get("code_challenge")) {
		s.redirectWith(w, r, redirect, "error", "invalid_request", state)
		return
	}
	resource, ok := s.resource(q.Get("resource"))
	if !ok {
		s.redirectWith(w, r, redirect, "error", "invalid_target", state)
		return
	}
	scope := cmp.Or(q.Get("scope"), scopeTools)
	if scope != scopeTools {
		s.redirectWith(w, r, redirect, "error", "invalid_scope", state)
		return
	}
	flowID, binding, err := randomPair()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	flow := store.Flow{
		ID: flowID, ClientID: client.ID, RedirectURI: redirect, State: state,
		Challenge: q.Get("code_challenge"), Scope: scope, Resource: resource,
		BindingHash: hashValue(binding),
	}
	if !resolved.initialCacheExpiry.IsZero() {
		// SaveFlow checks the current callback if another request saved this ID first.
		if err := s.db.SaveCIMDClient(r.Context(), client, resolved.initialCacheExpiry, 0); err != nil && !errors.Is(err, store.ErrCIMDChanged) {
			oauthError(w, http.StatusInternalServerError, "server_error")
			return
		}
	}
	if err := s.db.SaveFlow(r.Context(), flow); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			oauthError(w, http.StatusBadRequest, "invalid_request")
		} else {
			oauthError(w, http.StatusInternalServerError, "server_error")
		}
		return
	}
	s.setBindingCookie(w, flowID, binding, 600)
	s.log.InfoContext(r.Context(), "oauth authorization started", "event", "audit", "audit_type", "oauth.authorize", "client_id", client.ID, "outcome", "started")
	s.renderLogin(w, r, flow, binding, "", false)
}

func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, flow store.Flow, csrf string) {
	client, err := s.db.Client(r.Context(), flow.ClientID)
	if err != nil && !authorizationDenied(err) {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	if err != nil || !s.acceptsRedirect(client, flow.RedirectURI) {
		oauthError(w, http.StatusForbidden, "access_denied")
		return
	}
	summaries, err := s.db.OwnedDeviceSummaries(r.Context(), flow.UserID)
	if err != nil {
		if authorizationDenied(err) {
			oauthError(w, http.StatusForbidden, "access_denied")
		} else {
			oauthError(w, http.StatusInternalServerError, "server_error")
		}
		return
	}
	loc := i18n.FromRequestOr(r, i18n.En)
	devices := make([]consentDeviceView, 0, len(summaries))
	for _, item := range summaries {
		if !item.Enabled {
			continue
		}
		aria := strings.ReplaceAll(i18n.T(loc, "oauth.consent.visibility_device_aria"), "{id}", item.ID)
		devices = append(devices, consentDeviceView{
			ID:             item.ID,
			Description:    item.Description,
			VisibilityAria: aria,
			DefaultHidden:  item.MCPHidden,
			DefaultChecked: !item.MCPHidden,
		})
	}
	nonce, err := randomValue()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	var clientHost string
	if clientURL, err := url.Parse(client.ID); err == nil && clientURL.Scheme == "https" {
		clientHost = clientURL.Hostname()
	}
	callback, err := url.Parse(flow.RedirectURI)
	secureHeaders(w)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-"+nonce+"'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	// Preserve the form submission's Origin without sending the consent page URL.
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pages.ExecuteTemplate(w, "consent.html", consentPageData{
		Lang: loc, FlowID: flow.ID, CSRF: csrf, ScriptNonce: nonce,
		Name: client.Name, ClientHost: clientHost, RedirectURI: flow.RedirectURI,
		Loopback:       err == nil && clientHost != "" && isLoopback(callback.Hostname()),
		ShowScaleTools: len(devices) >= 8,
		Devices:        devices,
	})
}

func (s *Server) acceptsRedirect(client store.Client, raw string) bool {
	return s.ValidRedirectURI(raw) && client.MatchesRedirectURI(raw)
}

func (s *Server) bindingCookieName(flowID string) string {
	name := "rmcp_oauth_bind_" + flowID
	if strings.HasPrefix(s.cfg.BaseURL, "https://") {
		return "__Host-" + name
	}
	return name
}

func (s *Server) setBindingCookie(w http.ResponseWriter, flowID, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: s.bindingCookieName(flowID), Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: strings.HasPrefix(s.cfg.BaseURL, "https://"), SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) readBinding(r *http.Request, flowID string) string {
	cookie, err := r.Cookie(s.bindingCookieName(flowID))
	if err != nil || !validRandom(cookie.Value) {
		return ""
	}
	return cookie.Value
}

func authorizationDenied(err error) bool {
	return errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrNotFound)
}

func (s *Server) flowForm(w http.ResponseWriter, r *http.Request, action string) (url.Values, string) {
	fail := func(status int, code string) (url.Values, string) {
		if action != "consent" {
			s.auditLogin(r, action, "denied", store.Flow{}, "", code)
		}
		oauthError(w, status, code)
		return nil, ""
	}
	if !s.sameOrigin(r) {
		return fail(http.StatusForbidden, "access_denied")
	}
	form := parseForm(w, r)
	flowID, csrf := form.Get("flow_id"), form.Get("csrf_token")
	if !validRandom(flowID) || !validRandom(csrf) ||
		action == "consent" && form.Get("decision") != "allow" && form.Get("decision") != "deny" {
		return fail(http.StatusBadRequest, "invalid_request")
	}
	// Consent checks its single-use CSRF token in the store transaction.
	binding := s.readBinding(r, flowID)
	if binding == "" || action != "consent" && !equalHash(loginCSRF(flowID, binding), csrf) {
		return fail(http.StatusForbidden, "access_denied")
	}
	return form, binding
}

func parseConsentDeviceScope(form url.Values) (device.DeviceScope, bool) {
	mode := form.Get("scope_mode")
	if mode != device.DeviceScopeAll && mode != device.DeviceScopeSelected {
		return device.DeviceScope{}, false
	}
	checked := make(map[string]bool)
	visibilities := make(map[string]string)
	for key := range form {
		switch {
		case key == "flow_id" || key == "csrf_token" || key == "decision" || key == "scope_mode":
		case strings.HasPrefix(key, "device_"):
			id := strings.TrimPrefix(key, "device_")
			if !device.ValidDeviceID(id) || form.Get(key) != "1" {
				return device.DeviceScope{}, false
			}
			checked[id] = true
		case strings.HasPrefix(key, "visibility_"):
			id := strings.TrimPrefix(key, "visibility_")
			vis := form.Get(key)
			if !device.ValidDeviceID(id) ||
				(vis != device.VisibilityInherit && vis != device.VisibilityVisible && vis != device.VisibilityHidden) {
				return device.DeviceScope{}, false
			}
			visibilities[id] = vis
		default:
			return device.DeviceScope{}, false
		}
	}
	scope := device.DeviceScope{
		Mode:    mode,
		Devices: make(map[string]device.DeviceScopeRule),
	}
	if mode == device.DeviceScopeSelected {
		for id := range checked {
			scope.Devices[id] = device.DeviceScopeRule{
				Visibility: cmp.Or(visibilities[id], device.VisibilityInherit),
			}
		}
	} else {
		for id := range checked {
			scope.Devices[id] = device.DeviceScopeRule{Visibility: device.VisibilityInherit}
		}
		for id, vis := range visibilities {
			scope.Devices[id] = device.DeviceScopeRule{Visibility: vis}
		}
	}
	return scope, true
}

func (s *Server) consent(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, http.MethodPost) {
		return
	}
	form, binding := s.flowForm(w, r, "consent")
	if form == nil {
		return
	}
	allow := form.Get("decision") == "allow"
	var scope device.DeviceScope
	if allow {
		var ok bool
		scope, ok = parseConsentDeviceScope(form)
		if !ok {
			oauthError(w, http.StatusBadRequest, "invalid_request")
			return
		}
	}
	flowID := form.Get("flow_id")
	code, err := randomValue()
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error")
		return
	}
	flow, err := s.db.Consent(r.Context(), flowID, hashValue(binding), hashValue(form.Get("csrf_token")), hashValue(code), allow, scope)
	if err != nil {
		if authorizationDenied(err) {
			oauthError(w, http.StatusForbidden, "access_denied")
		} else {
			oauthError(w, http.StatusInternalServerError, "server_error")
		}
		return
	}
	s.setBindingCookie(w, flowID, "", -1)
	if !s.ValidRedirectURI(flow.RedirectURI) {
		oauthError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !allow {
		s.log.InfoContext(r.Context(), "oauth consent denied", "event", "audit", "audit_type", "oauth.authorize",
			"client_id", flow.ClientID, "user_id", flow.UserID, "owner_user_id", flow.UserID, "auth_type", "oauth", "outcome", "denied", "error_code", "access_denied")
		s.redirectWith(w, r, flow.RedirectURI, "error", "access_denied", flow.State)
		return
	}
	s.log.InfoContext(r.Context(), "oauth consent granted", "event", "audit", "audit_type", "oauth.authorize",
		"client_id", flow.ClientID, "user_id", flow.UserID, "owner_user_id", flow.UserID, "auth_type", "oauth", "outcome", "ok")
	s.redirectWith(w, r, flow.RedirectURI, "code", code, flow.State)
}
