package console

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func oidcDiscovery(t *testing.T, calls *atomic.Int64) string {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		if calls != nil {
			calls.Add(1)
		}
		issuer := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	t.Cleanup(idp.Close)
	return idp.URL
}

func TestOIDCLoginStartStopsBeforeIssuingAnotherFlow(t *testing.T) {
	t.Setenv("REMOTE_MCP_OIDC_SECRET_LOGIN_TEST", "secret")
	db := storetest.Open(t)
	issuer := oidcDiscovery(t, nil)
	service := oidc.NewService(db, nil, true, oidc.ProtectedEndpoints{})
	_, err := service.SaveProvider(t.Context(), oidc.SaveProviderRequest{Provider: store.OIDCProvider{
		ID: "example", DisplayName: "Example", Issuer: issuer, ClientID: "client", ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_LOGIN_TEST",
		Scopes: []string{"openid"}, Enabled: true, EnabledForConsole: true,
	}})
	testutil.NoError(t, err)
	s := &Server{
		cfg:            Config{Origin: "https://console.example.test"},
		authMode:       "builtin",
		db:             db,
		oidc:           service,
		oidcLoginLimit: newOIDCIPLimiter(oidcLoginPerIP, oidcLoginGlobal),
	}
	names := make(map[string]bool)
	var issued *http.Cookie
	for i := 0; i < oidcLoginPerIP; i++ {
		r := httptest.NewRequest(http.MethodGet, "/auth/oidc/example/start", nil)
		r.RemoteAddr = "198.51.100.1:1234"
		w := httptest.NewRecorder()
		s.handleAuthRoute(w, r)
		if w.Code != http.StatusFound || len(w.Result().Cookies()) != 1 || w.Header().Get("Location") == "" {
			t.Fatalf("start %d: status=%d, headers=%v, body=%s", i, w.Code, w.Header(), w.Body.String())
		}
		name := w.Result().Cookies()[0].Name
		testutil.Requiref(t, !names[name], "duplicate flow cookie name %q", name)
		names[name] = true
		if issued == nil {
			issued = w.Result().Cookies()[0]
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/example/start", nil)
	r.RemoteAddr = "198.51.100.1:1234"
	w := httptest.NewRecorder()
	s.handleAuthRoute(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Location") != "" {
		t.Fatalf("limited start created a flow: status=%d, headers=%v", w.Code, w.Header())
	}
	state := strings.TrimPrefix(issued.Name, s.cookieName("oidc_"))
	if _, err := db.ConsumeOIDCFlow(t.Context(), "example", state, hashSessionID([]byte(issued.Value)), "", "", "", false); err != nil {
		t.Fatalf("successful start did not create a usable flow: %v", err)
	}
}

func TestOIDCLoginStartRateLimit(t *testing.T) {
	testOIDCQuota(t, "start", oidcLoginPerIP, oidcLoginGlobal, http.StatusForbidden)

	// A signed session cookie must not make a limited request reach the
	// session store. This server deliberately has no database.
	s := oidcQuotaServer(func() time.Time { return time.Unix(1_700_000_000, 0) })
	s.sessionKey = make([]byte, 32)
	for range oidcLoginPerIP {
		testutil.Require(t, s.oidcLoginLimit.Allow(s.now, "198.51.100.3").Allowed, "could not prefill IP quota")
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/example/start", nil)
	r.RemoteAddr = "198.51.100.3:1234"
	r.AddCookie(&http.Cookie{Name: s.sessionCookieName(), Value: signToken(s.sessionKey, sessionMACDomain, make([]byte, 32))})
	w := httptest.NewRecorder()
	s.handleAuthRoute(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("limited signed-session request reached the store: %d", w.Code)
	}
}

func TestOIDCCallbackRateLimit(t *testing.T) {
	testOIDCQuota(t, "callback", oidcCallbackPerIP, oidcCallbackGlobal, http.StatusBadRequest)
}

func oidcQuotaServer(now func() time.Time) *Server {
	limits := NewOIDCLimiters(nil)
	return &Server{
		cfg:      Config{Origin: "https://console.example.test", Now: now},
		authMode: "builtin", oidcLoginLimit: limits.login, oidcCallbackLimit: limits.callback,
	}
}

func testOIDCQuota(t *testing.T, route string, perIP, global, allowedStatus int) {
	t.Helper()
	clock := time.Unix(1_700_000_000, 0)
	now := func() time.Time { return clock }
	s := oidcQuotaServer(now)
	request := func(path, peer, forwarded string, json bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/auth/oidc/example/"+path, nil)
		r.RemoteAddr = peer + ":1234"
		r.Header.Set("X-Forwarded-For", forwarded)
		if json {
			r.Header.Set("Accept", "application/json")
		}
		w := httptest.NewRecorder()
		s.handleAuthRoute(w, r)
		if w.Code != want {
			t.Fatalf("%s from %s via %q: got %d, want %d", path, peer, forwarded, w.Code, want)
		}
		return w
	}
	for i := range perIP {
		request(route, "198.51.100.1", fmt.Sprintf("203.0.113.%d", i+1), false, allowedStatus)
	}
	w := request(route, "198.51.100.1", "203.0.113.200", true, http.StatusTooManyRequests)
	if w.Header().Get("Retry-After") != "2" || !strings.Contains(w.Body.String(), `"retryAfter":2`) || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("untrusted forwarded IP bypassed limit: %d %v %s", w.Code, w.Header(), w.Body.String())
	}
	request(route, "198.51.100.2", "", false, allowedStatus)
	if route == "callback" {
		if w.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("limited callback headers: %v", w.Header())
		}
		request("start", "198.51.100.1", "", false, http.StatusForbidden)
	}
	clock = clock.Add(2 * time.Second)
	request(route, "198.51.100.1", "", false, allowedStatus)

	s = oidcQuotaServer(now)
	trusted := []string{"192.0.2.0/24"}
	client := func(i int) string { return "203.0.113.1" }
	next, other := "203.0.113.1", "203.0.113.2"
	if route == "callback" {
		trusted = append(trusted, "10.0.0.0/8")
		client = func(i int) string { return fmt.Sprintf("198.18.0.%d, 203.0.113.1, 10.0.0.1", i+1) }
		next, other = "198.18.1.1, 203.0.113.1, 10.0.0.1", "203.0.113.2, 10.0.0.1"
	}
	s.proxies, _ = authlimit.NewTrustedProxyResolver(trusted)
	for i := range perIP {
		request(route, "192.0.2.1", client(i), false, allowedStatus)
	}
	request(route, "192.0.2.1", next, false, http.StatusTooManyRequests)
	request(route, "192.0.2.1", other, false, allowedStatus)

	s = oidcQuotaServer(now)
	for i := range global {
		request(route, fmt.Sprintf("198.18.%d.%d", i/256, i%256), "", false, allowedStatus)
	}
	request(route, "203.0.113.1", "", false, http.StatusTooManyRequests)
	clock = clock.Add(time.Minute)
	request(route, "203.0.113.1", "", false, allowedStatus)
}

func TestOIDCLimitedCallbackPreservesFlow(t *testing.T) {
	db := storetest.Open(t)
	provider, err := db.SaveOIDCProvider(t.Context(), store.OIDCProvider{
		ID: "example", DisplayName: "Example", Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_EXAMPLE", Scopes: []string{"openid"}, GroupsClaim: "groups",
		UsernameClaim: "preferred_username", Enabled: true, EnabledForConsole: true,
	}, 0, nil, store.SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	state, binding := randomToken(), randomToken()
	_, err = db.CreateOIDCFlow(t.Context(), store.OIDCFlow{
		ID: "test-flow", Purpose: "login", ProviderID: provider.ID, BindingHash: hashSessionID([]byte(binding)),
		State: state, Nonce: "nonce", PKCEVerifier: "verifier", NextPath: "/account",
		ProviderVersion: provider.ConfigVersion, ExpiresAt: time.Now().Add(oidcFlowTTL),
	}, false)
	testutil.NoError(t, err)
	s := &Server{
		cfg:               Config{Origin: "https://console.example.test"},
		authMode:          "builtin",
		db:                db,
		oidc:              oidc.NewService(db, nil, true, oidc.ProtectedEndpoints{}),
		oidcCallbackLimit: newOIDCIPLimiter(oidcCallbackPerIP, oidcCallbackGlobal),
	}
	for i := 0; i < oidcCallbackPerIP; i++ {
		r := httptest.NewRequest(http.MethodGet, "/auth/oidc/example/callback", nil)
		r.RemoteAddr = "198.51.100.1:1234"
		w := httptest.NewRecorder()
		s.handleAuthRoute(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("callback %d: %d", i, w.Code)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/oidc/example/callback?code=example&state="+state, nil)
	r.RemoteAddr = "198.51.100.1:1234"
	r.AddCookie(&http.Cookie{Name: s.oidcCookieName(state), Value: binding})
	w := httptest.NewRecorder()
	s.handleAuthRoute(w, r)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("limited callback changed the browser binding: %d %v", w.Code, w.Header())
	}
	if _, err := db.ConsumeOIDCFlow(t.Context(), provider.ID, state, hashSessionID([]byte(binding)), "", "", "", false); err != nil {
		t.Fatalf("limited callback consumed the flow: %v", err)
	}
}

func TestOIDCReauthenticationRequiresBuiltinMode(t *testing.T) {
	request := func(mode string) *httptest.ResponseRecorder {
		s := &Server{authMode: mode}
		r := httptest.NewRequest(http.MethodPost, "/api/account/reauth/oidc/example", strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfo{userID: "user"}))
		w := httptest.NewRecorder()
		s.reauthenticateOIDC(w, r)
		return w
	}
	if got := request("proxy_header").Code; got != http.StatusNotFound {
		t.Fatalf("proxy_header reauthentication status = %d", got)
	}
	if got := request("builtin").Code; got != http.StatusForbidden {
		t.Fatalf("builtin reauthentication did not reach OIDC handling: %d", got)
	}
}

func TestProxyOIDCBindingUsesConfirmedActorInFlow(t *testing.T) {
	t.Setenv("REMOTE_MCP_OIDC_SECRET_BIND_TEST", "fixture-secret")
	db := storetest.Open(t)
	testutil.NoError(t, db.SetConsoleAuthMode("proxy_header"))
	admin, err := db.BootstrapAdmin(t.Context(), store.User{DisplayName: "Admin", ProxyUsername: "operator"})
	testutil.NoError(t, err)
	issuer := oidcDiscovery(t, nil)
	service := oidc.NewService(db, nil, true, oidc.ProtectedEndpoints{})
	_, err = service.SaveProvider(t.Context(), oidc.SaveProviderRequest{Provider: store.OIDCProvider{
		ID: "example", Issuer: issuer, DisplayName: "Example", ClientID: "client", ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_BIND_TEST",
		Scopes: []string{"openid"}, Enabled: true, EnabledForConsole: true,
	}})
	testutil.NoError(t, err)
	s := &Server{
		cfg: Config{Origin: "https://console.example.test"}, authMode: "proxy_header", proxyHeader: "Remote-User",
		db: db, oidc: service, oidcAccountLimit: newOIDCAccountLimiter(), log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	handler := s.protect(accountAdminMux(s))
	start := func(body string, confirmed bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, s.cfg.Origin+"/api/account/oidc/example/bind", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Remote-User", admin.ProxyUsername)
		r.Header.Set("Origin", s.cfg.Origin)
		r.Header.Set("Content-Type", "application/json")
		if confirmed {
			r.Header.Set(reauthConfirmHeader, "1")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	w := start(`{"next":"/account"}`, false)
	if w.Code != http.StatusForbidden || w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Body.String(), `"code":"reauth_required"`) {
		t.Fatalf("unconfirmed binding: %d %s", w.Code, w.Body.String())
	}
	w = start(`{"reauthConfirm":true}`, true)
	if w.Code != http.StatusBadRequest || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("legacy binding DTO accepted: %d %s", w.Code, w.Body.String())
	}
	w = start(`{"next":"/account"}`, true)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusOK || len(cookies) != 1 || !strings.Contains(w.Body.String(), `"location":"`+issuer+`/authorize?`) {
		t.Fatalf("confirmed binding: %d %s", w.Code, w.Body.String())
	}
	state := strings.TrimPrefix(cookies[0].Name, s.cookieName("oidc_"))
	flow, err := db.ConsumeOIDCFlow(t.Context(), "example", state, hashSessionID([]byte(cookies[0].Value)), admin.ID, "", admin.ProxyUsername, false)
	if err != nil || flow.Purpose != "bind" || flow.NextPath != "/account" {
		t.Fatalf("binding flow: purpose=%q next=%q err=%v", flow.Purpose, flow.NextPath, err)
	}
}

func TestLoginPageRendersOIDCProviderSecondaryButtonsAndDivider(t *testing.T) {
	t.Setenv("REMOTE_MCP_OIDC_SECRET_LOGIN_UI_TEST", "secret")
	db := storetest.Open(t)
	testutil.NoError(t, db.SetConsoleAuthMode("builtin"))
	_, err := db.BootstrapAdmin(t.Context(), store.User{Username: "admin", DisplayName: "Admin", PasswordHash: dummyPasswordHash, Role: "admin", Status: "active"})
	testutil.NoError(t, err)
	issuer := oidcDiscovery(t, nil)
	service := oidc.NewService(db, nil, true, oidc.ProtectedEndpoints{})
	_, err = service.SaveProvider(t.Context(), oidc.SaveProviderRequest{Provider: store.OIDCProvider{
		ID: "sso", DisplayName: "Corporate SSO", Issuer: issuer, ClientID: "client", ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_LOGIN_UI_TEST",
		Scopes: []string{"openid"}, Enabled: true, EnabledForConsole: true,
	}})
	testutil.NoError(t, err)
	s := &Server{
		cfg:        Config{Origin: "https://console.example.test"},
		authMode:   "builtin",
		db:         db,
		oidc:       service,
		sessionKey: make([]byte, 32),
	}
	s.hasUsers.Store(true)

	r := httptest.NewRequest(http.MethodGet, "/auth/login?next=%2Fpolicies%3Fdevice%3Dpc", nil)
	r.Header.Set("Accept-Language", "zh-CN")
	w := httptest.NewRecorder()
	s.handleAuthRoute(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("login page status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	for _, needle := range []string{
		`<div class="divider">或通过以下身份登录</div>`,
		`<a class="btn-secondary" href="/auth/oidc/sso/start?next=%2Fpolicies%3Fdevice%3Dpc">Corporate SSO</a>`,
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("login page missing %q: %s", needle, body)
		}
	}
}
