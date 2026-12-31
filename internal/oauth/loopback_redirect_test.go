package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestLoopbackRedirectUsesAndBindsActualPort(t *testing.T) {
	for _, tc := range []struct {
		name       string
		registered string
		requested  string
		otherPort  string
	}{
		{"IPv4 with omitted registration port", "http://127.0.0.1", "http://127.0.0.1:50001", "http://127.0.0.1:50002"},
		{"IPv6 with explicit registration port", "http://[::1]:40001", "http://[::1]:50001", "http://[::1]:50002"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const callback = "/client/call%62ack?view=compact&mode=a%2Bb"
			fixture := revocationTestServer(t, false)
			cfg := fixture.cfg
			cfg.AllowLoopbackRedirects = true
			s, err := New(t.Context(), cfg, fixture.db, fixture.log)
			testutil.NoError(t, err)
			registration, err := json.Marshal(registrationRequest{
				Name: "Native client", AuthMethod: "none", GrantTypes: []string{"authorization_code"}, ResponseTypes: []string{"code"},
				RedirectURIs: []string{tc.registered + callback, tc.registered + "/login", "http://localhost:40001" + callback, testRedirect},
			})
			testutil.NoError(t, err)
			w := performRegistration(s, "application/json", string(registration))
			if w.Code != http.StatusCreated {
				t.Fatalf("register native client: %d, %s", w.Code, w.Body.String())
			}
			var client struct {
				ID string `json:"client_id"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &client); err != nil || client.ID == "" {
				t.Fatalf("read native client ID: %v", err)
			}
			authorize := func(server *Server, uri string) *httptest.ResponseRecorder {
				q := authorizeValues(s)
				q.Set("client_id", client.ID)
				q.Set("redirect_uri", uri)
				return authorizeRequest(server, q)
			}
			for _, uri := range []string{
				tc.requested + "/client/callback?view=compact&mode=a%2Bb",
				tc.requested + "/client/call%62ack?mode=a%2Bb&view=compact",
				tc.requested + "/login?",
				"http://localhost:50001" + callback,
				"https://" + testRedirectHost + ":50001/callback",
				"http://192.0.2.10:50001" + callback,
			} {
				assertOAuthError(t, authorize(s, uri), http.StatusBadRequest, "invalid_request")
			}
			f := loginFromResponse(t, s, authorize(s, tc.requested+callback))
			target := f.approve(t, f.login(testPassword))
			actual, err := url.Parse(tc.requested + callback)
			testutil.NoError(t, err)
			q := target.Query()
			if !strings.HasPrefix(target.RawQuery, actual.RawQuery+"&") {
				t.Fatalf("consent rewrote the registered query %q", actual.RawQuery)
			}
			if target.Scheme != actual.Scheme || target.Host != actual.Host || target.EscapedPath() != actual.EscapedPath() ||
				q.Get("mode") != "a+b" || q.Get("view") != "compact" || q.Get("iss") != s.cfg.BaseURL || q.Get("state") != authorizeValues(s).Get("state") || q.Get("code") == "" {
				t.Fatal("consent callback did not keep the chosen port and authorization parameters")
			}
			exchange := url.Values{"client_id": {client.ID}, "grant_type": {"authorization_code"}, "code": {q.Get("code")},
				"code_verifier": {strings.Repeat("v", 43)}, "redirect_uri": {tc.otherPort + callback}}
			assertOAuthError(t, f.post("/oauth/token", exchange, f.cookie, s.cfg.BaseURL), http.StatusBadRequest, "invalid_grant")
			exchange.Set("redirect_uri", tc.requested+callback)
			tokens := assertRevocationTokenResponse(t, f.post("/oauth/token", exchange, f.cookie, s.cfg.BaseURL), http.StatusOK)
			exchange.Set("redirect_uri", tc.otherPort+callback)
			assertOAuthError(t, f.post("/oauth/token", exchange, f.cookie, s.cfg.BaseURL), http.StatusBadRequest, "invalid_grant")
			if _, err := s.Authenticate(t.Context(), tokens.Access); err != nil {
				t.Fatalf("request with a different port changed the Grant: %v", err)
			}
			cfg.AllowLoopbackRedirects = false
			disabled, err := New(t.Context(), cfg, fixture.db, fixture.log)
			testutil.NoError(t, err)
			assertOAuthError(t, authorize(disabled, tc.requested+callback), http.StatusBadRequest, "invalid_request")
		})
	}
}
