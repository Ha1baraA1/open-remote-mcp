package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestNewDoesNotDiscoverOIDC(t *testing.T) {
	var requests atomic.Int32
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		http.Error(w, "unexpected network request", http.StatusInternalServerError)
	}))
	defer remote.Close()
	db := storetest.Open(t)
	cfg := testOAuthConfig(t)
	cfg.BaseURL, cfg.AllowInsecureHTTP = remote.URL, true
	_, err := New(t.Context(), cfg, db, nil)
	testutil.Requiref(t, err == nil, "construct without an OIDC provider: %v", err)
	if got := requests.Load(); got != 0 {
		t.Fatalf("construction made %d network requests", got)
	}
}

func TestDiscoveryRoutes(t *testing.T) {
	const base = "https://mcp.example.com"
	s := &Server{cfg: Config{BaseURL: base + "/"}}
	mux := http.NewServeMux()
	s.Routes(mux)
	resource := map[string]any{
		"resource": base + "/mcp", "authorization_servers": []any{base},
		"bearer_methods_supported": []any{"header"}, "scopes_supported": []any{"mcp:tools"},
	}
	server := map[string]any{
		"issuer": base, "authorization_endpoint": base + "/oauth/authorize",
		"token_endpoint": base + "/oauth/token", "registration_endpoint": base + "/oauth/register",
		"client_id_metadata_document_supported": true,
		"revocation_endpoint":                   base + "/oauth/revoke", "code_challenge_methods_supported": []any{"S256"},
		"grant_types_supported":    []any{"authorization_code", "refresh_token"},
		"response_types_supported": []any{"code"}, "scopes_supported": []any{"mcp:tools"},
		"token_endpoint_auth_methods_supported":          []any{"none", "client_secret_post", "client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":     []any{"none", "client_secret_post", "client_secret_basic"},
		"authorization_response_iss_parameter_supported": true,
	}
	for _, tc := range []struct {
		path string
		want map[string]any
	}{
		{"/.well-known/oauth-protected-resource", resource},
		{"/.well-known/oauth-protected-resource/mcp", resource},
		{"/.well-known/oauth-authorization-server", server},
		{"/.well-known/openid-configuration", server},
	} {
		t.Run(tc.path, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
			if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("GET: status=%d headers=%v", w.Code, w.Header())
			}
			var got map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("metadata=%v, want %v (error: %v)", got, tc.want, err)
			}
			w = httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodHead, tc.path, nil))
			if w.Code != http.StatusOK || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("HEAD: status=%d headers=%v body size=%d", w.Code, w.Header(), w.Body.Len())
			}
			w = httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tc.path, nil))
			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("POST: status=%d Allow=%q", w.Code, w.Header().Get("Allow"))
			}
		})
	}
}

func TestDiscoveryChallenge(t *testing.T) {
	want := `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"`
	if got := DiscoveryChallenge("https://mcp.example.com/"); got != want {
		t.Fatalf("challenge=%q, want %q", got, want)
	}
}

var testVerifier = strings.Repeat("v", 43)

func authorizeValues(s *Server) url.Values {
	digest := sha256.Sum256([]byte(testVerifier))
	return url.Values{
		"client_id": {"connector"}, "redirect_uri": {testRedirect}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
		"resource": {s.cfg.BaseURL + "/mcp"}, "scope": {scopeTools}, "state": {"client state +/"},
	}
}

func TestAuthorizeAndRegisterRejectWrongMethods(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		name, method, allow string
		handler             http.HandlerFunc
	}{
		{"authorize", http.MethodPost, http.MethodGet, s.authorize},
		{"register", http.MethodGet, http.MethodPost, s.register},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.handler(w, httptest.NewRequest(tc.method, "/", nil))
			assertOAuthError(t, w, http.StatusMethodNotAllowed, "invalid_request")
			if w.Header().Get("Allow") != tc.allow {
				t.Fatalf("Allow=%q, want %q", w.Header().Get("Allow"), tc.allow)
			}
		})
	}
}

func TestAuthorizeRejectsInvalidRequests(t *testing.T) {
	s := revocationTestServer(t, true)
	testutil.NoError(t, s.db.Register(t.Context(), store.Client{ID: "refresh-only", Name: "Refresh only", RedirectURIs: []string{testRedirect}, AuthMethod: "none", GrantTypes: []string{"refresh_token"}}, 10))
	for _, tc := range []struct {
		name     string
		mutate   func(url.Values)
		status   int
		oauthErr string
	}{
		{"unknown client", func(v url.Values) { v.Set("client_id", "unknown") }, http.StatusBadRequest, "invalid_request"},
		{"unregistered redirect", func(v url.Values) { v.Set("redirect_uri", "https://attacker.example/callback") }, http.StatusBadRequest, "invalid_request"},
		{"duplicate parameter", func(v url.Values) { v.Add("client_id", "connector") }, http.StatusBadRequest, "invalid_request"},
		{"unsafe state", func(v url.Values) { v.Set("state", "bad\nstate") }, http.StatusBadRequest, "invalid_request"},
		{"response type", func(v url.Values) { v.Set("response_type", "token") }, http.StatusFound, "unsupported_response_type"},
		{"response type without state", func(v url.Values) { v.Set("response_type", "token"); v.Del("state") }, http.StatusFound, "unsupported_response_type"},
		{"grant type", func(v url.Values) { v.Set("client_id", "refresh-only") }, http.StatusFound, "unauthorized_client"},
		{"PKCE method", func(v url.Values) { v.Set("code_challenge_method", "plain") }, http.StatusFound, "invalid_request"},
		{"PKCE challenge", func(v url.Values) { v.Set("code_challenge", "short") }, http.StatusFound, "invalid_request"},
		{"resource", func(v url.Values) { v.Set("resource", s.cfg.BaseURL+"/other") }, http.StatusFound, "invalid_target"},
		{"scope", func(v url.Values) { v.Set("scope", "other") }, http.StatusFound, "invalid_scope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := authorizeValues(s)
			tc.mutate(q)
			w := authorizeRequest(s, q)
			if w.Code != tc.status {
				t.Fatalf("status=%d, want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if tc.status == http.StatusFound {
				location, err := url.Parse(w.Header().Get("Location"))
				if err != nil || location.Scheme+"://"+location.Host+location.Path != testRedirect {
					t.Fatalf("error redirect=%q (%v)", w.Header().Get("Location"), err)
				}
				params := location.Query()
				if params.Get("error") != tc.oauthErr || params.Get("iss") != s.cfg.BaseURL || params.Get("state") != q.Get("state") || params.Has("state") != (q.Get("state") != "") {
					t.Fatalf("error redirect query=%v", params)
				}
			} else {
				assertOAuthError(t, w, tc.status, tc.oauthErr)
				if location := w.Header().Get("Location"); location != "" {
					t.Fatalf("error redirected to %q", location)
				}
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("error response is cacheable: %v", w.Header())
			}
		})
	}
}

func TestAuthorizeDistinguishesStoreFailure(t *testing.T) {
	s := revocationTestServer(t, true)
	testutil.NoError(t, s.db.Close())
	w := authorizeRequest(s, authorizeValues(s))
	assertOAuthError(t, w, http.StatusInternalServerError, "server_error")
}

func TestRedirectPolicyRequiresConfiguredHostsAndRejectsIssuerParameters(t *testing.T) {
	s := &Server{}
	testutil.Require(t, !s.ValidRedirectURI(testRedirect) && !s.ValidRedirectURI("http://[::1]:8080/callback"), "unconfigured redirect host was accepted")
	s.cfg.AllowedRedirectHosts = []string{testRedirectHost}
	s.cfg.AllowLoopbackRedirects = true
	for _, tc := range []struct {
		uri   string
		valid bool
	}{
		{testRedirect + "?client=1", true},
		{"https://" + testRedirectHost + ":65535/callback", true},
		{"https://" + testRedirectHost + ":65536/callback", false},
		{"https://[" + testRedirectHost + "]/callback", false},
		{"http://localhost/callback", true},
		{"http://127.0.0.1:8080/callback", true},
		{"http://[::1]:8080/callback", true},
		{"http://[::1]:65536/callback", false},
		{testRedirect + "?client=1&%69ss=https%3A%2F%2Fexample.org", false},
		{"http://[::1]:8080/callback?iss=https%3A%2F%2Fexample.org", false},
	} {
		if got := s.ValidRedirectURI(tc.uri); got != tc.valid {
			t.Errorf("ValidRedirectURI(%q) = %v, want %v", tc.uri, got, tc.valid)
		}
	}
}

func TestAuthorizeStartsBoundLoginFlow(t *testing.T) {
	s := revocationTestServer(t, true)
	q := authorizeValues(s)
	q.Del("scope") // The omitted scope defaults to mcp:tools.
	q.Set("resource", s.cfg.BaseURL+"/mcp/")
	w := authorizeRequest(s, q)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authorize: status=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	flowID := testHTMLAttribute(t, w.Body.String(), "input", "name", "flow_id", "value")
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-rmcp_oauth_bind_"+flowID || !validRandom(cookies[0].Value) || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].MaxAge != 600 {
		t.Fatalf("binding cookie=%+v", cookies)
	}
	flow, err := s.db.FlowByID(context.Background(), flowID, hashValue(cookies[0].Value))
	if err != nil || flow.ClientID != "connector" || flow.RedirectURI != testRedirect || flow.State != q.Get("state") || flow.Scope != scopeTools || flow.Resource != s.cfg.BaseURL+"/mcp" || flow.Challenge != q.Get("code_challenge") || flow.Phase != store.FlowLogin || flow.Revision != 0 || flow.OIDCProviderID != "" || flow.Nonce != "" {
		t.Fatalf("stored flow=%+v (%v)", flow, err)
	}
	if got := testHTMLAttribute(t, w.Body.String(), "input", "name", "csrf_token", "value"); got != loginCSRF(flowID, cookies[0].Value) {
		t.Fatal("login form CSRF did not bind to the browser cookie")
	}
}

func assertOAuthError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var response struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != status || response.Error != code {
		t.Fatalf("status=%d body=%s; want %d %s (%v)", w.Code, w.Body.String(), status, code, err)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("error response is cacheable: %v", w.Header())
	}
}

func tokenRequest(s *Server, values url.Values) *httptest.ResponseRecorder {
	return serveOAuth(s, formRequest(s.cfg.BaseURL+"/oauth/token", values))
}

func TestTokenRejectsInvalidRequests(t *testing.T) {
	s := revocationTestServer(t, true)
	testutil.NoError(t, s.db.Register(context.Background(), store.Client{ID: "code-only", Name: "Code only", RedirectURIs: []string{testRedirect}, AuthMethod: "none", GrantTypes: []string{"authorization_code"}}, 10))
	validRefresh := strings.Repeat("A", 43)
	for _, tc := range []struct {
		name, method, path, contentType string
		values                          url.Values
		status                          int
		oauthErr                        string
	}{
		{"wrong method", http.MethodGet, "/oauth/token", "", nil, http.StatusMethodNotAllowed, "invalid_request"},
		{"wrong content type", http.MethodPost, "/oauth/token", "application/json", url.Values{"client_id": {"connector"}}, http.StatusBadRequest, "invalid_request"},
		{"query parameter", http.MethodPost, "/oauth/token?client_id=connector", "application/x-www-form-urlencoded", url.Values{"grant_type": {"authorization_code"}}, http.StatusBadRequest, "invalid_request"},
		{"duplicate parameter", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector", "connector"}}, http.StatusBadRequest, "invalid_request"},
		{"unknown client", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"unknown"}}, http.StatusUnauthorized, "invalid_client"},
		{"public client with secret", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector"}, "client_secret": {"secret"}}, http.StatusUnauthorized, "invalid_client"},
		{"unsupported grant", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector"}, "grant_type": {"password"}}, http.StatusBadRequest, "unsupported_grant_type"},
		{"unauthorized grant", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"code-only"}, "grant_type": {"refresh_token"}}, http.StatusBadRequest, "unauthorized_client"},
		{"invalid target", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector"}, "grant_type": {"authorization_code"}, "resource": {s.cfg.BaseURL + "/wrong"}}, http.StatusBadRequest, "invalid_target"},
		{"malformed code", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector"}, "grant_type": {"authorization_code"}, "code": {"short"}, "code_verifier": {strings.Repeat("v", 43)}, "redirect_uri": {testRedirect}}, http.StatusBadRequest, "invalid_grant"},
		{"refresh scope", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector"}, "grant_type": {"refresh_token"}, "refresh_token": {validRefresh}, "scope": {"other"}}, http.StatusBadRequest, "invalid_scope"},
		{"unknown refresh token", http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{"client_id": {"connector"}, "grant_type": {"refresh_token"}, "refresh_token": {validRefresh}}, http.StatusBadRequest, "invalid_grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.values.Encode()))
			if tc.contentType != "" {
				r.Header.Set("Content-Type", tc.contentType)
			}
			w := httptest.NewRecorder()
			s.token(w, r)
			assertOAuthError(t, w, tc.status, tc.oauthErr)
			if tc.status == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") != `Basic realm="oauth"` {
				t.Fatalf("challenge=%q", w.Header().Get("WWW-Authenticate"))
			}
			if tc.status == http.StatusMethodNotAllowed && w.Header().Get("Allow") != http.MethodPost {
				t.Fatalf("Allow=%q", w.Header().Get("Allow"))
			}
		})
	}
}

func TestTokenCodeExchangeRejectsWrongPKCEWithoutConsumingCode(t *testing.T) {
	s := revocationTestServer(t, true)
	values := codeExchange(t, s, "connector")
	values.Set("client_id", "connector")
	values.Set("code_verifier", strings.Repeat("w", 43))
	values.Set("resource", s.cfg.BaseURL+"/mcp")
	assertOAuthError(t, tokenRequest(s, values), http.StatusBadRequest, "invalid_grant")
	values.Set("code_verifier", testVerifier)
	w := tokenRequest(s, values)
	var response struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Type    string `json:"token_type"`
		Scope   string `json:"scope"`
		Expires int    `json:"expires_in"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != http.StatusOK || response.Access == "" || !validRandom(response.Refresh) || response.Type != "Bearer" || response.Scope != scopeTools || response.Expires != int(s.cfg.AccessTokenTTL.Seconds()) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("code exchange: status=%d body=%s (%v)", w.Code, w.Body.String(), err)
	}
	identity, err := s.Authenticate(context.Background(), response.Access)
	if err != nil || identity.ClientID != "connector" || identity.UserID != testUser(t, s).ID || identity.UserEpoch != 1 {
		t.Fatalf("issued access token: identity=%+v (%v)", identity, err)
	}
	assertOAuthError(t, tokenRequest(s, values), http.StatusBadRequest, "invalid_grant")
}

func performRegistration(s *Server, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, s.cfg.BaseURL+"/oauth/register", strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	return serveOAuth(s, r)
}

func clientFormRequest(path string, form url.Values, method, clientID, secret string) *http.Request {
	if method != "client_secret_basic" {
		form.Set("client_id", clientID)
	}
	if method == "client_secret_post" {
		form.Set("client_secret", secret)
	}
	r := formRequest(path, form)
	if method == "client_secret_basic" {
		r.SetBasicAuth(clientID, secret)
	}
	return r
}

func TestRegisterClientsAndAuthenticate(t *testing.T) {
	for _, tc := range []struct {
		name, body, authMethod, clientName string
		grants                             []string
	}{
		{"default confidential", `{"redirect_uris":["` + testRedirect + `"]}`, "client_secret_basic", "OAuth client", []string{"authorization_code"}},
		{"public refreshable", `{"redirect_uris":["` + testRedirect + `"],"client_name":"Connector","token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"]}`, "none", "Connector", []string{"authorization_code", "refresh_token"}},
		{"confidential post", `{"redirect_uris":["` + testRedirect + `"],"token_endpoint_auth_method":"client_secret_post"}`, "client_secret_post", "OAuth client", []string{"authorization_code"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := revocationTestServer(t, true)
			w := performRegistration(s, "application/json; charset=utf-8", tc.body)
			var response struct {
				ID       string   `json:"client_id"`
				Secret   string   `json:"client_secret"`
				Name     string   `json:"client_name"`
				Auth     string   `json:"token_endpoint_auth_method"`
				Grants   []string `json:"grant_types"`
				Response []string `json:"response_types"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || w.Code != http.StatusCreated || !validRandom(response.ID) || response.Name != tc.clientName || response.Auth != tc.authMethod || !reflect.DeepEqual(response.Grants, tc.grants) || !reflect.DeepEqual(response.Response, []string{"code"}) {
				t.Fatalf("registration: status=%d body=%s (%v)", w.Code, w.Body.String(), err)
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("registration response is cacheable: %v", w.Header())
			}
			client, err := s.db.Client(context.Background(), response.ID)
			if err != nil || client.Name != response.Name || client.AuthMethod != tc.authMethod || !reflect.DeepEqual(client.RedirectURIs, []string{testRedirect}) || !reflect.DeepEqual(client.GrantTypes, tc.grants) {
				t.Fatalf("stored client=%+v (%v)", client, err)
			}
			if tc.authMethod == "none" {
				testutil.Require(t, response.Secret == "" && client.SecretHash == "", "public client received a secret")
			} else if !validRandom(response.Secret) || client.SecretHash != hashValue(response.Secret) || client.SecretHash == response.Secret {
				t.Fatal("confidential client secret was not issued and stored as a hash")
			}
			values := url.Values{"grant_type": {"unsupported"}}
			r := clientFormRequest("/oauth/token", values, response.Auth, response.ID, response.Secret)
			assertOAuthError(t, serveOAuth(s, r), http.StatusBadRequest, "unsupported_grant_type")
		})
	}
}

func TestRegisterRejectsInvalidMetadata(t *testing.T) {
	s := revocationTestServer(t, true)
	for _, tc := range []struct {
		name, contentType, body, oauthErr string
	}{
		{"duplicate field", "application/json", `{"redirect_uris":["` + testRedirect + `"],"client_name":"a","client_name":"b"}`, "invalid_client_metadata"},
		{"null field", "application/json", `{"redirect_uris":null}`, "invalid_client_metadata"},
		{"trailing JSON", "application/json", `{"redirect_uris":["` + testRedirect + `"]} {}`, "invalid_client_metadata"},
		{"missing redirect", "application/json", `{}`, "invalid_redirect_uri"},
		{"disallowed redirect", "application/json", `{"redirect_uris":["https://evil.example/callback"]}`, "invalid_redirect_uri"},
		{"duplicate redirect", "application/json", `{"redirect_uris":["` + testRedirect + `","` + testRedirect + `"]}`, "invalid_redirect_uri"},
		{"unsupported authentication", "application/json", `{"redirect_uris":["` + testRedirect + `"],"token_endpoint_auth_method":"private_key_jwt"}`, "invalid_client_metadata"},
		{"duplicate grant", "application/json", `{"redirect_uris":["` + testRedirect + `"],"grant_types":["authorization_code","authorization_code"]}`, "invalid_client_metadata"},
		{"missing authorization code grant", "application/json", `{"redirect_uris":["` + testRedirect + `"],"grant_types":["refresh_token"]}`, "invalid_client_metadata"},
		{"response type", "application/json", `{"redirect_uris":["` + testRedirect + `"],"response_types":["token"]}`, "invalid_client_metadata"},
		{"scope", "application/json", `{"redirect_uris":["` + testRedirect + `"],"scope":"other"}`, "invalid_client_metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertOAuthError(t, performRegistration(s, tc.contentType, tc.body), http.StatusBadRequest, tc.oauthErr)
		})
	}
	assertOAuthError(t, performRegistration(s, "text/plain", "{}"), http.StatusUnsupportedMediaType, "unsupported_media_type")
	clients, err := s.db.Clients(context.Background())
	testutil.Requiref(t, err == nil && len(clients) == 1 && clients[0].ID == "connector", "invalid registrations changed clients: %+v (%v)", clients, err)
}
