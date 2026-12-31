package apitest

import (
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestNewAllowsLoopbackOrigin(t *testing.T) {
	newFixture(t, func(cfg *console.Config) {
		cfg.Origin = "http://127.0.0.1:8083"
	})
}

func assertConsoleProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	requireStatus(t, w, status)
	media, _, err := mime.ParseMediaType(w.Header().Get("Content-Type"))
	if err != nil || media != "application/problem+json" {
		t.Fatalf("problem media type: %q", w.Header().Get("Content-Type"))
	}
	var problem console.Problem
	testutil.NoError(t, json.Unmarshal(w.Body.Bytes(), &problem))
	if problem.Status != status || problem.Code != code || problem.Type != "urn:rmcp:problem:"+code || problem.Title == "" {
		t.Fatalf("problem details: %+v", problem)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("problem is cacheable: %v", w.Header())
	}
}

func newConsoleRequest(method, path, body string) *http.Request {
	r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Remote-User", "alice")
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		r.Header.Set("Content-Type", "application/json")
		fallthrough
	case http.MethodDelete:
		r.Header.Set("Origin", origin)
	}
	return r
}

func TestConsoleServesNonceBoundAppShell(t *testing.T) {
	f := newFixture(t, func(cfg *console.Config) {
		cfg.Assets = fstest.MapFS{"app.js": {Data: []byte("start();")}}
	})
	asset := f.request(http.MethodGet, "/assets/app.js", nil)
	requireStatus(t, asset, http.StatusOK)
	if asset.Body.String() != "start();" || asset.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("static asset: %v %q", asset.Header(), asset.Body)
	}
	denied := f.request(http.MethodGet, "/assets/app.js", nil, func(r *http.Request) { r.Header.Del("Remote-User") })
	requireStatus(t, denied, http.StatusForbidden)
	testutil.Require(t, denied.Header().Get("Cache-Control") == "no-store", "unauthenticated asset response is cacheable")

	const description = "private-device-description"
	f.create(t, "pc", description)
	policyNonce := regexp.MustCompile(`(?:^|;\s*)script-src 'nonce-([^']+)' 'strict-dynamic'(?:;|$)`)
	extScript := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	eventHandler := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	nonces := make(map[string]bool)
	for _, path := range []string{"/admin/dashboard", "/devices", "/policies", "/approvals", "/grants", "/admin/maintenance", "/devices/token/unknown", "/tokens/secret/unknown"} {
		w := f.request(http.MethodGet, path, nil)
		requireStatus(t, w, http.StatusOK)
		headers := w.Header()
		csp := headers.Get("Content-Security-Policy")
		nonce := policyNonce.FindStringSubmatch(csp)
		referrerPolicy := "strict-origin"
		if strings.Contains(path, "/unknown") {
			referrerPolicy = "no-referrer"
		}
		if !strings.HasPrefix(headers.Get("Content-Type"), "text/html") || headers.Get("Cache-Control") != "no-store" ||
			headers.Get("Referrer-Policy") != referrerPolicy || headers.Get("X-Content-Type-Options") != "nosniff" ||
			headers.Get("X-Frame-Options") != "DENY" || len(nonce) != 2 ||
			!strings.Contains(csp, "form-action 'self'") || !strings.Contains(csp, "connect-src 'self'") {
			t.Fatalf("console security headers are incomplete on %s: %v", path, headers)
		}
		testutil.Requiref(t, !nonces[nonce[1]], "console reused a CSP nonce on %s", path)
		nonces[nonce[1]] = true
		body := w.Body.String()
		scripts := extScript.FindAllStringSubmatch(body, -1)
		if !strings.Contains(body, `id="root"`) || strings.Contains(body, description) || len(scripts) == 0 || eventHandler.MatchString(body) {
			t.Fatalf("expected a static app shell on %s: %s", path, body)
		}
		hasExternal := false
		for _, script := range scripts {
			if !strings.Contains(script[1], `nonce="`+nonce[1]+`"`) {
				t.Fatalf("script must carry the current nonce on %s: %s", path, script[0])
			}
			if strings.Contains(script[1], `src=`) {
				if !strings.Contains(script[1], `src="/assets/`) || strings.TrimSpace(script[2]) != "" {
					t.Fatalf("external script must load from /assets/ with empty body on %s: %s", path, script[0])
				}
				hasExternal = true
			}
		}
		testutil.Requiref(t, hasExternal, "expected at least one external /assets/ script on %s", path)
	}
}

func TestConsoleAPISecurityPolicyAndNavigation(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/api/session", "/api/devices"} {
		w := f.request(http.MethodGet, path, nil)
		requireStatus(t, w, http.StatusOK)
		if csp := w.Header().Get("Content-Security-Policy"); csp != "default-src 'none'; frame-ancestors 'none'" {
			t.Fatalf("API security policy: %q", csp)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("API security headers missing: %v", w.Header())
		}
	}
	for _, path := range []string{"/api", "/api/missing"} {
		assertConsoleProblem(t, f.request(http.MethodGet, path, nil), http.StatusNotFound, "not_found")
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, newConsoleRequest(http.MethodPost, "/api/session", "{}"))
	assertConsoleProblem(t, w, http.StatusMethodNotAllowed, "method_not_allowed")
	if got := w.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("Allow = %q, want GET, HEAD", got)
	}
	for _, tc := range []struct {
		name string
		edit func(*http.Request)
	}{
		{"missing identity", func(r *http.Request) { r.Header.Del("Remote-User") }},
		{"multiple identities", func(r *http.Request) { r.Header.Add("Remote-User", "bob") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := f.request(http.MethodGet, "/api/session", nil, tc.edit)
			assertConsoleProblem(t, w, http.StatusForbidden, "forbidden")
		})
	}
	root := f.request(http.MethodGet, "/", nil)
	if root.Code != http.StatusSeeOther || root.Header().Get("Location") != "/devices" {
		t.Fatalf("root navigation changed: %d %v", root.Code, root.Header())
	}
}

func TestRetiredConsoleRoutes(t *testing.T) {
	f := newFixture(t)
	retired := map[string][]string{
		http.MethodGet: {
			"/dashboard", "/maintenance", "/api/devices/runtime/example", "/api/devices/releases/example",
			"/api/devices/config/example", "/api/devices/config/example/versions", "/api/devices/config/example/versions/1",
			"/api/devices/token/example", "/api/tokens/secret/example",
		},
		http.MethodPost: {
			"/auth/logout", "/devices/create", "/devices/example/description", "/devices/example/update", "/devices/example/rotate",
			"/devices/example/enabled", "/devices/example/visibility", "/devices/example/delete", "/versions/targets",
			"/grants/example/revoke", "/api/approvals/example", "/api/tokens/example/revoke", "/api/versions/compatible",
			"/api/devices/runtime/example", "/api/devices/config/example/check", "/api/devices/config/example/publish",
			"/api/devices/config/example/rollback", "/api/devices/config/example/adopt", "/api/devices/config/example/strip-unsupported",
			"/api/devices/example/config/publish",
			"/api/admin/maintenance/pause", "/api/admin/maintenance/resume", "/api/admin/maintenance/log-debug",
			"/api/admin/maintenance/log-info", "/api/admin/oidc-providers/example/delete",
		},
	}
	for method, paths := range retired {
		for _, path := range paths {
			t.Run(method+" "+path, func(t *testing.T) {
				r := retiredConsoleRequest(method, path)
				w := httptest.NewRecorder()
				f.handler.ServeHTTP(w, r)
				if strings.HasPrefix(path, "/api/") {
					assertConsoleProblem(t, w, http.StatusNotFound, "not_found")
				} else {
					requireStatus(t, w, http.StatusNotFound)
				}
			})
		}
	}
	for _, path := range []string{
		"/api/account/profile", "/api/account/password", "/api/admin/settings", "/api/admin/policies",
		"/api/admin/users/example/role", "/api/admin/users/example/status", "/api/admin/users/example/proxy-username",
		"/api/admin/oidc-providers/example", "/api/devices/example/config",
	} {
		t.Run("retired method "+path, func(t *testing.T) {
			w := httptest.NewRecorder()
			f.handler.ServeHTTP(w, retiredConsoleRequest(http.MethodPost, path))
			assertConsoleProblem(t, w, http.StatusMethodNotAllowed, "method_not_allowed")
			testutil.Require(t, w.Header().Get("Allow") != "", "method error is missing Allow")
		})
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, retiredConsoleRequest(http.MethodPost, "/policies"))
	requireStatus(t, w, http.StatusMethodNotAllowed)
	if got := w.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("policies Allow = %q, want GET, HEAD", got)
	}
}

func retiredConsoleRequest(method, path string) *http.Request {
	if method == http.MethodGet {
		return newConsoleRequest(method, path, "")
	}
	r := newConsoleRequest(method, path, "description=fixture")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestProxyModeDoesNotExposeSessionRevocation(t *testing.T) {
	f := newFixture(t)
	w := httptest.NewRecorder()
	r := newConsoleRequest(http.MethodPost, "/api/account/sessions/revoke-all", "{}")
	confirmReauth(r)
	f.handler.ServeHTTP(w, r)
	assertConsoleProblem(t, w, http.StatusNotFound, "not_found")
}

func TestDeviceSecretRequiresOwnedPOSTAndUsesConfiguredClock(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, func(cfg *console.Config) { cfg.Now = func() time.Time { return now } })
	call := func(method, path, body string, edit func(*http.Request)) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := newConsoleRequest(method, path, body)
		if edit != nil {
			edit(r)
		}
		f.handler.ServeHTTP(w, r)
		return w
	}
	issue := func(id string) (key, path string) {
		t.Helper()
		w := call(http.MethodPost, "/api/devices", `{"id":"`+id+`","description":"host"}`, nil)
		row := decodeJSON[struct{ SecretKey, SecretPath string }](t, w, http.StatusCreated)
		testutil.Requiref(t, row.SecretKey != "" && row.SecretPath == "/devices/token/"+row.SecretKey, "invalid device secret response: %+v", row)
		return row.SecretKey, row.SecretPath
	}
	key, path := issue("claim-test")
	claim := "/api/device-secrets/" + key + "/claim"
	shell := call(http.MethodGet, path, "", nil)
	requireStatus(t, shell, http.StatusOK)
	if referrer := shell.Header().Get("Referrer-Policy"); referrer != "no-referrer" {
		t.Fatalf("secret shell referrer policy = %q", referrer)
	}
	w := call(http.MethodGet, claim, "", nil)
	assertConsoleProblem(t, w, http.StatusMethodNotAllowed, "method_not_allowed")
	if w.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("claim Allow = %q, want POST", w.Header().Get("Allow"))
	}
	assertConsoleProblem(t, call(http.MethodPost, claim, `{"unknown":true}`, nil), http.StatusBadRequest, "invalid_request")
	w = call(http.MethodPost, claim, "{}", asBob)
	assertConsoleProblem(t, w, http.StatusNotFound, "token_unavailable")
	w = call(http.MethodPost, claim, "{}", nil)
	row := decodeJSON[struct{ DeviceID, Token string }](t, w, http.StatusOK)
	if row.DeviceID != "claim-test" || row.Token == "" || strings.Contains(shell.Body.String(), row.Token) ||
		w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("device claim returned an incorrect credential or referrer policy")
	}
	assertConsoleProblem(t, call(http.MethodPost, claim, "{}", nil), http.StatusNotFound, "token_unavailable")

	key, _ = issue("expired-test")
	now = now.Add(5 * time.Minute)
	assertConsoleProblem(t, call(http.MethodPost, "/api/device-secrets/"+key+"/claim", "{}", nil), http.StatusNotFound, "token_unavailable")
}

func TestCreateDeviceHidesConflictingID(t *testing.T) {
	f := newFixture(t)
	f.create(t, "taken", "Owned by Alice")
	w := httptest.NewRecorder()
	r := newConsoleRequest(http.MethodPost, "/api/devices", `{"id":"taken","description":"owned request"}`)
	r.Header.Set("Remote-User", "bob")
	f.handler.ServeHTTP(w, r)
	assertConsoleProblem(t, w, http.StatusConflict, "device_id_unavailable")
}
