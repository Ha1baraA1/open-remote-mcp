package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/oidc"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOIDCProviderRowNeverIncludesStoredSecret(t *testing.T) {
	s := &Server{cfg: Config{Origin: "https://console.example.test", PublicURL: "https://public.example.test", OAuthEnabled: true}}
	p := store.OIDCProvider{
		ID: "example", DisplayName: "Example", Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecretEncrypted: "enc:v1:0Oahz6ES:must-not-appear", Scopes: []string{"openid"}, ConfigVersion: 4,
	}
	row := s.oidcProviderRow(p)
	raw, err := json.Marshal(row)
	testutil.NoError(t, err)
	if strings.Contains(string(raw), p.ClientSecretEncrypted) || !row.HasClientSecret {
		t.Fatalf("secret must only be represented by its status: %s", raw)
	}
	if len(row.RedirectURIs) != 2 || row.RedirectURIs[0] != "https://console.example.test/auth/oidc/example/callback" || row.RedirectURIs[1] != "https://public.example.test/oidc/example/callback" {
		t.Fatalf("unexpected callback URIs: %v", row.RedirectURIs)
	}
	s.cfg.OAuthEnabled = false
	if redirects := s.oidcProviderRow(p).RedirectURIs; len(redirects) != 1 {
		t.Fatalf("PAT-only mode must omit public callback: %v", redirects)
	}
}

func TestOIDCAdminJSONRejectsAmbiguousInput(t *testing.T) {
	for _, tc := range []struct {
		name, path, contentType, body string
		status                        int
	}{
		{"valid", "/api/admin/oidc-providers", "application/json", `{"providerId":"example"}`, http.StatusOK},
		{"reauth-in-body", "/api/admin/oidc-providers", "application/json", `{"reauthConfirm":true}`, http.StatusBadRequest},
		{"null", "/api/admin/oidc-providers", "application/json", `{"enabled":null}`, http.StatusBadRequest},
		{"duplicate", "/api/admin/oidc-providers", "application/json", `{"providerId":"one","providerID":"two"}`, http.StatusBadRequest},
		{"unknown", "/api/admin/oidc-providers", "application/json", `{"unknown":"value"}`, http.StatusBadRequest},
		{"multiple_objects", "/api/admin/oidc-providers", "application/json", `{} {}`, http.StatusBadRequest},
		{"query", "/api/admin/oidc-providers?x=1", "application/json", `{}`, http.StatusBadRequest},
		{"form", "/api/admin/oidc-providers", "application/x-www-form-urlencoded", `providerId=example`, http.StatusUnsupportedMediaType},
		{"oversized", "/api/admin/oidc-providers", "application/json", `{"clientSecret":"` + strings.Repeat("x", 64<<10) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.contentType)
			w := httptest.NewRecorder()
			var input oidcProviderInput
			ok := readOIDCProviderInput(w, r, &input)
			if ok != (tc.status == http.StatusOK) || w.Code != tc.status {
				t.Fatalf("ok=%v, status=%d, want %d", ok, w.Code, tc.status)
			}
		})
	}
}

// Mount the production routes with injectable authentication snapshots so stale
// role tests can exercise the transactional authorization check.
func accountAdminMux(s *Server) *http.ServeMux {
	mux := http.NewServeMux()
	for _, spec := range s.routes() {
		s.mount(mux, spec)
	}
	return mux
}

func adminOIDCUsers(t *testing.T) (*store.Store, store.User, store.User) {
	t.Helper()
	db := storetest.Open(t)
	testutil.NoError(t, db.SetConsoleAuthMode("proxy_header"))
	admin, err := db.BootstrapAdmin(t.Context(), store.User{DisplayName: "Admin", ProxyUsername: "actor"})
	testutil.NoError(t, err)
	user, err := db.CreateUser(t.Context(), store.User{DisplayName: "User", ProxyUsername: "user"})
	testutil.NoError(t, err)
	return db, admin, user
}

func TestOIDCProviderAdminAuthorizationAndCredentialHandling(t *testing.T) {
	db, admin, user := adminOIDCUsers(t)
	box, err := secretbox.NewKeyring(bytes.Repeat([]byte{1}, 32))
	testutil.NoError(t, err)
	var logs bytes.Buffer
	s := &Server{
		cfg:         Config{Origin: "https://console.example.test", PublicURL: "https://public.example.test", OAuthEnabled: true},
		authMode:    "proxy_header",
		proxyHeader: "Remote-User",
		oidc:        oidc.NewService(db, box, false, oidc.ProtectedEndpoints{}),
		log:         slog.New(slog.NewTextHandler(&logs, nil)),
	}
	mux := accountAdminMux(s)
	call := func(method, path, role string, confirmed bool, input any, headers ...func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		var body []byte
		if input != nil {
			var err error
			body, err = json.Marshal(input)
			testutil.NoError(t, err)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.cfg.Origin)
		if confirmed {
			r.Header.Set("X-Console-Reauth-Confirm", "1")
		}
		for _, modify := range headers {
			modify(r)
		}
		actor, claimedRole := admin, role
		if role == "user" || role == "stale-admin" {
			actor = user
		}
		if role == "stale-admin" {
			claimedRole = "admin"
		}
		r.Header.Set("Remote-User", actor.ProxyUsername)
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfo{user: actor.DisplayName, userID: actor.ID, proxyUsername: actor.ProxyUsername, role: claimedRole, userSessionEpoch: actor.SessionEpoch}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	input := oidcProviderInput{
		ProviderID: "example", DisplayName: "Example", Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecret: "private-secret-value", Scopes: []string{"openid"}, GroupsClaim: "groups", UsernameClaim: "preferred_username",
		Enabled: true, EnabledForConsole: true, EnabledForOAuth: true,
	}
	if got := call(http.MethodPost, "/api/admin/oidc-providers", "user", true, input); got.Code != http.StatusForbidden {
		t.Fatalf("non-admin create status = %d, body=%s", got.Code, got.Body.String())
	}
	if got := call(http.MethodPost, "/api/admin/oidc-providers", "admin", false, input); got.Code != http.StatusForbidden || !strings.Contains(got.Body.String(), `"mode":"proxy_header"`) {
		t.Fatalf("missing proxy confirmation status = %d, body=%s", got.Code, got.Body.String())
	}
	if got := call(http.MethodPost, "/api/admin/oidc-providers", "stale-admin", true, input); got.Code != http.StatusForbidden {
		t.Fatalf("stale admin role write: %d %s", got.Code, got.Body.String())
	}
	created := call(http.MethodPost, "/api/admin/oidc-providers", "admin", true, input)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", created.Code, created.Body.String())
	}
	var row struct {
		oidcProviderRow
		ETag string `json:"etag"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &row); err != nil || !row.HasClientSecret || row.ConfigVersion <= 0 {
		t.Fatalf("invalid create response: %s (%v)", created.Body.String(), err)
	}
	createdTag := created.Header().Get("ETag")
	if len(createdTag) < 2 || createdTag[0] != '"' || createdTag[len(createdTag)-1] != '"' || row.ETag != createdTag {
		t.Fatalf("create response is missing a strong ETag: %q", createdTag)
	}
	const providerPath = "/api/admin/oidc-providers/example"
	get := call(http.MethodGet, providerPath, "admin", false, nil)
	if get.Code != http.StatusOK || get.Header().Get("ETag") != createdTag || get.Body.String() != created.Body.String() {
		t.Fatalf("detail differs from created representation: %d %q %s", get.Code, get.Header().Get("ETag"), get.Body.String())
	}
	if got := call(http.MethodGet, providerPath, "user", false, nil); got.Code != http.StatusForbidden {
		t.Fatalf("non-admin detail status = %d, body=%s", got.Code, got.Body.String())
	}
	persisted, err := db.OIDCProvider(context.Background(), "example")
	testutil.Requiref(t, err == nil && strings.HasPrefix(persisted.ClientSecretEncrypted, "enc:v1:"), "secret was not encrypted: %v", err)
	listed := call(http.MethodGet, "/api/admin/oidc-providers", "admin", false, nil)
	if listed.Code != http.StatusOK {
		t.Fatalf("list status = %d, body=%s", listed.Code, listed.Body.String())
	}
	var inventory struct {
		Providers []struct {
			ETag string `json:"etag"`
		} `json:"providers"`
		CanEncryptSecrets bool `json:"canEncryptSecrets"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &inventory); err != nil || !inventory.CanEncryptSecrets || len(inventory.Providers) != 1 || inventory.Providers[0].ETag != createdTag {
		t.Fatalf("invalid list response: %s (%v)", listed.Body.String(), err)
	}
	if got := call(http.MethodGet, "/api/admin/oidc-providers", "user", false, nil); got.Code != http.StatusForbidden {
		t.Fatalf("non-admin list status = %d, body=%s", got.Code, got.Body.String())
	}
	for _, body := range []string{created.Body.String(), listed.Body.String(), get.Body.String(), logs.String()} {
		if strings.Contains(body, input.ClientSecret) || strings.Contains(body, persisted.ClientSecretEncrypted) {
			t.Fatal("credential leaked into a response or audit log")
		}
	}

	input.ClientSecret = ""
	input.ConfigVersion = row.ConfigVersion
	input.DisplayName = "Updated"
	updated := call(http.MethodPut, "/api/admin/oidc-providers/example", "admin", true, input)
	if updated.Code != http.StatusOK {
		t.Fatalf("update without replacement secret status = %d, body=%s", updated.Code, updated.Body.String())
	}
	if err := json.Unmarshal(updated.Body.Bytes(), &row); err != nil || row.ConfigVersion <= input.ConfigVersion {
		t.Fatalf("invalid update response: %s (%v)", updated.Body.String(), err)
	}
	updatedTag := updated.Header().Get("ETag")
	if updatedTag == "" || updatedTag == createdTag || row.ETag != updatedTag {
		t.Fatalf("updated representation kept an old or missing ETag: %q", updatedTag)
	}
	testutil.Require(t, !strings.Contains(updated.Body.String(), persisted.ClientSecretEncrypted), "update response leaked the encrypted credential")
	retained, err := db.OIDCProvider(context.Background(), "example")
	if err != nil || retained.ClientSecretEncrypted != persisted.ClientSecretEncrypted {
		t.Fatalf("unchanged issuer failed to retain the saved secret: %v", err)
	}
	input.DisplayName = "Stale update"
	for _, route := range []struct{ method, suffix string }{{http.MethodPut, ""}, {http.MethodPost, "/test"}} {
		got := call(route.method, "/api/admin/oidc-providers/example"+route.suffix, "admin", true, input)
		if got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), `"code":"conflict"`) {
			t.Fatalf("stale provider configuration (%s): status=%d, body=%s", route.suffix, got.Code, got.Body.String())
		}
	}
	input.ConfigVersion = row.ConfigVersion
	input.DisplayName = "Updated"
	input.Issuer = "https://other-issuer.example.test"
	for _, route := range []struct{ method, suffix string }{{http.MethodPut, ""}, {http.MethodPost, "/test"}} {
		got := call(route.method, "/api/admin/oidc-providers/example"+route.suffix, "admin", true, input)
		if got.Code != http.StatusBadRequest {
			t.Fatalf("changed issuer without new secret (%s): status=%d, body=%s", route.suffix, got.Code, got.Body.String())
		}
	}
	again, err := db.OIDCProvider(context.Background(), "example")
	if err != nil || again.ConfigVersion != row.ConfigVersion || again.DisplayName != row.DisplayName || again.Issuer != persisted.Issuer || again.ClientSecretEncrypted != persisted.ClientSecretEncrypted {
		t.Fatalf("rejected operations changed the saved configuration: %v", err)
	}
	if strings.Contains(logs.String(), "private-secret-value") || strings.Contains(logs.String(), persisted.ClientSecretEncrypted) {
		t.Fatal("audit log leaked a credential")
	}
	deleteWith := func(path string, validators ...string) *httptest.ResponseRecorder {
		return call(http.MethodDelete, path, "admin", true, nil, func(r *http.Request) {
			for _, value := range validators {
				r.Header.Add("If-Match", value)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		tags   []string
		status int
		code   string
	}{
		{"missing", nil, http.StatusPreconditionRequired, "precondition_required"},
		{"malformed", []string{`"unterminated`}, http.StatusBadRequest, "invalid_request"},
		{"wildcard mixed with tag", []string{`*, ` + updatedTag}, http.StatusBadRequest, "invalid_request"},
		{"opaque nonmatching tag", []string{`"other,item"`}, http.StatusPreconditionFailed, "precondition_failed"},
		{"weak tag", []string{`W/` + updatedTag}, http.StatusPreconditionFailed, "precondition_failed"},
		{"stale tag", []string{createdTag}, http.StatusPreconditionFailed, "precondition_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := deleteWith(providerPath, tc.tags...)
			if got.Code != tc.status || !strings.Contains(got.Body.String(), `"code":"`+tc.code+`"`) {
				t.Fatalf("conditional delete: %d %s, want %d %s", got.Code, got.Body.String(), tc.status, tc.code)
			}
		})
	}
	const subject = "linked-user"
	if _, err := db.ResolveOIDC(t.Context(), store.OIDCResolve{Purpose: "bind", ProviderID: again.ID, ProviderVersion: again.ConfigVersion,
		Issuer: again.Issuer, Subject: subject, UserID: admin.ID, ProxyUsername: admin.ProxyUsername, SessionEpoch: admin.SessionEpoch}); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{updatedTag, createdTag, "*"} {
		if got := deleteWith(providerPath, tag); got.Code != http.StatusConflict || !strings.Contains(got.Body.String(), `"code":"oidc_provider_in_use"`) {
			t.Fatalf("bound provider deletion with %q: %d %s", tag, got.Code, got.Body.String())
		}
	}
	actor := store.Actor{UserID: admin.ID, ProxyUsername: admin.ProxyUsername, SessionEpoch: admin.SessionEpoch, ProxyReauthConfirmed: true}
	testutil.NoError(t, db.UnlinkOIDCIdentity(t.Context(), again.Issuer, subject, actor))
	if got := deleteWith(providerPath, `W/`+updatedTag+`, "other,item"`, ` , `+updatedTag); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"noticeCode":"oidc_provider_deleted"`) {
		t.Fatalf("delete response: %d %s", got.Code, got.Body.String())
	}
	if got := deleteWith(providerPath, "*"); got.Code != http.StatusNotFound || !strings.Contains(got.Body.String(), `"code":"not_found"`) {
		t.Fatalf("missing provider deletion: %d %s", got.Code, got.Body.String())
	}
	input.ConfigVersion = 0
	input.ClientSecret = "replacement-secret"
	recreated := call(http.MethodPost, "/api/admin/oidc-providers", "admin", true, input)
	if recreated.Code != http.StatusCreated || recreated.Header().Get("ETag") == updatedTag {
		t.Fatalf("recreating provider reused the old ETag: %d %q", recreated.Code, recreated.Header().Get("ETag"))
	}
	if got := deleteWith(providerPath, updatedTag); got.Code != http.StatusPreconditionFailed {
		t.Fatalf("old tag deleted a recreated provider: %d %s", got.Code, got.Body.String())
	}
	if got := deleteWith(providerPath, "*"); got.Code != http.StatusOK {
		t.Fatalf("wildcard delete response: %d %s", got.Code, got.Body.String())
	}
}

func TestOIDCProviderAdminRequiresExplicitEnvironmentSecretReentry(t *testing.T) {
	t.Setenv("REMOTE_MCP_OIDC_SECRET_ADMIN_TEST", "upstream-secret")
	db, admin, user := adminOIDCUsers(t)
	var discoveries atomic.Int64
	issuer := oidcDiscovery(t, &discoveries)
	s := &Server{
		cfg:         Config{Origin: "https://console.example.test"},
		authMode:    "proxy_header",
		proxyHeader: "Remote-User",
		oidc:        oidc.NewService(db, nil, true, oidc.ProtectedEndpoints{}),
		log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	mux := accountAdminMux(s)
	request := func(method, path string, input oidcProviderInput, actor store.User) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(input)
		testutil.NoError(t, err)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.cfg.Origin)
		r.Header.Set("X-Console-Reauth-Confirm", "1")
		r.Header.Set("Remote-User", actor.ProxyUsername)
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfo{userID: actor.ID, proxyUsername: actor.ProxyUsername, role: "admin", userSessionEpoch: actor.SessionEpoch}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	input := oidcProviderInput{
		ProviderID: "example-env", DisplayName: "Example", Issuer: "http://127.0.0.1:1", ClientID: "client",
		ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_ADMIN_TEST", Scopes: []string{"openid"},
		GroupsClaim: "groups", UsernameClaim: "preferred_username", Enabled: true, EnabledForConsole: true,
		EnabledForOAuth: true,
	}
	created := request(http.MethodPost, "/api/admin/oidc-providers", input, admin)
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", created.Code, created.Body.String())
	}
	var row oidcProviderRow
	if err := json.Unmarshal(created.Body.Bytes(), &row); err != nil || row.ConfigVersion <= 0 {
		t.Fatalf("invalid create response: %s (%v)", created.Body.String(), err)
	}
	input.ConfigVersion = row.ConfigVersion
	input.Issuer = issuer
	for _, route := range []struct{ method, suffix string }{{http.MethodPut, ""}, {http.MethodPost, "/test"}} {
		result := request(route.method, "/api/admin/oidc-providers/example-env"+route.suffix, input, admin)
		if result.Code != http.StatusBadRequest {
			t.Fatalf("reused environment secret without confirmation (%s): status=%d, body=%s", route.suffix, result.Code, result.Body.String())
		}
	}
	input.ClientSecretReentered = true
	if result := request(http.MethodPost, "/api/admin/oidc-providers/example-env/test", input, user); result.Code != http.StatusForbidden || discoveries.Load() != 0 {
		t.Fatalf("stale admin role reached discovery: status=%d, calls=%d", result.Code, discoveries.Load())
	}
	const providerPath = "/api/admin/oidc-providers/example-env"
	if result := request(http.MethodPost, providerPath+"/test", input, admin); result.Code != http.StatusOK {
		t.Fatalf("reentered environment secret test: status=%d, body=%s", result.Code, result.Body.String())
	}
	var limited bool
	for range 5 {
		result := request(http.MethodPost, providerPath+"/test", input, admin)
		if result.Code == http.StatusTooManyRequests {
			var p Problem
			err := json.Unmarshal(result.Body.Bytes(), &p)
			if err != nil || p.Code != "rate_limited" || p.RetryAfter < 1 || p.RetryAfter > 12 ||
				result.Header().Get("Retry-After") != strconv.Itoa(p.RetryAfter) || result.Header().Get("Content-Type") != ProblemContentType {
				t.Fatalf("rate limit: %v %s", result.Header(), result.Body.String())
			}
			limited = true
			break
		}
		if result.Code != http.StatusOK {
			t.Fatalf("test provider: status=%d, body=%s", result.Code, result.Body.String())
		}
	}
	testutil.Require(t, limited, "connection tests exceeded the provider quota")
	if result := request(http.MethodPut, providerPath, input, admin); result.Code != http.StatusOK {
		t.Fatalf("save reentered environment secret: status=%d, body=%s", result.Code, result.Body.String())
	}
}
