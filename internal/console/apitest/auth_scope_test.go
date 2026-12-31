package apitest

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const authScopeHeader = "X-Console-Auth-Scope"

type scopedSession struct {
	UserID    string `json:"userId"`
	AuthScope string `json:"authScope"`
}

func expectScope(scope string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set(authScopeHeader, scope) }
}

func TestConsoleAuthScopeBoundsProxyReauthentication(t *testing.T) {
	f := newFixture(t)
	alice := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	bob := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil, asBob), http.StatusOK)
	if alice.AuthScope == "" || bob.AuthScope == "" || alice.AuthScope == bob.AuthScope {
		t.Fatal("authenticated proxy accounts must have distinct scopes")
	}
	input := map[string]any{"name": "local-test-token", "deviceScope": device.AllDevicesScope(), "allowedTools": []string{}}
	challenge := f.json(http.MethodPost, "/api/tokens", input, expectScope(alice.AuthScope))
	if p := decodeJSON[console.Problem](t, challenge, http.StatusForbidden); p.Code != "reauth_required" {
		t.Fatalf("initial request produced %q instead of a reauthentication challenge", p.Code)
	}
	read := f.request(http.MethodGet, "/api/devices", nil, asBob, expectScope(alice.AuthScope))
	retry := f.json(http.MethodPost, "/api/tokens", input, asBob, expectScope(alice.AuthScope), confirmReauth)
	for _, p := range []console.Problem{
		decodeJSON[console.Problem](t, read, http.StatusConflict),
		decodeJSON[console.Problem](t, retry, http.StatusConflict),
	} {
		if p.Code != "auth_scope_changed" {
			t.Fatalf("switched accounts produced %q", p.Code)
		}
	}
	listed := decodeJSON[struct{ Tokens []struct{ ID string } }](t, f.request(http.MethodGet, "/api/tokens", nil, asBob, expectScope(bob.AuthScope)), http.StatusOK)
	testutil.Require(t, len(listed.Tokens) == 0, "a reauthentication retry changed the new account")
	requireStatus(t, f.json(http.MethodPost, "/api/tokens", input, expectScope(alice.AuthScope), confirmReauth), http.StatusCreated)
}

func TestConsoleAuthScopeChangesAcrossBuiltinLoginsForSameUser(t *testing.T) {
	_, browser, _ := authFixture(t, "builtin")
	setupAdmin(t, browser, "auth-scope-admin")
	first := decodeJSON[scopedSession](t, browser.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	testutil.Require(t, first.AuthScope != "" && first.AuthScope != first.UserID, "the session did not return an opaque scope")
	for _, cookie := range browser.cookies {
		payload, _, _ := strings.Cut(cookie.Value, ".")
		if len(payload) >= 32 && strings.Contains(first.AuthScope, payload) {
			t.Fatal("the scope contains session cookie material")
		}
	}
	requireStatus(t, browser.json(http.MethodPost, "/api/auth/logout", struct{}{}, expectScope(first.AuthScope)), http.StatusOK)
	csrf := authCSRF(t, browser.request(http.MethodGet, "/auth/login", nil))
	requireStatus(t, browser.request(http.MethodPost, "/auth/login/password", url.Values{
		"username": {"auth-scope-admin"}, "password": {"correct horse battery staple"}, "csrf_token": {csrf},
	}), http.StatusSeeOther)
	second := decodeJSON[scopedSession](t, browser.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	if second.UserID != first.UserID || second.AuthScope == "" || second.AuthScope == first.AuthScope {
		t.Fatal("a new login did not get a different scope for the same account")
	}
	w := browser.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "correct horse battery staple"}, expectScope(first.AuthScope))
	if p := decodeJSON[console.Problem](t, w, http.StatusConflict); p.Code != "auth_scope_changed" {
		t.Fatalf("expired tab reauthentication produced %q", p.Code)
	}
	requireStatus(t, browser.json(http.MethodPost, "/api/account/reauth/password", map[string]string{"password": "correct horse battery staple"}, expectScope(second.AuthScope)), http.StatusOK)
	current := decodeJSON[scopedSession](t, browser.request(http.MethodGet, "/api/session", nil, expectScope(second.AuthScope)), http.StatusOK)
	testutil.Require(t, current.AuthScope == second.AuthScope, "reauthentication replaced the current scope")
}
