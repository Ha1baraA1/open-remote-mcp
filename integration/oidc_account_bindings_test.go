package integration

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type bindingProvider struct {
	ID                string   `json:"providerId"`
	DisplayName       string   `json:"displayName"`
	Issuer            string   `json:"issuer"`
	ClientID          string   `json:"clientId"`
	ClientSecret      string   `json:"clientSecret,omitempty"`
	ClientSecretEnv   string   `json:"clientSecretEnv,omitempty"`
	AllowedGroups     []string `json:"allowedGroups"`
	Enabled           bool     `json:"enabled"`
	EnabledForConsole bool     `json:"enabledForConsole"`
	EnabledForOAuth   bool     `json:"enabledForOAuth"`
	Version           int64    `json:"configVersion"`
}

func oidcProviderTag(t *testing.T, browser *http.Client, h *accountHub, id string) string {
	t.Helper()
	status, headers, body, err := consoleRequest(browser, http.MethodGet, h.console, "/api/admin/oidc-providers/"+id, nil, nil)
	tag := headers.Get("ETag")
	var row struct{ ETag string }
	if err != nil || status != http.StatusOK || len(tag) < 3 || tag[0] != '"' || tag[len(tag)-1] != '"' ||
		json.Unmarshal(body, &row) != nil || row.ETag != tag {
		t.Fatalf("OIDC provider %s did not return a consistent strong ETag: HTTP %d (%v)", id, status, err)
	}
	return tag
}

func providerRedirect(t *testing.T, browser *http.Client, target string) string {
	t.Helper()
	status, headers, _, err := do(browser, http.MethodGet, target, nil, nil)
	if err != nil || status != http.StatusFound && status != http.StatusSeeOther || headers.Get("Location") == "" {
		t.Fatalf("expected OIDC redirect, got %d (%v)", status, err)
	}
	return headers.Get("Location")
}

func accountOIDCStart(t *testing.T, browser *http.Client, h *accountHub, path string) string {
	t.Helper()
	var response struct{ Location string }
	expectConsoleJSON(t, browser, http.MethodPost, h.console, path, struct{}{}, nil, http.StatusOK, &response)
	testutil.Require(t, response.Location != "", "OIDC action did not return a redirect location")
	return response.Location
}

func TestDynamicOIDCAccountBindings(t *testing.T) {
	t.Parallel()
	const secretA, secretB = "mock-alpha-secret-for-integration", "mock-beta-secret-for-integration"
	h := newAccountHub(t, config.MCPAuthModeOAuthAndPAT, config.ConsoleAuthModeBuiltin, true,
		map[string]string{"REMOTE_MCP_OIDC_SECRET_BETA": secretB})
	claims := map[string]any{
		"preferred_username": "external", "email": "same@example.test", "email_verified": true,
		"groups": []string{"members"},
	}
	authTime := time.Now().UTC().Truncate(time.Second)
	alphaClaims := maps.Clone(claims)
	alphaClaims["auth_time"] = authTime.Unix()
	alpha := newConfiguredIDP(t, idpOptions{clientID: "alpha-client", secret: secretA, keyID: "alpha-key", subject: "alpha-subject", accessToken: "mock-alpha-access", claims: alphaClaims})
	beta := newConfiguredIDP(t, idpOptions{clientID: "beta-client", secret: secretB, keyID: "beta-key", subject: "beta-subject", accessToken: "mock-beta-access", claims: claims})
	admin, member, anonymous := newBrowser(t), newBrowser(t), newBrowser(t)
	submitAccountForm(t, admin, h.console, "/auth/setup", url.Values{"username": {testUsername}, "password": {testPassword}})
	owner := currentAccount(t, admin, h.console)
	expectConsoleJSON(t, admin, http.MethodPatch, h.console, "/api/admin/settings",
		map[string]bool{"allowSelfRegistration": true}, nil, http.StatusOK, nil)
	const memberPassword = "other-member-test-password"
	submitAccountForm(t, member, h.console, "/auth/register", url.Values{"username": {"other-member"}, "password": {memberPassword}})

	const providersPath = "/api/admin/oidc-providers"
	save := func(method, path string, provider bindingProvider, want int) int64 {
		t.Helper()
		var row struct {
			Version         int64    `json:"configVersion"`
			RedirectURIs    []string `json:"redirectUris"`
			HasClientSecret bool     `json:"hasClientSecret"`
		}
		body := expectConsoleJSON(t, admin, method, h.console, path, provider, nil, want, &row)
		if row.Version <= provider.Version || !row.HasClientSecret || len(row.RedirectURIs) != 2 ||
			row.RedirectURIs[0] != h.console+"/auth/oidc/"+provider.ID+"/callback" || row.RedirectURIs[1] != h.public+"/oidc/"+provider.ID+"/callback" ||
			bytes.Contains(body, []byte(secretA)) || bytes.Contains(body, []byte(secretB)) || bytes.Contains(body, []byte("enc:v1:")) {
			t.Fatal("invalid or secret-bearing OIDC provider response")
		}
		return row.Version
	}
	a := bindingProvider{ID: "alpha", DisplayName: "Alpha", Issuer: alpha.URL, ClientID: "alpha-client", ClientSecret: secretA,
		AllowedGroups: []string{"members"}, Enabled: true, EnabledForConsole: true, EnabledForOAuth: true}
	b := a
	b.ID, b.DisplayName, b.Issuer, b.ClientID, b.ClientSecret, b.ClientSecretEnv = "beta", "Beta", beta.URL, "beta-client", "", "REMOTE_MCP_OIDC_SECRET_BETA"
	a.Version = save(http.MethodPost, providersPath, a, http.StatusCreated)
	a.ClientSecret = ""
	b.Version = save(http.MethodPost, providersPath, b, http.StatusCreated)

	bind := func(browser *http.Client, id string, want int) {
		location := accountOIDCStart(t, browser, h, "/api/account/oidc/"+id+"/bind")
		callback := providerRedirect(t, browser, location)
		fetchPage(t, browser, callback, want)
	}
	bind(admin, "alpha", http.StatusSeeOther)
	loginWith := func(browser *http.Client, id string, want int) {
		location := providerRedirect(t, browser, h.console+"/auth/oidc/"+id+"/start")
		fetchPage(t, browser, providerRedirect(t, browser, location), want)
	}
	loginWith(anonymous, "beta", http.StatusForbidden)
	bind(member, "alpha", http.StatusForbidden)
	bind(admin, "beta", http.StatusSeeOther)
	loginWith(anonymous, "beta", http.StatusSeeOther)
	if session := currentAccount(t, anonymous, h.console); session.UserID != owner.UserID || !session.SudoUntil.IsZero() {
		t.Fatal("OIDC login without auth_time must resolve the linked account without granting sudo")
	}
	expectConsoleProblem(t, anonymous, http.MethodPost, h.console, "/api/tokens",
		map[string]string{"name": "sso-token"}, nil, http.StatusForbidden, "reauth_required")
	assertOIDCProviderSwitch(t, h, owner.UserID)

	expectConsoleJSON(t, admin, http.MethodDelete, h.console, "/api/account/password", nil, nil, http.StatusOK, nil)
	admin = newBrowser(t)
	loginWith(admin, "alpha", http.StatusSeeOther)
	betaIdentity := map[string]string{"issuer": beta.URL, "subject": "beta-subject"}
	const unbindBetaPath = "/api/account/oidc/beta/unbind"
	sudoUntil := authTime.Add(10 * time.Minute)
	if got := currentAccount(t, admin, h.console).SudoUntil; !got.Equal(sudoUntil) {
		t.Fatalf("OIDC login sudo deadline = %v, want %v", got, sudoUntil)
	}
	events := openProductEvents(t, admin, h.console, "")
	location := accountOIDCStart(t, admin, h, "/api/account/reauth/oidc/alpha")
	reauth, err := url.Parse(location)
	if err != nil || reauth.Query().Get("prompt") != "login" || reauth.Query().Get("max_age") != "0" {
		t.Fatal("OIDC reauthentication did not request fresh IdP credentials")
	}
	fetchPage(t, admin, providerRedirect(t, admin, location), http.StatusSeeOther)
	if got := currentAccount(t, admin, h.console).SudoUntil; !got.Equal(sudoUntil) {
		t.Fatalf("same auth_time changed the sudo deadline from %v to %v", sudoUntil, got)
	}
	name, payload, err := events.next()
	var event struct {
		Action    string
		SudoUntil time.Time
	}
	if err != nil || name != "session" || json.Unmarshal([]byte(payload), &event) != nil ||
		event.Action != "sudo_updated" || !event.SudoUntil.Equal(sudoUntil) {
		t.Fatalf("OIDC reauthentication event = %s %s, want deadline %v (%v)", name, payload, sudoUntil, err)
	}
	expectConsoleJSON(t, admin, http.MethodPost, h.console, unbindBetaPath, betaIdentity, nil, http.StatusOK, nil)

	alphaTag := oidcProviderTag(t, admin, h, "alpha")
	expectConsoleProblem(t, admin, http.MethodDelete, h.console, providersPath+"/alpha",
		nil, map[string]string{"If-Match": alphaTag}, http.StatusConflict, "oidc_provider_in_use")
	betaTag := oidcProviderTag(t, admin, h, "beta")
	b.DisplayName = "Renamed Beta"
	save(http.MethodPut, providersPath+"/beta", b, http.StatusOK)
	expectConsoleProblem(t, admin, http.MethodDelete, h.console, providersPath+"/beta",
		nil, map[string]string{"If-Match": betaTag}, http.StatusPreconditionFailed, "precondition_failed")
	expectConsoleJSON(t, admin, http.MethodDelete, h.console, providersPath+"/beta",
		nil, map[string]string{"If-Match": oidcProviderTag(t, admin, h, "beta")}, http.StatusOK, nil)

	a.AllowedGroups = []string{"retired"}
	expectConsoleProblem(t, admin, http.MethodPut, h.console, providersPath+"/alpha", a,
		nil, http.StatusBadRequest, "oidc_admin_fallback_required")
	loginWith(newBrowser(t), "alpha", http.StatusSeeOther)
}

func assertOIDCProviderSwitch(t *testing.T, h *accountHub, userID string) {
	t.Helper()
	browser := newBrowser(t)
	clientID := registerOAuthClient(t, browser, h.public, "provider-switch")
	flow := beginAuthorization(t, browser, h.public, clientID, "provider-switch")
	start := func(provider string) *url.URL {
		t.Helper()
		formData := url.Values{"flow_id": {flow.flowID}, "csrf_token": {flow.csrf}}
		headers, _ := postForm(t, browser, h.public+"/oauth/login/oidc/"+provider, formData, http.StatusFound, http.StatusSeeOther)
		target, parseErr := url.Parse(headers.Get("Location"))
		testutil.Requiref(t, parseErr == nil && target.Host != "", "could not start OAuth login with %s (%v)", provider, parseErr)
		return target
	}
	a := start("alpha")
	b := start("beta")
	if a.Query().Get("state") == b.Query().Get("state") || a.Query().Get("code_challenge") == b.Query().Get("code_challenge") {
		t.Fatal("switching OIDC source reused its state or PKCE challenge")
	}
	fetchPage(t, browser, providerRedirect(t, browser, a.String()), http.StatusForbidden)
	callback := providerRedirect(t, browser, b.String())
	wrongCallback := strings.Replace(callback, "/oidc/beta/callback", "/oidc/alpha/callback", 1)
	fetchPage(t, browser, wrongCallback, http.StatusForbidden)
	_, consent := fetchPage(t, browser, callback, http.StatusOK)
	grant := flow.consent(t, consent)
	assertAccountJWT(t, grant.Access, userID)
}
