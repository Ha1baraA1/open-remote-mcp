package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestAuthModes(t *testing.T) {
	t.Parallel()
	t.Run("fail_closed_startup", exerciseFailClosedStartup)
	t.Run("oidc_console_and_nested_claims", exerciseOIDCConsoleMode)
	t.Run("local_console_and_pat_only", exerciseLocalConsoleMode)
}

func installBuiltinAdmin(t *testing.T, client *http.Client, origin string) {
	t.Helper()
	submitAccountForm(t, client, origin, "/auth/setup", url.Values{
		"username": {testUsername}, "display_name": {"Integration Admin"}, "password": {testPassword},
	})
}

func exerciseOIDCConsoleMode(t *testing.T) {
	t.Helper()
	const providerID = "keycloak"
	const clientID = "kc-client"
	oidcSecret := rand.Text()
	scopes := []string{"openid", "profile", "email", "roles"}
	idp := newConfiguredIDP(t, idpOptions{
		clientID: clientID, secret: oidcSecret, keyID: "generic-key",
		subject: "kc-user-42", accessToken: "generic-upstream-token", wantScopes: scopes,
		claims: map[string]any{
			"preferred_username": "keycloak-ops", "email": "Ops@Example.COM", "email_verified": true,
			"realm_access": map[string]any{"roles": []string{"remote-mcp-admin", "default-roles"}},
		},
	})
	cfg := newHubConfig(t, config.MCPAuthModeOAuthAndPAT, config.ConsoleAuthModeBuiltin)
	cfg.AllowPrivateOIDCEndpoints = true
	h := prepareHub(t, cfg, t.TempDir())
	secrets := h.env
	secrets["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	hub := h.start(t)
	client := newBrowser(t)
	installBuiltinAdmin(t, client, cfg.ConsoleOrigin)

	initial := currentAccount(t, client, cfg.ConsoleOrigin)

	provider := map[string]any{
		"providerId": providerID, "displayName": "Keycloak", "issuer": idp.URL,
		"clientId": clientID, "clientSecret": oidcSecret, "scopes": scopes,
		"groupsClaim": "realm_access.roles", "usernameClaim": "preferred_username",
		"allowedGroups": []string{"remote-mcp-admin"},
		"enabled":       true, "enabledForConsole": true, "enabledForOAuth": true, "allowSignup": false,
	}
	body := expectConsoleJSON(t, client, http.MethodPost, cfg.ConsoleOrigin, "/api/admin/oidc-providers", provider, nil, http.StatusCreated, nil)
	testutil.Require(t, !bytes.Contains(body, []byte(oidcSecret)), "provider response exposed its client secret")

	var binding struct{ Location string }
	expectConsoleJSON(t, client, http.MethodPost, cfg.ConsoleOrigin, "/api/account/oidc/"+providerID+"/bind",
		map[string]string{"next": "/account"}, nil, http.StatusOK, &binding)
	followProvider := func(location string, want int) http.Header {
		t.Helper()
		testutil.Require(t, strings.HasPrefix(location, idp.URL+"/authorize?"), "Console did not return the test identity provider's authorization endpoint")
		headers, _ := fetchPage(t, client, location, http.StatusFound)
		headers, _ = fetchPage(t, client, headers.Get("Location"), want)
		return headers
	}
	testutil.Require(t, followProvider(binding.Location, http.StatusSeeOther).Get("Location") == "/account", "OIDC binding did not return to account settings")

	registered := registerOAuthClient(t, client, cfg.PublicURL, "OIDC Nested Roles Client")
	flow := beginAuthorization(t, client, cfg.PublicURL, registered, "nested-roles-state")
	token := flow.finishOIDC(t, providerID)
	claims := readAccessClaims(t, token.Access)
	if claims.UserID != initial.UserID || claims.Audience != cfg.PublicURL+"/mcp" {
		t.Fatal("OAuth token did not bind the Console account and MCP resource")
	}

	expectConsoleJSON(t, client, http.MethodPost, cfg.ConsoleOrigin, "/api/auth/logout", struct{}{}, nil, http.StatusOK, nil)
	login := func(want int) http.Header {
		t.Helper()
		headers, _ := fetchPage(t, client, cfg.ConsoleOrigin+"/auth/oidc/"+providerID+"/start", http.StatusFound)
		return followProvider(headers.Get("Location"), want)
	}
	idp.invalidSignature.Store(true)
	login(http.StatusBadGateway)
	idp.invalidSignature.Store(false)
	expectConsoleProblem(t, client, http.MethodGet, cfg.ConsoleOrigin, "/api/session", nil, nil, http.StatusUnauthorized, "unauthenticated")
	testutil.Require(t, login(http.StatusSeeOther).Get("Location") == "/devices", "Console OIDC login did not return to the device list")
	session := currentAccount(t, client, cfg.ConsoleOrigin)
	testutil.Requiref(t, session.UserID == initial.UserID && session.AuthMethod == "oidc", "Console OIDC login resolved the wrong session: %+v", session)

	// Restart with a new root to exercise the environment-to-keyring wiring.
	hub.stop()
	secrets["REMOTE_MCP_OAUTH_KEY_PREVIOUS"] = secrets["REMOTE_MCP_OAUTH_KEY"]
	secrets["REMOTE_MCP_OAUTH_KEY"] = testSecret(t)
	rotated := h.start(t)
	if response, err := callTool(t.Context(), client, cfg.PublicURL, token.Access, 1, "ping", map[string]any{}); err != nil || response.IsError {
		t.Fatalf("previous-root access token rejected after Hub restart: %v", err)
	}
	reissued := refresh(t, client, cfg.PublicURL, registered, token.Refresh, http.StatusOK)
	previousHeader, _, _ := strings.Cut(token.Access, ".")
	testutil.Require(t, !strings.HasPrefix(reissued.Access, previousHeader+"."), "Hub signed the refreshed access token with the previous root")
	for _, p := range []*process{hub, rotated} {
		for _, secret := range []string{oidcSecret, testPassword, secrets["REMOTE_MCP_CONSOLE_SESSION_KEY"],
			secrets["REMOTE_MCP_OAUTH_KEY"], secrets["REMOTE_MCP_OAUTH_KEY_PREVIOUS"], secrets["REMOTE_MCP_SECRET_ENCRYPTION_KEY"]} {
			testutil.Require(t, !strings.Contains(p.logs.String(), secret), "Hub logs leaked a test credential")
		}
	}
}

func exerciseLocalConsoleMode(t *testing.T) {
	t.Helper()
	cfg := newHubConfig(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeBuiltin)
	h := prepareHub(t, cfg, t.TempDir())
	hub := h.start(t)
	client := newBrowser(t)
	fetchPage(t, client, cfg.PublicURL+"/.well-known/oauth-authorization-server", http.StatusNotFound)
	installBuiltinAdmin(t, client, cfg.ConsoleOrigin)
	expectConsoleJSON(t, client, http.MethodPost, cfg.ConsoleOrigin, "/api/auth/logout", struct{}{}, nil, http.StatusOK, nil)

	loginAccount(t, client, cfg.ConsoleOrigin, testUsername, testPassword)
	session := currentAccount(t, client, cfg.ConsoleOrigin)
	if session.Username != testUsername ||
		session.AuthMode != "builtin" || session.AuthMethod != "password" || session.Role != "admin" ||
		!session.CanLogout || !session.HasPassword {
		t.Fatalf("unexpected password session: %+v", session)
	}
	ageAuthModeReauthentication(t, h.env["REMOTE_MCP_DATABASE_URL"])

	origin := cfg.ConsoleOrigin
	expectConsoleJSON(t, client, http.MethodPatch, origin, "/api/account/profile",
		map[string]string{"displayName": "Updated Integration Admin"}, nil, http.StatusOK, nil)
	const deviceID = "password-device"
	issued := issueDevice(t, client, origin, deviceID, "Password session device", nil)
	claimPath := "/api/device-secrets/" + url.PathEscape(issued.SecretKey) + "/claim"
	expectConsoleProblem(t, client, http.MethodGet, origin, claimPath, nil, nil, http.StatusMethodNotAllowed, "method_not_allowed")
	claimDevice(t, client, origin, issued, nil)
	expectConsoleProblem(t, client, http.MethodPost, origin, claimPath, struct{}{}, nil, http.StatusNotFound, "token_unavailable")

	rotatePath := "/api/devices/" + deviceID + "/rotate-token"
	var overview struct{ Generation string }
	expectConsoleJSON(t, client, http.MethodGet, origin, "/api/devices/"+deviceID+"/config", nil, nil, http.StatusOK, &overview)
	condition := map[string]string{"If-Match": `"` + overview.Generation + `"`}
	challenge := expectConsoleProblem(t, client, http.MethodPost, origin, rotatePath, struct{}{},
		map[string]string{"X-Console-Reauth-Confirm": "1"}, http.StatusForbidden, "reauth_required")
	if challenge.Reauth == nil || challenge.Reauth.Mode != "builtin" || !challenge.Reauth.HasPassword {
		t.Fatal("builtin L1 rejection omitted the password reauthentication challenge")
	}
	var sudo struct{ SudoUntil time.Time }
	expectConsoleJSON(t, client, http.MethodPost, origin, "/api/account/reauth/password",
		map[string]string{"password": testPassword}, nil, http.StatusOK, &sudo)
	testutil.Require(t, sudo.SudoUntil.After(time.Now()), "password reauthentication did not grant a new confirmation window")
	var rotated issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, origin, rotatePath, struct{}{}, condition, http.StatusOK, &rotated)
	if rotated.DeviceID != deviceID || rotated.SecretKey == "" || rotated.SecretKey == issued.SecretKey {
		t.Fatal("L1 rotation did not issue a fresh device credential after reauthentication")
	}

	u, err := url.Parse(origin)
	testutil.NoError(t, err)
	var priorCookie *http.Cookie
	for _, cookie := range client.Jar.Cookies(u) {
		if cookie.Name == "rmcp_console_session" {
			priorCookie = cookie
			break
		}
	}
	testutil.Require(t, priorCookie != nil, "password login did not set a Console session cookie")
	expectConsoleJSON(t, client, http.MethodPost, origin, "/api/auth/logout", struct{}{}, nil, http.StatusOK, nil)
	expectConsoleProblem(t, client, http.MethodGet, origin, "/api/events", nil,
		map[string]string{"Cookie": priorCookie.String()}, http.StatusUnauthorized, "unauthenticated")
	for _, secret := range []string{testPassword, h.env["REMOTE_MCP_CONSOLE_SESSION_KEY"], priorCookie.Value} {
		testutil.Require(t, !strings.Contains(hub.logs.String(), secret), "Hub logs leaked a password or Console session credential")
	}
}

func exerciseFailClosedStartup(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name, mcpMode string
		auth          config.ConsoleAuthConfig
		oauth         *config.OAuthConfig
		wantError     string
	}{
		{
			name: "builtin_missing_session_key", mcpMode: config.MCPAuthModePATOnly,
			auth:      config.ConsoleAuthConfig{Mode: config.ConsoleAuthModeBuiltin},
			wantError: "REMOTE_MCP_CONSOLE_SESSION_KEY is required",
		},
		{
			name: "obsolete_local_mode", mcpMode: config.MCPAuthModePATOnly,
			auth: config.ConsoleAuthConfig{Mode: "local"}, wantError: "console_auth.mode must be builtin or proxy_header",
		},
		{
			name: "proxy_header_with_builtin_settings", mcpMode: config.MCPAuthModePATOnly,
			auth: config.ConsoleAuthConfig{Mode: config.ConsoleAuthModeProxyHeader,
				Builtin: &config.ConsoleBuiltinAuth{SessionTTLMinutes: 60}},
			wantError: "proxy_header mode forbids builtin configuration",
		},
		{
			name: "pat_only_with_oauth_config", mcpMode: config.MCPAuthModePATOnly,
			auth:  config.ConsoleAuthConfig{Mode: config.ConsoleAuthModeProxyHeader},
			oauth: &config.OAuthConfig{AllowLoopbackRedirects: true}, wantError: "pat_only forbids oauth configuration",
		},
		{
			name: "oauth_missing_root_key", mcpMode: config.MCPAuthModeOAuthAndPAT,
			auth:  config.ConsoleAuthConfig{Mode: config.ConsoleAuthModeProxyHeader},
			oauth: &config.OAuthConfig{AllowLoopbackRedirects: true}, wantError: "REMOTE_MCP_OAUTH_KEY is required",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := newHubConfig(t, tc.mcpMode, tc.auth.Mode)
			cfg.ConsoleAuth, cfg.OAuth = tc.auth, tc.oauth
			path := writeJSON(t, filepath.Join(t.TempDir(), "hub.json"), cfg)
			binary := hubBinary(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "-config", path)
			cmd.Env = isolatedEnv(map[string]string{"REMOTE_MCP_ADMIN_TOKEN": testSecret(t)})
			out, err := cmd.CombinedOutput()
			testutil.Requiref(t, ctx.Err() == nil, "Hub did not reject startup before the deadline: %s", out)
			if err == nil || !bytes.Contains(out, []byte(tc.wantError)) {
				t.Fatalf("Hub startup should reject %s: %v\n%s", tc.wantError, err, out)
			}
		})
	}
}

func ageAuthModeReauthentication(t *testing.T, dsn string) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	defer db.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result, err := db.ExecContext(ctx, "UPDATE console_sessions SET reauthenticated_at = 1 WHERE revoked_at IS NULL")
	testutil.Requiref(t, err == nil, "age test Console session reauthentication: %v", err)
	if updated, err := result.RowsAffected(); err != nil || updated != 1 {
		t.Fatalf("expected one active test Console session, updated %d (%v)", updated, err)
	}
}
