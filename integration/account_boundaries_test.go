package integration

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type accountHub struct {
	public, console, agentURL string
	process                   *process
}

func newAccountHub(t *testing.T, mcpAuthMode, consoleAuthMode string, oidc bool, env map[string]string) *accountHub {
	t.Helper()
	cfg := newHubConfig(t, mcpAuthMode, consoleAuthMode)
	cfg.AllowPrivateOIDCEndpoints = oidc
	h := prepareHub(t, cfg, t.TempDir())
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	maps.Copy(h.env, env)
	if consoleAuthMode == config.ConsoleAuthModeProxyHeader {
		h.bootstrapProxyAdmin(t, false)
	}
	return &accountHub{public: cfg.PublicURL, console: cfg.ConsoleOrigin, agentURL: cfg.AgentWSURL, process: h.start(t)}
}

func submitAccountForm(t *testing.T, browser *http.Client, origin, page string, values url.Values) {
	t.Helper()
	headers, body := fetchPage(t, browser, origin+page, http.StatusOK)
	testutil.Requiref(t, headers.Get("Referrer-Policy") == "strict-origin", "%s must preserve Origin on form submission", page)
	values.Set("csrf_token", hiddenField(t, body, "csrf_token"))
	action, next := page, "/devices"
	switch page {
	case "/auth/login":
		action = "/auth/login/password"
	case "/auth/reset-password":
		next = "/auth/login"
	}
	headers, _ = postForm(t, browser, origin+action, values, http.StatusSeeOther)
	testutil.Requiref(t, headers.Get("Location") == next, "submit %s: expected redirect to %s", action, next)
}

func loginAccount(t *testing.T, browser *http.Client, origin, username, password string) {
	t.Helper()
	submitAccountForm(t, browser, origin, "/auth/login", url.Values{"username": {username}, "password": {password}})
}

type boundarySession struct {
	UserID, Username, AuthMode, AuthMethod, Role string
	CanLogout, HasPassword                       bool
	SudoUntil                                    time.Time
	Devices                                      []struct{ ID string }
}

func currentAccount(t *testing.T, browser *http.Client, origin string) boundarySession {
	t.Helper()
	var session boundarySession
	expectConsoleJSON(t, browser, http.MethodGet, origin, "/api/session", nil, nil, http.StatusOK, &session)
	testutil.Require(t, strings.HasPrefix(session.UserID, "usr_"), "invalid account session")
	return session
}

func assertAccountOAuthEnabled(t *testing.T, browser *http.Client, h *accountHub, headers map[string]string, want bool) {
	t.Helper()
	var account struct {
		OAuthEnabled *bool `json:"oauthEnabled"`
	}
	expectConsoleJSON(t, browser, http.MethodGet, h.console, "/api/account", nil, headers, http.StatusOK, &account)
	testutil.Require(t, account.OAuthEnabled != nil, "account response omitted OAuth availability")
	if *account.OAuthEnabled != want {
		t.Fatalf("account OAuth availability = %v, want %v", *account.OAuthEnabled, want)
	}
}

func boundaryPAT(t *testing.T, browser *http.Client, h *accountHub, name string, devices ...string) string {
	t.Helper()
	scope := device.AllDevicesScope()
	if len(devices) > 0 {
		scope = device.SelectedDevicesScope(devices...)
	}
	var issued issuedConsoleSecret
	expectConsoleJSON(t, browser, http.MethodPost, h.console, "/api/tokens",
		patInput{Name: name, DeviceScope: scope}, nil, http.StatusCreated, &issued)
	return claimPAT(t, browser, h.console, issued, nil).Token
}

func assertUnknownDevice(t *testing.T, browser *http.Client, h *accountHub, access, device string) {
	t.Helper()
	fields := expectToolFailure(t, browser, h.public, access, 1, "read_file", map[string]any{
		"device": device, "path": "owned.txt",
	}, "unknown_device")
	for _, candidate := range fields.Candidates {
		testutil.Requiref(t, candidate.ID != device, "routing failure exposed device %s", device)
	}
}

func (h *accountHub) connectOwnerDevice(t *testing.T, browser *http.Client, headers map[string]string) {
	t.Helper()
	workspace := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "owned.txt"), []byte("owner-data"), 0600))
	issued := issueDevice(t, browser, h.console, "owner-pc", "Owner Agent", headers)
	token := claimDevice(t, browser, h.console, issued, headers)
	agent := startTestAgent(t, t.TempDir(), workspace, "owner-pc", h.agentURL, token)
	waitFor(t, agent, func() bool {
		var inventory consoleInventory
		expectConsoleJSON(t, browser, http.MethodGet, h.console, "/api/devices", nil, headers, http.StatusOK, &inventory)
		return inventory.device(t, "owner-pc").Online
	})
}

func TestAccountResourceBoundaries(t *testing.T) {
	t.Parallel()
	h := newAccountHub(t, config.MCPAuthModeOAuthAndPAT, config.ConsoleAuthModeBuiltin, false, nil)
	admin, member, mcp := newBrowser(t), newBrowser(t), newBrowser(t)
	const memberName, memberPassword = "member", "member-password-0123456789"
	setup := url.Values{"username": {testUsername}, "password": {testPassword}, "display_name": {"First administrator"}}
	submitAccountForm(t, admin, h.console, "/auth/setup", setup)
	assertAccountOAuthEnabled(t, admin, h, nil, true)
	h.connectOwnerDevice(t, admin, nil)
	root := currentAccount(t, admin, h.console)
	if root.Role != "admin" || len(root.Devices) != 1 || root.Devices[0].ID != "owner-pc" {
		t.Fatalf("unexpected administrator session %+v", root)
	}
	fetchPage(t, member, h.console+"/auth/setup", http.StatusNotFound)
	fetchPage(t, member, h.console+"/auth/register", http.StatusNotFound)
	expectConsoleJSON(t, admin, http.MethodPatch, h.console, "/api/admin/settings",
		map[string]bool{"allowSelfRegistration": true}, nil, http.StatusOK, nil)
	submitAccountForm(t, member, h.console, "/auth/register", url.Values{"username": {memberName}, "password": {memberPassword}})
	user := currentAccount(t, member, h.console)
	testutil.Requiref(t, user.Role == "user" && user.UserID != root.UserID && len(user.Devices) == 0, "unexpected member session %+v", user)
	expectConsoleProblem(t, member, http.MethodGet, h.console, "/api/admin/audit/devices", nil, nil, http.StatusForbidden, "forbidden")
	const memberDevice = "member-agent"
	issued := issueDevice(t, member, h.console, memberDevice, "Member Agent", nil)
	claimPath := "/api/device-secrets/" + url.PathEscape(issued.SecretKey) + "/claim"
	expectConsoleProblem(t, member, http.MethodGet, h.console, claimPath, nil, nil, http.StatusMethodNotAllowed, "method_not_allowed")
	expectConsoleProblem(t, admin, http.MethodPost, h.console, claimPath, struct{}{}, nil, http.StatusNotFound, "token_unavailable")
	claimDevice(t, member, h.console, issued, nil)
	expectConsoleProblem(t, member, http.MethodPost, h.console, claimPath, struct{}{}, nil, http.StatusNotFound, "token_unavailable")
	expectConsoleProblem(t, admin, http.MethodGet, h.console, "/api/devices/"+memberDevice+"/config", nil, nil, http.StatusNotFound, "not_found")

	personal := expectConsoleJSON(t, admin, http.MethodGet, h.console, "/api/devices", nil, nil, http.StatusOK, nil)
	audit := expectConsoleJSON(t, admin, http.MethodGet, h.console, "/api/admin/audit/devices", nil, nil, http.StatusOK, nil)
	if bytes.Contains(personal, []byte(memberDevice)) || !bytes.Contains(audit, []byte(memberDevice)) {
		t.Fatal("device ownership differs between the personal and audit APIs")
	}
	expectConsoleProblem(t, member, http.MethodPost, h.console, "/api/tokens",
		map[string]any{"name": "foreign-scope", "deviceScope": device.SelectedDevicesScope("owner-pc")}, nil, http.StatusBadRequest, "invalid_request")
	adminPAT := boundaryPAT(t, admin, h, "owner-pat", "owner-pc")
	memberPAT := boundaryPAT(t, member, h, "member-pat", memberDevice)
	assertUnknownDevice(t, mcp, h, memberPAT, "owner-pc")
	assertUnknownDevice(t, mcp, h, adminPAT, memberDevice)
	result, err := callTool(t.Context(), mcp, h.public, adminPAT, 1, "read_file", map[string]any{"path": "owned.txt"})
	if err != nil || result.IsError || !bytes.Contains(result.Structured, []byte("owner-data")) {
		t.Fatalf("default device should resolve to the owner's workspace (%v)", err)
	}

	oauthClientID := registerOAuthClient(t, mcp, h.public, "account-epoch-client")
	flow := beginAuthorization(t, mcp, h.public, oauthClientID, "account-epoch")
	grant := flow.consent(t, flow.login(t, testUsername, testPassword, http.StatusOK))
	grantID := assertAccountJWT(t, grant.Access, root.UserID)
	expectConsoleProblem(t, member, http.MethodDelete, h.console, "/api/grants/"+grantID, nil, nil, http.StatusNotFound, "not_found")
	const newPassword = "new-administrator-password-0123456789"
	expectConsoleJSON(t, admin, http.MethodPut, h.console, "/api/account/password",
		map[string]string{"currentPassword": testPassword, "password": newPassword}, nil, http.StatusOK, nil)
	expectConsoleProblem(t, admin, http.MethodGet, h.console, "/api/session", nil, nil, http.StatusUnauthorized, "unauthenticated")
	assertContent(t, mcp, h.public, adminPAT, "owner-pc", "owned.txt", "owner-data")
	assertContent(t, mcp, h.public, grant.Access, "owner-pc", "owned.txt", "owner-data")
	renewed := refresh(t, mcp, h.public, oauthClientID, grant.Refresh, http.StatusOK)
	loginAccount(t, admin, h.console, testUsername, newPassword)
	putConsolePolicy(t, admin, h.console, "owner-pc", "read_file", "ask", nil)
	assertOwnedRevocation(t, h, admin, member, mcp, adminPAT, memberPAT, renewed, oauthClientID, user.UserID)
}

func TestProxyAccountLocalPassword(t *testing.T) {
	t.Parallel()
	h := newAccountHub(t, config.MCPAuthModeOAuthAndPAT, config.ConsoleAuthModeProxyHeader, false, nil)
	browser := newBrowser(t)
	const path = "/api/account/password"
	const username = "local-oauth-user"
	const initialPassword = "initial-local-oauth-password"
	const changedPassword = "changed-local-oauth-password"
	assertAccountOAuthEnabled(t, browser, h, proxyConsoleHeaders(false), true)
	var userID string
	checkAccount := func(wantUsername string, wantPassword bool) {
		t.Helper()
		var account struct {
			UserID, Username string
			HasPassword      *bool
		}
		readConsoleJSON(t, browser, h.console, "/api/account", &account)
		if !strings.HasPrefix(account.UserID, "usr_") || userID != "" && account.UserID != userID ||
			account.Username != wantUsername || account.HasPassword == nil || *account.HasPassword != wantPassword {
			t.Fatalf("unexpected proxy account: %+v", account)
		}
		userID = account.UserID
	}
	checkAccount("", false)
	h.connectOwnerDevice(t, browser, proxyConsoleHeaders(true))

	credentials := map[string]string{"username": username, "password": initialPassword}
	problem := expectConsoleProblem(t, browser, http.MethodPut, h.console, path,
		credentials, proxyConsoleHeaders(false), http.StatusForbidden, "reauth_required")
	if problem.Reauth == nil || problem.Reauth.Mode != config.ConsoleAuthModeProxyHeader {
		t.Fatal("password update did not return a proxy confirmation challenge")
	}
	checkAccount("", false)
	expectConsoleJSON(t, browser, http.MethodPut, h.console, path, credentials, proxyConsoleHeaders(true), http.StatusOK, nil)
	checkAccount(username, true)
	expectConsoleJSON(t, browser, http.MethodPut, h.console, path,
		map[string]string{"currentPassword": initialPassword, "password": changedPassword}, proxyConsoleHeaders(true), http.StatusOK, nil)
	checkAccount(username, true)
	clientID := registerOAuthClient(t, browser, h.public, "proxy-account-password")
	flow := beginAuthorization(t, browser, h.public, clientID, "proxy-local-password")
	grant := flow.consent(t, flow.login(t, username, changedPassword, http.StatusOK))
	assertAccountJWT(t, grant.Access, userID)

	expectConsoleJSON(t, browser, http.MethodDelete, h.console, path, nil, proxyConsoleHeaders(true), http.StatusOK, nil)
	checkAccount(username, false)
	flow = beginAuthorization(t, browser, h.public, clientID, "proxy-cleared-password")
	flow.login(t, username, changedPassword, http.StatusUnauthorized)
	assertContent(t, browser, h.public, grant.Access, "owner-pc", "owned.txt", "owner-data")
}

func TestProxyAccountPATOnly(t *testing.T) {
	t.Parallel()
	h := newAccountHub(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader, false, nil)
	browser := newBrowser(t)
	assertAccountOAuthEnabled(t, browser, h, proxyConsoleHeaders(false), false)
	fetchPage(t, browser, h.public+"/oauth/authorize", http.StatusNotFound)
}

func TestActivationAndResetLinks(t *testing.T) {
	t.Parallel()
	h := newAccountHub(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeBuiltin, false, nil)
	admin, user, reset := newBrowser(t), newBrowser(t), newBrowser(t)
	fetchPage(t, admin, h.public+"/auth/reset-password", http.StatusNotFound)
	headers, _ := fetchPage(t, admin, h.public+"/mcp", http.StatusUnauthorized)
	if got := headers.Get("WWW-Authenticate"); got != `Bearer realm="ha1bara-remote-mcp"` {
		t.Fatalf("unexpected PAT-only challenge %q", got)
	}
	submitAccountForm(t, admin, h.console, "/auth/setup", url.Values{"username": {testUsername}, "password": {testPassword}})
	assertAccountOAuthEnabled(t, admin, h, nil, false)
	const username = "invited-member"
	var activation struct {
		User      struct{ UserID string }
		ResetLink string
	}
	expectConsoleJSON(t, admin, http.MethodPost, h.console, "/api/admin/users",
		map[string]string{"username": username}, nil, http.StatusCreated, &activation)
	userID := activation.User.UserID
	testutil.Require(t, strings.HasPrefix(userID, "usr_") && activation.ResetLink != "", "missing activation link for the new account")
	activationLink := parseResetLink(t, h, activation.ResetLink)
	issue := func() *url.URL {
		t.Helper()
		var data struct{ ResetLink string }
		expectConsoleJSON(t, admin, http.MethodPost, h.console, "/api/admin/users/"+userID+"/reset-link",
			struct{}{}, nil, http.StatusOK, &data)
		return parseResetLink(t, h, data.ResetLink)
	}
	replacement := issue()
	fetchPage(t, reset, activationLink.String(), http.StatusBadRequest)
	const initialPassword = "activation-test-password-0123"
	completeReset(t, h, reset, replacement, initialPassword)
	fetchPage(t, reset, replacement.String(), http.StatusBadRequest)
	loginAccount(t, user, h.console, username, initialPassword)
	if session := currentAccount(t, user, h.console); session.UserID != userID || session.Role != "user" {
		t.Fatal("activation resolved the wrong account")
	}
	pat := boundaryPAT(t, user, h, "persistent-pat")
	const updatedPassword = "reset-test-password-456789"
	latest := issue()
	completeReset(t, h, reset, latest, updatedPassword)
	expectConsoleProblem(t, user, http.MethodGet, h.console, "/api/session", nil, nil, http.StatusUnauthorized, "unauthenticated")
	if result, err := callTool(t.Context(), user, h.public, pat, 3, "ping", map[string]any{}); err != nil || result.IsError {
		t.Fatalf("password reset invalidated the existing PAT (%v)", err)
	}
	loginAccount(t, user, h.console, username, updatedPassword)
	for _, link := range []*url.URL{activationLink, replacement, latest} {
		testutil.Require(t, !strings.Contains(h.process.logs.String(), link.Query().Get("token")), "Hub logs exposed a password reset token")
	}
}

func parseResetLink(t *testing.T, h *accountHub, link string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(link)
	if err != nil || parsed.User != nil || parsed.Scheme+"://"+parsed.Host != h.console ||
		parsed.Path != "/auth/reset-password" || parsed.Query().Get("token") == "" {
		t.Fatal("password reset link did not point to the Console")
	}
	return parsed
}

func completeReset(t *testing.T, h *accountHub, browser *http.Client, link *url.URL, password string) {
	t.Helper()
	headers, _ := fetchPage(t, browser, link.String(), http.StatusSeeOther)
	if headers.Get("Location") != "/auth/reset-password" || headers.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("initial reset hop did not remove the token from the URL")
	}
	cookies := (&http.Response{Header: headers}).Cookies()
	testutil.Require(t, len(cookies) == 1 && cookies[0].HttpOnly && cookies[0].Value != "", "initial reset hop did not issue an HttpOnly cookie")
	submitAccountForm(t, browser, h.console, "/auth/reset-password", url.Values{"password": {password}})
}

func assertAccountJWT(t *testing.T, access, userID string) string {
	t.Helper()
	claims := readAccessClaims(t, access)
	testutil.Require(t, claims.UserID == userID, "access token does not identify the correct account")
	return claims.GrantID
}

func assertOwnedRevocation(t *testing.T, h *accountHub, admin, member, mcp *http.Client, adminPAT, memberPAT string, grant tokens, clientID, memberID string) {
	t.Helper()
	args := map[string]any{"device": "owner-pc", "path": "owned.txt"}
	submittedID := submitPendingJob(t, mcp, h.public, adminPAT, 11, map[string]any{
		"device": "owner-pc", "tool": "read_file", "arguments": map[string]any{"path": "owned.txt"},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	done := startToolCall(ctx, mcp, h.public, grant.Access, 12, "read_file", args)
	var approvals approvalQueue
	waitFor(t, h.process, func() bool {
		expectConsoleJSON(t, admin, http.MethodGet, h.console, "/api/approvals", nil, nil, http.StatusOK, &approvals)
		return len(approvals.Approvals) == 2
	})
	for _, pending := range approvals.Approvals {
		expectConsoleProblem(t, member, http.MethodPost, h.console, "/api/approvals/"+pending.ID+"/resolve",
			map[string]string{"decision": "approve"}, nil, http.StatusNotFound, "approval_unavailable")
	}
	jobPath := "/api/jobs/" + submittedID
	expectConsoleProblem(t, member, http.MethodGet, h.console, jobPath, nil, nil, http.StatusNotFound, "not_found")
	expectConsoleJSON(t, admin, http.MethodPost, h.console, "/api/account/tokens/revoke-all", struct{}{}, nil, http.StatusOK, nil)
	select {
	case outcome := <-done:
		if outcome.err != nil || !outcome.result.IsError {
			t.Fatalf("in-flight approval was not invalidated (%v)", outcome.err)
		}
	case <-ctx.Done():
		t.Fatal("MCP revocation did not release the waiting approval")
	}
	var consoleJob struct{ Job consoleJobView }
	expectConsoleJSON(t, admin, http.MethodGet, h.console, jobPath, nil, nil, http.StatusOK, &consoleJob)
	testutil.Require(t, consoleJob.Job.Status.Terminal(), "account revocation left the persistent approval active")
	assertUnauthorized(t, mcp, h.public, adminPAT)
	assertUnauthorized(t, mcp, h.public, grant.Access)
	refresh(t, mcp, h.public, clientID, grant.Refresh, http.StatusBadRequest)
	assertDevice(t, mcp, h.public, memberPAT, "member-agent", false)
	statusPath := "/api/admin/users/" + memberID + "/status"
	expectConsoleJSON(t, admin, http.MethodPut, h.console, statusPath, map[string]string{"status": "disabled"}, nil, http.StatusOK, nil)
	expectConsoleProblem(t, member, http.MethodGet, h.console, "/api/session", nil, nil, http.StatusUnauthorized, "unauthenticated")
	assertUnauthorized(t, mcp, h.public, memberPAT)
	expectConsoleJSON(t, admin, http.MethodPut, h.console, statusPath, map[string]string{"status": "active"}, nil, http.StatusOK, nil)
	assertUnauthorized(t, mcp, h.public, memberPAT)
}
