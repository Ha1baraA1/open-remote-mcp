package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const testAdminToken = "integration-admin-token-only-0123456789"
const productProviderID = "integration-idp"

// TestProduct exercises the public protocol and the actual Hub and Agent
// binaries in a disposable PostgreSQL database.
func TestProduct(t *testing.T) {
	t.Run("postgres", exerciseProduct)
}

func exerciseProduct(t *testing.T) {
	t.Helper()
	idp := newIDP(t)
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
	agentRoot := filepath.Join(dir, "agent")
	externalRoot := filepath.Join(t.TempDir(), "shots")
	for _, path := range []string{agentRoot, externalRoot} {
		testutil.NoError(t, os.Mkdir(path, 0700))
	}
	for path, content := range map[string]string{
		filepath.Join(agentRoot, "marker.txt"):            "independent-agent",
		filepath.Join(agentRoot, "other.txt"):             "second-agent-file",
		filepath.Join(agentRoot, "initial-protected.txt"): "startup-protection",
		filepath.Join(externalRoot, "marker.txt"):         "external-root-file",
	} {
		testutil.NoError(t, os.WriteFile(path, []byte(content), 0600))
	}
	collector := newTraceCollector(t)
	hubConfig := newHubConfig(t, config.MCPAuthModeOAuthAndPAT, config.ConsoleAuthModeProxyHeader)
	hubConfig.AllowPrivateOIDCEndpoints = true
	hubConfig.Telemetry.OTLPEndpoint = collector.URL
	base, consoleBase := hubConfig.PublicURL, hubConfig.ConsoleOrigin
	adminBase := "http://" + hubConfig.Listen.Admin
	h := prepareHub(t, hubConfig, dir)
	h.env["REMOTE_MCP_ADMIN_TOKEN"] = testAdminToken
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	h.bootstrapProxyAdmin(t, true)
	agentPath := writeJSON(t, filepath.Join(dir, "agent.json"), config.AgentConfig{
		DeviceID: "agent1", HubWSURL: hubConfig.AgentWSURL, TokenEnv: "REMOTE_MCP_AGENT1_TOKEN",
		ManagedConfig: config.ManagedConfig{
			Workspace: agentRoot,
			Files:     config.FilesConfig{DenyPaths: []string{filepath.Join(agentRoot, "initial-protected.txt")}},
			Terminal: config.TerminalConfig{
				Shell: "/bin/bash", LoginEnv: new(false), Env: map[string]string{"MCP_INTEGRATION_VALUE": "host-environment"},
			},
		},
		LocalRestrictions: &config.LocalRestrictions{DenyTools: []string{"move_file"}},
	})
	hub := h.start(t)
	client := newBrowser(t)
	checkConsoleBoundary(t, client, consoleBase, []string{base, "http://" + hubConfig.Listen.Agent, adminBase})
	checkAdminBoundary(t, client, adminBase, consoleBase)
	bindProductOIDC(t, client, consoleBase, idp.URL)
	agentToken := createConsoleDevice(t, client, consoleBase, "agent1", "Integration development host")
	checkDeviceAudit(t, hub, agentToken)
	agentEnv := isolatedEnv(map[string]string{"REMOTE_MCP_AGENT1_TOKEN": agentToken})
	expectConsoleJSON(t, client, http.MethodPut, consoleBase, "/api/admin/maintenance/log-level", map[string]string{"level": "debug"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	status, headers, body, err := do(client, http.MethodPost, base+"/mcp", nil, nil)
	if err != nil || status != http.StatusUnauthorized || !strings.Contains(headers.Get("WWW-Authenticate"), "/.well-known/oauth-protected-resource/mcp") {
		t.Fatalf("unauthenticated MCP: status=%d headers=%v body=%s err=%v", status, headers, body, err)
	}
	waitFor(t, hub, func() bool {
		return strings.Contains(hub.logs.String(), `"reason":"invalid_bearer_header"`)
	})
	expectConsoleJSON(t, client, http.MethodPut, consoleBase, "/api/admin/maintenance/log-level", map[string]string{"level": "info"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	clientID := registerOAuthClient(t, client, base, "Two browser connectors")

	// Two pending flows share a browser, client ID and user, but have
	// independent cookies, authorization codes and refresh families.
	flowA := beginAuthorization(t, client, base, clientID, strings.Repeat("s", 8192))
	flowB := beginAuthorization(t, client, base, clientID, "other-connector")
	unbound := flowA
	unbound.client = &http.Client{Timeout: 5 * time.Second}
	unbound.login(t, testUsername, testPassword, http.StatusForbidden)
	tokenB := flowB.finishOIDC(t, productProviderID)
	tokenA := flowA.consent(t, flowA.login(t, testUsername, testPassword, http.StatusOK))
	testutil.Require(t, tokenA.Refresh != tokenB.Refresh, "independent grants share a refresh token")
	initialized, err := callRPC(context.Background(), client, base, tokenA.Access, 1, "initialize", map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "integration", "version": "1"},
	})
	if err != nil || initialized.ProtocolVersion != "2025-06-18" || !strings.Contains(initialized.Instructions, "list_devices") {
		t.Fatalf("MCP initialize: %+v (%v)", initialized, err)
	}
	notify(t, client, base, tokenA.Access, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	listed, err := callRPC(context.Background(), client, base, tokenA.Access, 2, "tools/list", map[string]any{})
	available := map[string]bool{}
	for _, tool := range listed.Tools {
		available[tool.Name] = true
	}
	testutil.Requiref(t, err == nil && available["read_file"] && available["run_command"], "offline tools/list: %+v (%v)", listed, err)
	assertDevice(t, client, base, tokenA.Access, "agent1", false)
	expectToolFailure(t, client, base, tokenA.Access, 1, "read_file",
		map[string]any{"device": "agent1", "path": "marker.txt"}, "offline")
	status, _, body, err = do(client, http.MethodGet, adminBase+"/metrics", nil, nil)
	if err != nil || status != http.StatusOK ||
		!bytes.Contains(body, []byte(`remote_mcp_mcp_tool_calls_total{outcome="offline",tool="read_file"} 1`)) ||
		!bytes.Contains(body, []byte(`remote_mcp_mcp_tool_call_duration_seconds_count{tool="read_file"} 1`)) {
		t.Fatalf("MCP metrics on the Admin listener: status=%d body=%s err=%v", status, body, err)
	}
	agent := startProcess(t, agentEnv, agentBinary(t), "-config", agentPath)
	waitFor(t, agent, func() bool { return deviceOnline(client, base, tokenA.Access, "agent1", true) })
	var wantAgentRoots []string
	if realAgentRoot, err := filepath.EvalSymlinks(agentRoot); err == nil && realAgentRoot != filepath.Clean(agentRoot) {
		wantAgentRoots = []string{realAgentRoot}
	}
	assertAllowedRoots(t, client, base, tokenA.Access, "agent1", wantAgentRoots)
	assertContent(t, client, base, tokenA.Access, "agent1", "marker.txt", "independent-agent")
	if !t.Run("agent_execution", func(t *testing.T) { checkAgentExecution(t, client, base, tokenA.Access, agentRoot) }) {
		return
	}
	jobs := &productJobFixture{
		client: client, base: base, consoleBase: consoleBase, adminBase: adminBase, access: tokenA.Access, otherAccess: tokenB.Access,
		clientID: clientID, workspace: agentRoot, agentPath: agentPath,
		hub: hub, agent: agent, agentToken: agentToken, startHub: h.start, collector: collector, owner: t,
	}
	for _, scenario := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"jobs", jobs.exercise},
		{"job_resume", jobs.checkJobResume},
		{"agent_config", jobs.checkManagedAgentConfig},
		{"agent_runtime", jobs.checkAgentRuntime},
		{"telemetry", func(t *testing.T) { checkSyncTrace(t, collector, client, base, tokenA.Access) }},
		{"telemetry_failures", jobs.checkSyncFailureTraces},
		{"edit_diagnostics", jobs.checkEditDiagnostics},
		{"file_revisions", jobs.checkFileRevisions},
		{"source_redaction", func(t *testing.T) {
			checkSourceRedaction(t, client, base, consoleBase, tokenA.Access, agentRoot, hubConfig.AgentWSURL)
		}},
		{"allowed_roots", func(t *testing.T) {
			checkAllowedRootsAgent(t, client, base, consoleBase, tokenA.Access, hubConfig.AgentWSURL, dir, externalRoot)
		}},
		{"hub_policy", func(t *testing.T) { checkHubPolicy(t, client, base, consoleBase, tokenA.Access) }},
		{"console_approvals", func(t *testing.T) { checkConsoleApprovals(t, client, base, consoleBase, tokenA.Access, agentRoot) }},
		{"admin_maintenance", func(t *testing.T) { checkAdminMaintenance(t, client, base, consoleBase, adminBase, tokenA.Access) }},
	} {
		if !t.Run(scenario.name, scenario.run) {
			return
		}
	}
	hub, agent = jobs.hub, jobs.agent
	testutil.Require(t, !strings.Contains(hub.logs.String(), "approval-approve"), "console audit exposed command text")

	a1 := refresh(t, client, base, clientID, tokenA.Refresh, http.StatusOK)
	if !t.Run("cancellation", func(t *testing.T) {
		checkCancellation(t, client, base, tokenA.Access, a1.Access, tokenB.Access)
	}) {
		return
	}
	t.Run("revocation_and_shutdown", func(t *testing.T) {
		checkProductGrantRevocation(t, client, base, consoleBase, clientID, tokenA.Access, a1)
		assertDevice(t, client, base, tokenB.Access, "agent1", true)

		checkGracefulProductShutdown(t, client, hub, consoleBase)
		hub = h.start(t)
		waitFor(t, agent, func() bool { return deviceOnline(client, base, tokenB.Access, "agent1", true) })
		assertUnauthorized(t, client, base, a1.Access)
		b2 := refresh(t, client, base, clientID, tokenB.Refresh, http.StatusOK)
		expectConsoleJSON(t, client, http.MethodPost, consoleBase, "/api/admin/maintenance/revoke-all", struct{}{}, proxyConsoleHeaders(true), http.StatusOK, nil)
		assertUnauthorized(t, client, base, b2.Access)
		hub.stop()
		h.start(t)
		assertUnauthorized(t, client, base, b2.Access)
		refresh(t, client, base, clientID, b2.Refresh, http.StatusBadRequest)
	})
}

func bindProductOIDC(t *testing.T, client *http.Client, consoleBase, issuer string) {
	t.Helper()
	provider := map[string]any{
		"providerId": productProviderID, "displayName": "Integration IdP", "issuer": issuer,
		"clientId": "test-client", "clientSecret": "test-secret", "scopes": []string{"openid"},
		"groupsClaim": "groups", "usernameClaim": "preferred_username", "allowedGroups": []string{}, "allowedEmails": []string{},
		"enabled": true, "enabledForConsole": true, "enabledForOAuth": true,
	}
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, "/api/admin/oidc-providers", provider, proxyConsoleHeaders(true), http.StatusCreated, nil)
	var binding struct{ Location string }
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, "/api/account/oidc/"+productProviderID+"/bind", map[string]string{"next": "/account"}, proxyConsoleHeaders(true), http.StatusOK, &binding)
	testutil.Require(t, binding.Location != "", "product IdP binding did not return an authorization location")
	status, headers, body, err := do(client, http.MethodGet, binding.Location, nil, nil)
	testutil.Requiref(t, err == nil && status == http.StatusFound, "product IdP authorization: status=%d body=%s err=%v", status, body, err)
	status, _, body, err = do(client, http.MethodGet, headers.Get("Location"), nil, map[string]string{"Remote-User": testUsername})
	testutil.Requiref(t, err == nil && status == http.StatusSeeOther, "product IdP bind callback: status=%d body=%s err=%v", status, body, err)
}

func checkConsoleBoundary(t *testing.T, client *http.Client, base string, otherListeners []string) {
	t.Helper()
	status, headers, body, err := consoleRequest(client, http.MethodGet, base, "/devices", nil, proxyConsoleHeaders(false))
	if err != nil || status != http.StatusOK || !strings.HasPrefix(headers.Get("Content-Type"), "text/html") || !bytes.Contains(body, []byte(`id="root"`)) {
		t.Fatalf("console GET /devices: status=%d body=%s err=%v", status, body, err)
	}
	for _, other := range otherListeners {
		status, _, _, err := consoleRequest(client, http.MethodGet, other, "/api/devices", nil, proxyConsoleHeaders(false))
		testutil.Requiref(t, err == nil && status == http.StatusNotFound, "console API on %s: HTTP %d, want 404 (%v)", other, status, err)
	}
	expectConsoleProblem(t, client, http.MethodGet, base, "/api/devices", nil, nil, http.StatusForbidden, "forbidden")
	var dashboard struct {
		SampledAt time.Time `json:"sampledAt"`
	}
	readConsoleJSON(t, client, base, "/api/admin/dashboard", &dashboard)
	testutil.Require(t, !dashboard.SampledAt.IsZero(), "console GET /api/admin/dashboard omitted the Hub metrics snapshot timestamp")
}

func checkAdminBoundary(t *testing.T, client *http.Client, adminBase, consoleBase string) {
	t.Helper()
	headers := map[string]string{"Authorization": "Bearer " + testAdminToken}
	for _, path := range []string{"/admin/devices", "/admin/clients"} {
		expectConsoleProblem(t, client, http.MethodGet, adminBase, path, nil, headers, http.StatusNotFound, "not_found")
	}
	headers["Origin"] = consoleBase
	expectConsoleProblem(t, client, http.MethodPost, adminBase, "/admin/pause", nil, headers, http.StatusForbidden, "forbidden_browser_request")
}

func checkDeviceAudit(t *testing.T, hub *process, token string) {
	t.Helper()
	logs := hub.logs.String()
	testutil.Require(t, !strings.Contains(logs, token), "Hub logs exposed the issued device token")
	findAudit(t, logs, func(row auditEntry) bool {
		return row.Type == "console.device.create" && row.Outcome == "ok" && row.AuthType == "proxy_header" &&
			strings.HasPrefix(row.UserID, "usr_") && row.OwnerID == row.UserID
	})
}

func checkConsoleApprovals(t *testing.T, client *http.Client, base, consoleBase, access, cwd string) {
	t.Helper()
	putConsolePolicy(t, client, consoleBase, "agent1", "run_command", "ask", proxyConsoleHeaders(false))
	stream := openProductEvents(t, client, consoleBase, testUsername)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	const command = "printf approval-approve"
	done := startToolCall(ctx, client, base, access, 902, "run_command",
		map[string]any{"device": "agent1", "command": command, "cwd": cwd})
	stream.wait(t, "approvals", func(payload string) bool {
		var event struct {
			PendingCount int `json:"pendingCount"`
		}
		return json.Unmarshal([]byte(payload), &event) == nil && event.PendingCount == 1
	})
	var queue approvalQueue
	readConsoleJSON(t, client, consoleBase, "/api/approvals", &queue)
	if len(queue.Approvals) != 1 {
		t.Fatalf("pending approvals = %d, want 1", len(queue.Approvals))
	}
	pending := queue.Approvals[0]
	var args struct {
		Command string `json:"command"`
		Cwd     string `json:"cwd"`
	}
	if pending.ID == "" || pending.DeviceID != "agent1" || pending.ToolName != "run_command" ||
		!pending.CredentialBound || pending.Scope.Workspace != cwd ||
		json.Unmarshal([]byte(pending.Arguments), &args) != nil || args.Command != command || args.Cwd != cwd {
		t.Fatalf("approval API did not describe the bound execution: %+v", pending)
	}
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, "/api/approvals/"+pending.ID+"/resolve", map[string]string{"decision": "approve"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	select {
	case outcome := <-done:
		if outcome.err != nil || outcome.result.IsError || !strings.Contains(string(outcome.result.Structured), "approval-approve") {
			t.Fatalf("approved command did not execute: %s (%v)", outcome.result.Structured, outcome.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("approved command did not finish")
	}
	putConsolePolicy(t, client, consoleBase, "agent1", "run_command", "", proxyConsoleHeaders(true))
}

func checkAdminMaintenance(t *testing.T, client *http.Client, base, consoleBase, adminBase, access string) {
	t.Helper()
	status, _, _, err := do(client, http.MethodPost, adminBase+"/admin/pause", nil, map[string]string{"Authorization": "Bearer " + testAdminToken})
	testutil.Requiref(t, err == nil && status == http.StatusOK, "Admin pause: HTTP %d (%v)", status, err)
	expectToolFailure(t, client, base, access, 905, "read_file",
		map[string]any{"device": "agent1", "path": "marker.txt"}, "paused")
	expectConsoleJSON(t, client, http.MethodPut, consoleBase, "/api/admin/maintenance/paused", map[string]bool{"paused": false}, proxyConsoleHeaders(false), http.StatusOK, nil)
	assertContent(t, client, base, access, "agent1", "marker.txt", "independent-agent")
}

func checkHubPolicy(t *testing.T, client *http.Client, base, consoleBase, access string) {
	t.Helper()
	ctx := context.Background()
	putConsolePolicy(t, client, consoleBase, "agent1", "read_file", "allow", proxyConsoleHeaders(false))
	putConsolePolicy(t, client, consoleBase, "*", "read_file", "deny", proxyConsoleHeaders(false))
	expectToolFailure(t, client, base, access, 29, "read_file",
		map[string]any{"device": "agent1", "path": "marker.txt"}, "denied")
	listed, err := callTool(ctx, client, base, access, 31, "list_devices", map[string]any{})
	var devices struct {
		Devices []device.Info `json:"devices"`
	}
	if err != nil || listed.IsError || json.Unmarshal(listed.Structured, &devices) != nil {
		t.Fatalf("live policy summary missing: %s (%v)", listed.Structured, err)
	}
	if !slices.ContainsFunc(devices.Devices, func(info device.Info) bool {
		return info.ID == "agent1" && info.Platform == "linux" &&
			slices.Contains(info.Deny, "read_file") && slices.Contains(info.Deny, "move_file")
	}) {
		t.Fatalf("live policy summary missing: %s (%v)", listed.Structured, err)
	}
	putConsolePolicy(t, client, consoleBase, "*", "read_file", "", proxyConsoleHeaders(true))
	putConsolePolicy(t, client, consoleBase, "agent1", "read_file", "", proxyConsoleHeaders(false))
}

func checkAgentExecution(t *testing.T, client *http.Client, base, access, workspace string) {
	t.Helper()
	call := func(name string, args map[string]any) rpcResult {
		args["device"] = "agent1"
		result, err := callTool(context.Background(), client, base, access, 20, name, args)
		testutil.Requiref(t, err == nil && !result.IsError, "%s: %+v (%v)", name, result, err)
		var value map[string]any
		if json.Unmarshal(result.Structured, &value) != nil || value["device"] != "agent1" {
			t.Fatalf("%s did not identify executing device: %s", name, result.Structured)
		}
		return result
	}
	command := call("run_command", map[string]any{
		"command":         `printf '%s/%s' "$MCP_INTEGRATION_VALUE" "$TRELLIS_CONTEXT_ID" | tr a-z A-Z; test -z "$REMOTE_MCP_AGENT1_TOKEN"`,
		"env":             map[string]string{"TRELLIS_CONTEXT_ID": "window $5"},
		"timeout_seconds": json.Number("4.5e1"),
	})
	if !strings.Contains(string(command.Structured), "HOST-ENVIRONMENT/WINDOW $5") || !strings.Contains(string(command.Structured), `"exit_code":0`) {
		t.Fatalf("shell/environment execution failed: %s", command.Structured)
	}
	const path = "new/nested/example.go"
	const original = "package nested\n// placeholder\n"
	realWorkspace, err := filepath.EvalSymlinks(workspace)
	testutil.NoError(t, err)
	wantAbsPath := filepath.Join(realWorkspace, path)
	written := call("write_file", map[string]any{"path": path, "content": original, "mode": "0644", "if_absent": true})
	var writeOut struct {
		Path         string `json:"path"`
		FileRevision string `json:"file_revision"`
	}
	testutil.NoError(t, json.Unmarshal(written.Structured, &writeOut))
	testutil.Requiref(t, writeOut.Path == wantAbsPath, "write_file path = %q, want %q", writeOut.Path, wantAbsPath)
	page := call("read_file", map[string]any{"path": path, "end_line": json.Number("1.0"), "include_total_lines": true})
	var read struct {
		Path         string `json:"path"`
		FileRevision string `json:"file_revision"`
		FileBytes    int    `json:"file_bytes"`
		TotalLines   int    `json:"total_lines"`
		Truncated    bool   `json:"truncated"`
	}
	testutil.NoError(t, json.Unmarshal(page.Structured, &read))
	testutil.Requiref(t, read.Path == wantAbsPath && read.Truncated && read.FileBytes == len(original) && read.TotalLines == 2, "first page: %s", page.Structured)
	testutil.Require(t, read.FileRevision != "" && read.FileRevision == writeOut.FileRevision, "partial read did not return the committed revision")
	pastEnd := call("read_file", map[string]any{"path": path, "start_line": 3})
	var eofPage struct {
		Path       string `json:"path"`
		Content    string `json:"content"`
		StartLine  int    `json:"start_line"`
		EndLine    int    `json:"end_line"`
		TotalLines int    `json:"total_lines"`
		Truncated  bool   `json:"truncated"`
	}
	testutil.NoError(t, json.Unmarshal(pastEnd.Structured, &eofPage))
	testutil.Requiref(t, eofPage.Path == wantAbsPath && eofPage.Content == "" && eofPage.StartLine == 3 && eofPage.EndLine == 0 && eofPage.TotalLines == 2 && !eofPage.Truncated, "unexpected EOF page: %s", pastEnd.Structured)
	edited := call("edit_file", map[string]any{"path": path, "if_revision": read.FileRevision, "edits": []map[string]string{
		{"old_text": "placeholder", "new_text": "searchable-example"},
		{"old_text": "package nested", "new_text": "package example"},
	}})
	var editOut struct {
		FileRevision string `json:"file_revision"`
	}
	testutil.NoError(t, json.Unmarshal(edited.Structured, &editOut))
	revision := assertContent(t, client, base, access, "agent1", path, "package example\n// searchable-example")
	testutil.Require(t, revision != read.FileRevision && revision == editOut.FileRevision, "batch edit did not return the new revision")
	info, err := os.Stat(filepath.Join(workspace, path))
	testutil.NoError(t, err)
	testutil.Requiref(t, info.Mode().Perm() == 0644, "unexpected mode after write and edit: %v", info.Mode())
	content := call("search_content", map[string]any{"path": ".", "pattern": "searchable-example", "glob": "*.go"})
	if !strings.Contains(string(content.Structured), "example.go") {
		t.Fatalf("content search failed: %s", content.Structured)
	}
	files := call("search_files", map[string]any{"path": ".", "pattern": "*.go"})
	if !strings.Contains(string(files.Structured), "example.go") {
		t.Fatalf("file search failed: %s", files.Structured)
	}
	expectToolFailure(t, client, base, access, 21, "move_file",
		map[string]any{"device": "agent1", "source": "marker.txt", "destination": "moved.txt"}, "denied")
}

func checkSourceRedaction(t *testing.T, client *http.Client, base, consoleBase, access, workspace, agentWSURL string) {
	t.Helper()
	const settings = "/api/admin/settings"
	var initial, saved struct {
		Config   config.OutputRedactionConfig `json:"outputRedaction"`
		Revision string                       `json:"outputRedactionRevision"`
	}
	readConsoleJSON(t, client, consoleBase, settings, &initial)
	cfg := initial.Config
	cfg.Enabled = true
	expectConsoleJSON(t, client, http.MethodPatch, consoleBase, settings, map[string]any{
		"outputRedaction": cfg, "expectedRevision": initial.Revision,
	}, proxyConsoleHeaders(true), http.StatusOK, &saved)
	defer expectConsoleJSON(t, client, http.MethodPatch, consoleBase, settings, map[string]any{
		"outputRedaction": initial.Config, "expectedRevision": saved.Revision,
	}, proxyConsoleHeaders(true), http.StatusOK, nil)

	const source = "\ufeff" + `class TicketRowCell : IVirtualizedGridCell
    var ticket = new PerformanceRetirement(before);
    string starToken = "★" + term;
    public Receipt(Ticket ticket) { this.ticket = ticket; }
    var ticket = BeginRetirement();
`
	const path = "Example.cs"
	file := filepath.Join(workspace, path)
	testutil.NoError(t, os.WriteFile(file, []byte(source), 0600))
	result, err := callTool(t.Context(), client, base, access, 22, "read_file", map[string]any{"device": "agent1", "path": path})
	var page struct {
		Content      string
		FileRevision string `json:"file_revision"`
	}
	if err != nil || result.IsError || json.Unmarshal(result.Structured, &page) != nil || page.Content != source ||
		bytes.Contains(result.Structured, []byte(`"redacted":`)) {
		t.Fatalf("unexpected source projection: %s (%v)", result.Structured, err)
	}
	updated := strings.NewReplacer("before", "after", "BeginRetirement", "NextRetirement").Replace(source)
	const credential = "ghp_12345678901234567890"
	want := updated + "var password = \"s1\";\nvar ticket = \"" + credential + "\";\n"
	edit, err := callTool(t.Context(), client, base, access, 23, "edit_file", map[string]any{
		"device": "agent1", "path": path, "if_revision": page.FileRevision, "old_text": source, "new_text": want,
	})
	var view struct {
		Diff     string
		Redacted bool
	}
	if err != nil || edit.IsError || json.Unmarshal(edit.Structured, &view) != nil || !view.Redacted || strings.Contains(view.Diff, credential) {
		t.Fatalf("credential in diff was not protected: %s (%v)", edit.Structured, err)
	}
	for _, line := range []string{
		" \ufeffclass TicketRowCell : IVirtualizedGridCell", "-    var ticket = new PerformanceRetirement(before);",
		"+    var ticket = new PerformanceRetirement(after);", `+    string starToken = "★" + term;`,
		"+    public Receipt(Ticket ticket) { this.ticket = ticket; }",
		"-    var ticket = BeginRetirement();", "+    var ticket = NextRetirement();",
		`+var password = "s1";`, `+var ticket = "[redacted]";`,
	} {
		if !strings.Contains(view.Diff, line) {
			t.Errorf("missing %q in diff %q", line, view.Diff)
		}
	}
	disk, err := os.ReadFile(file)
	testutil.NoError(t, err)
	testutil.Requiref(t, string(disk) == want, "redaction changed the file: %q", disk)

	// Exercise the native engine on a separate Agent without changing agent1's managed search settings.
	nativeRoot, nativeDir := t.TempDir(), t.TempDir()
	token := createConsoleDevice(t, client, consoleBase, "native", "Native search")
	nativeConfig := writeJSON(t, filepath.Join(nativeDir, "agent.json"), config.AgentConfig{
		DeviceID: "native", HubWSURL: agentWSURL, TokenEnv: "REMOTE_MCP_NATIVE_TOKEN",
		ManagedConfig: config.ManagedConfig{Workspace: nativeRoot, Search: config.SearchConfig{Engine: config.SearchEngineNative}},
	})
	agent := startProcess(t, isolatedEnv(map[string]string{
		"REMOTE_MCP_NATIVE_TOKEN": token, "XDG_STATE_HOME": filepath.Join(nativeDir, "state"),
	}), agentBinary(t), "-config", nativeConfig)
	waitFor(t, agent, func() bool { return deviceOnline(client, base, access, "native", true) })
	generation := readConsoleDevice(t, client, consoleBase, "native").Generation
	defer expectConsoleJSON(t, client, http.MethodDelete, consoleBase, "/api/devices/native", nil, proxyDeviceHeaders(generation), http.StatusOK, nil)
	defer agent.stop()

	for _, target := range []struct{ device, root, engine string }{
		{"agent1", workspace, config.SearchEngineRG},
		{"native", nativeRoot, config.SearchEngineNative},
	} {
		t.Run(target.engine, func(t *testing.T) {
			const line = "accessToken = PerformanceRetirement;"
			const before = "password=reference"
			const after = "secret=value"
			dir := filepath.Join(target.root, "mixed")
			testutil.NoError(t, os.Mkdir(dir, 0700))
			for _, name := range []string{"Row.cs", "Script.csx", "Config.yaml"} {
				testutil.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(before+"\n"+line+"\n"+after+"\n"), 0600))
			}
			realTargetRoot, err := filepath.EvalSymlinks(target.root)
			testutil.NoError(t, err)
			check := func(raw []byte) {
				t.Helper()
				type match struct {
					Path          string
					Line          int
					Text          string
					Before, After [1]string
				}
				var search struct {
					Engine   string
					Redacted bool
					Matches  []match
				}
				testutil.NoError(t, json.Unmarshal(raw, &search))
				want := []match{
					{filepath.Join(realTargetRoot, "mixed", "Row.cs"), 2, line, [1]string{before}, [1]string{after}},
					{filepath.Join(realTargetRoot, "mixed", "Script.csx"), 2, line, [1]string{before}, [1]string{after}},
					{filepath.Join(realTargetRoot, "mixed", "Config.yaml"), 2, "accessToken = [redacted];", [1]string{"password=[redacted]"}, [1]string{"secret=[redacted]"}},
				}
				if search.Engine != target.engine || !search.Redacted || len(search.Matches) != len(want) {
					t.Fatalf("unexpected search result: %s", raw)
				}
				for _, hit := range want {
					testutil.Requiref(t, slices.Contains(search.Matches, hit), "missing %+v in %s", hit, raw)
				}
			}
			args := map[string]any{"device": target.device, "path": "mixed", "pattern": "PerformanceRetirement", "context_lines": 1}
			result, err := callTool(t.Context(), client, base, access, 24, "search_content", args)
			testutil.NoError(t, err)
			testutil.Requiref(t, !result.IsError, "search_content failed: %s", result.Structured)
			check(result.Structured)
			delete(args, "device")
			submitted := callJob(t, client, base, access, 25, "submit_job", map[string]any{
				"device": target.device, "tool": "search_content", "arguments": args, "wait_seconds": 5,
			})
			polled := callJob(t, client, base, access, 26, "get_job", map[string]any{"job_id": submitted.Job.ID})
			for _, view := range []jobView{submitted, polled} {
				testutil.Requiref(t, view.Job.Status == store.JobSucceeded, "search job failed: %+v", view.Job)
				var stored struct{ Value json.RawMessage }
				testutil.NoError(t, json.Unmarshal(view.Job.ResultJSON, &stored))
				check(stored.Value)
			}
		})
	}
}

func checkAllowedRootsAgent(t *testing.T, client *http.Client, base, consoleBase, access, agentWSURL, dir, externalRoot string) {
	t.Helper()
	home := filepath.Join(dir, "roots-home")
	projects, archive := filepath.Join(home, "projects"), filepath.Join(home, "archive")
	configDir := filepath.Join(home, ".config", "ha1bara-remote-mcp")
	for _, path := range []string{projects, archive, configDir} {
		testutil.NoError(t, os.MkdirAll(path, 0700))
	}
	for path, content := range map[string]string{
		filepath.Join(projects, "project.txt"): "project-root-file",
		filepath.Join(archive, "archive.txt"):  "archive-root-file",
		filepath.Join(home, "hidden.txt"):      "outside-allowed-roots",
	} {
		testutil.NoError(t, os.WriteFile(path, []byte(content), 0600))
	}
	link := filepath.Join(home, "projects-link")
	testutil.NoError(t, os.Symlink(projects, link))
	configPath := filepath.Join(configDir, "agent.json")
	writeJSON(t, configPath, config.AgentConfig{
		DeviceID: "roots-agent", HubWSURL: agentWSURL, TokenEnv: "REMOTE_MCP_ROOTS_TOKEN",
		ManagedConfig: config.ManagedConfig{
			Workspace: home,
			Files: config.FilesConfig{
				AllowedRoots:  []string{archive + "/.", link, projects, externalRoot + "/."},
				ReadonlyPaths: []string{externalRoot},
			},
			Terminal: config.TerminalConfig{Shell: "/bin/bash", LoginEnv: new(false)},
		},
	})
	token := createConsoleDevice(t, client, consoleBase, "roots-agent", "Allowed roots integration host")
	env := isolatedEnv(map[string]string{
		"REMOTE_MCP_ROOTS_TOKEN": token, "HOME": home, "XDG_CONFIG_HOME": filepath.Dir(configDir), "XDG_STATE_HOME": filepath.Join(dir, "roots-state"),
	})
	agent := startProcess(t, env, agentBinary(t), "-config", configPath)
	waitFor(t, agent, func() bool { return deviceOnline(client, base, access, "roots-agent", true) })
	want := []string{archive, projects, externalRoot}
	assertAllowedRoots(t, client, base, access, "roots-agent", want)
	registered := readConsoleDevice(t, client, consoleBase, "roots-agent")
	if !slices.Equal(registered.AllowedRoots, want) {
		t.Fatalf("console roots: got %v, want %v", registered.AllowedRoots, want)
	}
	assertContent(t, client, base, access, "roots-agent", "projects/project.txt", "project-root-file")
	assertContent(t, client, base, access, "roots-agent", filepath.Join(externalRoot, "marker.txt"), "external-root-file")
	assertFileDenied(t, client, base, access, "roots-agent", configPath)
	assertFileDenied(t, client, base, access, "roots-agent", filepath.Join(home, "hidden.txt"))
	testutil.NoError(t, os.Mkdir(filepath.Join(projects, "assets"), 0700))
	testutil.NoError(t, os.WriteFile(filepath.Join(projects, "assets", "note"), []byte("asset"), 0600))
	moved, err := callTool(t.Context(), client, base, access, 14, "move_file", map[string]any{
		"device": "roots-agent", "source": "projects/assets", "destination": "archive/new/assets", "create_parents": true,
	})
	testutil.Requiref(t, err == nil && !moved.IsError, "directory move: %s (%v)", moved.Structured, err)
	assertContent(t, client, base, access, "roots-agent", "archive/new/assets/note", "asset")
	realArchive, err := filepath.EvalSymlinks(archive)
	testutil.NoError(t, err)
	partialJSON, err := json.Marshal(filepath.Join(realArchive, "new"))
	testutil.NoError(t, err)
	listing, err := callTool(t.Context(), client, base, access, 15, "list_directory", map[string]any{
		"device": "roots-agent", "path": "archive", "depth": 2, "max_entries": 2,
	})
	testutil.Requiref(t, err == nil && !listing.IsError && bytes.Contains(listing.Structured, []byte(`"truncated_reason":"max_entries"`)) &&
		bytes.Contains(listing.Structured, []byte(`"partial_directory":`+string(partialJSON))), "listing after move: %s (%v)", listing.Structured, err)
	checkReadOnlyScreenshots(t, client, base, access, externalRoot)
	agent.stop()
	waitFor(t, nil, func() bool { return deviceOnline(client, base, access, "roots-agent", false) })
	assertAllowedRoots(t, client, base, access, "roots-agent", want)
	expectConsoleJSON(t, client, http.MethodDelete, consoleBase, "/api/devices/roots-agent", nil, proxyDeviceHeaders(registered.Generation), http.StatusOK, nil)
}

func checkCancellation(t *testing.T, client *http.Client, base, accessA, refreshedA, accessB string) {
	t.Helper()
	type result struct {
		name  string
		value rpcResult
		err   error
	}
	ready, done := make(chan struct{}, 2), make(chan result, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, item := range []struct{ name, access string }{{"A", accessA}, {"B", accessB}} {
		go func(name, token string) {
			value, err := callTool(ctx, client, base, token, 99, "run_command", map[string]any{
				"device": "agent1", "command": "sleep 50", "timeout_seconds": 45,
			}, ready)
			done <- result{name, value, err}
		}(item.name, item.access)
	}
	for range 2 {
		select {
		case <-ready:
		case got := <-done:
			t.Fatalf("command did not remain running: %+v (%v)", got.value, got.err)
		case <-time.After(10 * time.Second):
			t.Fatal("pending commands did not receive SSE keepalives")
		}
	}
	notifyCancel := func(access, wantName string) {
		t.Helper()
		notify(t, client, base, access, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99,"reason":"integration test"}}`)
		select {
		case got := <-done:
			if got.name != wantName || got.err != nil || !got.value.IsError || !strings.Contains(string(got.value.Structured), "cancel") {
				t.Fatalf("expected cancellation of %s, got %s: %+v (%v)", wantName, got.name, got.value, got.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("call %s did not respond to cancellation", wantName)
		}
	}
	notifyCancel(refreshedA, "A")
	select {
	case got := <-done:
		t.Fatalf("cancellation affected the other connector: %+v (%v)", got.value, got.err)
	case <-time.After(300 * time.Millisecond):
	}
	assertContent(t, client, base, accessB, "agent1", "other.txt", "second-agent-file")
	notifyCancel(accessB, "B")
}
