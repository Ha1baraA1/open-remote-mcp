package integration

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
)

type patInput struct {
	Name          string             `json:"name"`
	ExpiresInDays int                `json:"expiresInDays,omitempty"`
	DeviceScope   device.DeviceScope `json:"deviceScope"`
	AllowedTools  []string           `json:"allowedTools,omitempty"`
}

type claimedPAT struct {
	TokenID string `json:"tokenId"`
	GrantID string `json:"grantId"`
	Token   string `json:"token"`
}

func claimPAT(t *testing.T, client *http.Client, consoleBase string, issued issuedConsoleSecret, headers map[string]string) claimedPAT {
	t.Helper()
	if issued.TokenID == "" || issued.SecretKey == "" || issued.SecretPath != "/tokens/secret/"+issued.SecretKey {
		t.Fatal("Console did not return a valid PAT claim link")
	}
	var pat claimedPAT
	claimConsoleSecret(t, client, consoleBase, "token", issued.SecretKey, headers, &pat)
	if pat.TokenID != issued.TokenID || !strings.HasPrefix(pat.GrantID, store.PATGrantPrefix) || !store.ValidPATFormat(pat.Token) {
		t.Fatal("Console did not return a valid PAT and grant for the issued credential")
	}
	return pat
}

func expectPATReauth(t *testing.T, client *http.Client, consoleBase, path string, input any) {
	t.Helper()
	problem := expectConsoleProblem(t, client, http.MethodPost, consoleBase, path, input, proxyConsoleHeaders(false), http.StatusForbidden, "reauth_required")
	testutil.Requiref(t, problem.Reauth != nil && problem.Reauth.Mode == config.ConsoleAuthModeProxyHeader, "POST %s omitted the proxy Reauth challenge", path)
}

func TestPersonalAccessTokens(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	agentRoot := t.TempDir()
	const fileName, fileContent = "hello.txt", "pat-hello-world"
	testutil.NoError(t, os.WriteFile(filepath.Join(agentRoot, fileName), []byte(fileContent), 0600))

	collector := newTraceCollector(t)
	hubConfig := newHubConfig(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader)
	hubConfig.Telemetry.OTLPEndpoint = collector.URL
	base, consoleBase := hubConfig.PublicURL, hubConfig.ConsoleOrigin
	adminBase := "http://" + hubConfig.Listen.Admin
	h := prepareHub(t, hubConfig, dir)
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	h.bootstrapProxyAdmin(t, true)
	hub := h.start(t)
	client := &http.Client{Timeout: 10 * time.Second}

	fetchPage(t, client, base+"/.well-known/oauth-protected-resource/mcp", http.StatusNotFound)
	status, headers, _, err := do(client, http.MethodPost, base+"/mcp", nil, nil)
	if err != nil || status != http.StatusUnauthorized || headers.Get("WWW-Authenticate") != `Bearer realm="ha1bara-remote-mcp"` {
		t.Fatalf("pat_only unauthenticated MCP: HTTP %d, challenge=%q (%v)", status, headers.Get("WWW-Authenticate"), err)
	}

	agentToken := createConsoleDevice(t, client, consoleBase, "agent1", "Primary agent")
	createConsoleDevice(t, client, consoleBase, "agent2", "Secondary agent")
	agent := startTestAgent(t, dir, agentRoot, "agent1", hubConfig.AgentWSURL, agentToken)

	const tokensPath = "/api/tokens"
	headersWithoutReauth := proxyConsoleHeaders(false)
	headersWithReauth := proxyConsoleHeaders(true)
	fullInput := patInput{Name: "full-cli", ExpiresInDays: 30, DeviceScope: device.AllDevicesScope()}
	expectPATReauth(t, client, consoleBase, tokensPath, fullInput)
	var fullIssue issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, tokensPath, fullInput, headersWithReauth, http.StatusCreated, &fullIssue)
	claimPath := "/api/token-secrets/" + url.PathEscape(fullIssue.SecretKey) + "/claim"
	expectConsoleProblem(t, client, http.MethodGet, consoleBase, claimPath, nil, headersWithoutReauth, http.StatusMethodNotAllowed, "method_not_allowed")
	full := claimPAT(t, client, consoleBase, fullIssue, headersWithoutReauth)
	expectConsoleProblem(t, client, http.MethodPost, consoleBase, claimPath, struct{}{}, headersWithoutReauth, http.StatusNotFound, "token_unavailable")

	var scopedIssue issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, tokensPath, patInput{
		Name: "readonly-agent1", ExpiresInDays: 30, DeviceScope: device.SelectedDevicesScope("agent1"), AllowedTools: []string{"read_file"},
	}, headersWithReauth, http.StatusCreated, &scopedIssue)
	scoped := claimPAT(t, client, consoleBase, scopedIssue, headersWithoutReauth)
	waitFor(t, agent, func() bool {
		return deviceOnline(client, base, full.Token, "agent1", true)
	})

	listed, err := listDevices(client, base, scoped.Token)
	testutil.Requiref(t, err == nil && len(listed) == 1 && listed[0].ID == "agent1", "scoped PAT listed devices outside agent1: %+v (%v)", listed, err)
	read, err := callTool(t.Context(), client, base, scoped.Token, 2, "read_file", map[string]any{"path": fileName})
	if err != nil || read.IsError || !strings.Contains(string(read.Structured), fileContent) {
		t.Fatalf("scoped PAT did not auto-route read_file to agent1: %s (%v)", read.Structured, err)
	}
	for i, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"run_command", map[string]any{"device": "agent1", "command": "exit 0"}},
		{"read_file", map[string]any{"device": "agent2", "path": fileName}},
		{"submit_job", map[string]any{"device": "agent2", "tool": "read_file", "arguments": map[string]any{"path": fileName}}},
		{"submit_job", map[string]any{"device": "agent1", "tool": "get_file_info", "arguments": map[string]any{"path": fileName}}},
	} {
		expectToolFailure(t, client, base, scoped.Token, 10+i, tc.tool, tc.args, "denied")
	}
	expectToolFailure(t, client, base, full.Token, 14, "read_file", map[string]any{"device": "agent2", "path": fileName}, "offline")

	putConsolePolicy(t, client, consoleBase, "agent1", "run_command", "ask", proxyConsoleHeaders(false))
	const protectedOutput = "pat-job-private-output"
	submittedID := submitPendingJob(t, client, base, full.Token, 20, map[string]any{
		"device": "agent1", "tool": "run_command", "arguments": map[string]any{"command": "cat", "stdin": protectedOutput},
	})
	for i, tool := range []string{"get_job", "cancel_job"} {
		failure := expectToolFailure(t, client, base, scoped.Token, 21+i, tool, map[string]any{"job_id": submittedID}, "")
		if failure.Error != "job is unavailable" {
			t.Fatalf("unexpected response to %s from another PAT grant: %q", tool, failure.Error)
		}
	}

	rotatePath := tokensPath + "/" + full.TokenID + "/rotate"
	expectPATReauth(t, client, consoleBase, rotatePath, struct{}{})
	assertContent(t, client, base, full.Token, "agent1", fileName, fileContent)
	var rotatedIssue issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, rotatePath,
		struct{}{}, headersWithReauth, http.StatusOK, &rotatedIssue)
	rotated := claimPAT(t, client, consoleBase, rotatedIssue, headersWithoutReauth)
	if rotated.TokenID != full.TokenID || rotated.GrantID == full.GrantID || rotated.Token == full.Token {
		t.Fatal("rotation failed to replace the PAT and grant while preserving the token ID")
	}
	assertUnauthorized(t, client, base, full.Token)
	var invalidated struct{ Job consoleJobView }
	readConsoleJSON(t, client, consoleBase, "/api/jobs/"+submittedID, &invalidated)
	if invalidated.Job.Status != store.JobDenied && invalidated.Job.Status != store.JobCancelled {
		t.Fatalf("rotation did not invalidate old grant's pending job: %s", invalidated.Job.Status)
	}

	expectConsoleJSON(t, client, http.MethodDelete, consoleBase, tokensPath+"/"+scoped.TokenID,
		nil, headersWithoutReauth, http.StatusOK, nil)
	assertUnauthorized(t, client, base, scoped.Token)

	putConsolePolicy(t, client, consoleBase, "agent1", "run_command", "allow", proxyConsoleHeaders(true))
	command, err := callTool(t.Context(), client, base, rotated.Token, 30, "run_command", map[string]any{
		"device": "agent1", "command": "cat; exit 7", "stdin": protectedOutput,
	})
	var run struct {
		ExitCode int    `json:"exit_code"`
		Stdout   string `json:"stdout"`
	}
	if err != nil || command.IsError || json.Unmarshal(command.Structured, &run) != nil || run.ExitCode != 7 || run.Stdout != protectedOutput {
		t.Fatalf("rotated PAT did not execute command with the expected exit status (%v)", err)
	}
	checkPATObservability(t, collector, hub, rotated.GrantID, protectedOutput, agentToken, full.Token, scoped.Token, rotated.Token)
	checkExecutionMetric(t, client, adminBase, "sync", "run_command", "command", "nonzero_exit", 1)

	// The rotated grant has a synchronous call but has never submitted a job.
	list, err := callTool(t.Context(), client, base, rotated.Token, 31, "list_jobs", map[string]any{})
	var jobs struct{ Jobs []mcpJob }
	if err != nil || list.IsError || json.Unmarshal(list.Structured, &jobs) != nil || jobs.Jobs == nil || len(jobs.Jobs) != 0 {
		t.Fatal("MCP list_jobs returned unexpected records for the rotated grant")
	}
	hub.stop()
	h.start(t)
	var history struct {
		Jobs []struct {
			Mode, DeviceID, ToolName, TargetSummary, AuthType, GrantID, RequestID, OutcomeReason string
			ExitCode                                                                             int
		}
	}
	body := readConsoleJSON(t, client, consoleBase, "/api/jobs?mode=sync&includeHub=true", &history)
	for _, private := range []string{protectedOutput, fileContent, rotated.Token} {
		testutil.Require(t, !bytes.Contains(body, []byte(private)), "Console history exposed private request or result data")
	}
	var auditHistory struct{ Jobs []json.RawMessage }
	auditBody := readConsoleJSON(t, client, consoleBase, "/api/admin/audit/jobs?mode=sync&includeHub=true", &auditHistory)
	for _, private := range []string{protectedOutput, fileName, fileContent, rotated.Token} {
		testutil.Require(t, !bytes.Contains(auditBody, []byte(private)), "Admin audit history exposed target summary or private data")
	}
	var commandSeen, listSeen bool
	for _, row := range history.Jobs {
		if row.GrantID != rotated.GrantID {
			continue
		}
		testutil.Require(t, row.Mode == "sync" && row.AuthType == "pat" && row.RequestID != "", "missing call identity")
		switch row.ToolName {
		case "run_command":
			commandSeen = row.DeviceID == "agent1" && row.ExitCode == 7 && row.OutcomeReason == "nonzero_exit" && row.TargetSummary == "cat; exit 7"
		case "list_jobs":
			listSeen = row.DeviceID == "" && row.OutcomeReason == "ok" && row.TargetSummary == ""
		}
	}
	testutil.Require(t, commandSeen && listSeen, "device or Hub call metadata was lost on shutdown")
	readConsoleJSON(t, client, consoleBase, "/api/jobs?mode=sync&device=agent2", &history)
	var offlineSeen bool
	for _, row := range history.Jobs {
		testutil.Require(t, row.DeviceID == "agent2", "history returned a call for a different device")
		if row.GrantID == full.GrantID && row.OutcomeReason == "offline" {
			offlineSeen = true
		}
	}
	testutil.Require(t, offlineSeen, "history omitted the offline call for the verified device")
	var dashboard struct {
		Tools []struct {
			Name        string
			NonzeroExit int
			P95MS       *int64
		}
	}
	readConsoleJSON(t, client, consoleBase, "/api/admin/dashboard?mode=sync", &dashboard)
	testutil.Require(t, len(dashboard.Tools) == 0, "startup statistics include calls from the previous Hub process")
	readConsoleJSON(t, client, consoleBase, "/api/admin/dashboard?mode=sync&window=24h", &dashboard)
	for _, tool := range dashboard.Tools {
		if tool.Name == "run_command" && tool.NonzeroExit == 1 && tool.P95MS != nil {
			return
		}
	}
	t.Fatal("historical dashboard omitted the command outcome or duration after restart")
}

func checkPATObservability(t *testing.T, collector *traceCollector, hub *process, grantID string, private ...string) {
	t.Helper()
	var span, dispatch *tracev1.Span
	waitFor(t, nil, func() bool {
		spans := collector.snapshot()
		span = findSpan(spans, "mcp.tools/call", "mcp.grant.id", grantID)
		if span == nil {
			return false
		}
		for _, s := range spans {
			if s.Name == "tunnel.dispatch" && bytes.Equal(s.TraceId, span.TraceId) && bytes.Equal(s.ParentSpanId, span.SpanId) {
				dispatch = s
				return true
			}
		}
		return false
	})
	if traceAttr(span, "mcp.tool.name").GetStringValue() != "run_command" ||
		traceAttr(span, "mcp.outcome").GetStringValue() != "nonzero_exit" ||
		traceAttr(span, "mcp.exit_code").GetIntValue() != 7 {
		t.Fatal("PAT command span omitted its tool name or nonzero exit")
	}
	checkResultAttributes(t, span, "command", "nonzero_exit")
	checkProcessTiming(t, dispatch, 0)
	if traceAttr(dispatch, "mcp.outcome").GetStringValue() != "ok" || traceAttr(dispatch, "mcp.exit_code") != nil {
		t.Fatal("a command nonzero exit changed the tunnel span outcome or put its exit code on the tunnel span")
	}
	testutil.Require(t, traceAttr(span, "agent.bridge_ms") == nil, "PAT command span contains the retired Agent bridge timing")
	logs, trace := hub.logs.String(), span.String()
	for _, secret := range private {
		testutil.Require(t, !strings.Contains(logs, secret) && !strings.Contains(trace, secret), "Hub telemetry or logs exposed a credential or command data")
	}
	audit := findAudit(t, logs, func(row auditEntry) bool {
		return row.Type == "mcp.tool_call" && row.ToolName == "run_command" && row.GrantID == grantID
	})
	if audit.AuthType != "pat" || audit.UserID == "" || audit.OwnerID != audit.UserID ||
		audit.Outcome != "nonzero_exit" || audit.ExitCode != 7 ||
		audit.Source != "command" || audit.Reason != "nonzero_exit" || audit.Process == nil || *audit.Process != traceAttr(dispatch, "agent.process_ms").GetIntValue() ||
		audit.TraceID != hex.EncodeToString(span.TraceId) || audit.SpanID != hex.EncodeToString(span.SpanId) {
		t.Fatal("PAT command audit omitted authorized identity, nonzero exit or trace correlation")
	}
	testutil.Require(t, audit.LegacyBridge == nil, "PAT command audit contains the retired Agent bridge timing")
}
