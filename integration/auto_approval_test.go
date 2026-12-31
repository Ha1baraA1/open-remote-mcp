package integration

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestGlobalAutoPolicyUsesCallingAccount(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path != "/member/v1/messages" || r.Header.Get("x-api-key") != "member-key" {
			t.Error("a global rule routed the member's operation using another account's profile")
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":%q}]}`,
			`{"decision":"approve","reason_code":"within_policy"}`)
	}))
	t.Cleanup(upstream.Close)
	h := newAccountHub(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader, false, nil)
	client := newBrowser(t)
	admin, member := proxyConsoleHeaders(true), proxyConsoleHeaders(true)
	member["Remote-User"] = "review-member"
	expectConsoleJSON(t, client, http.MethodPost, h.console, "/api/admin/users",
		map[string]string{"proxyUsername": member["Remote-User"]}, admin, http.StatusCreated, nil)
	h.connectOwnerDevice(t, client, member)
	var issued issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, h.console, "/api/tokens",
		patInput{Name: "member", DeviceScope: device.AllDevicesScope()}, member, http.StatusCreated, &issued)
	access := claimPAT(t, client, h.console, issued, member).Token
	putConsolePolicy(t, client, h.console, "*", "read_file", "auto", admin)

	const path = "/api/account/approval-upstreams"
	for name, headers := range map[string]map[string]string{"member": member, "admin": admin} {
		var profiles store.ApprovalUpstreamList
		expectConsoleJSON(t, client, http.MethodGet, h.console, path, nil, headers, http.StatusOK, &profiles)
		expectConsoleJSON(t, client, http.MethodPatch, h.console, path, map[string]any{
			"expectedRevision": profiles.Revision, "save": map[string]any{
				"name": "Primary", "protocol": "anthropic_messages", "baseUrl": upstream.URL + "/" + name,
				"model": "review", "apiKey": name + "-key", "active": true, "allowInsecureHttp": true, "ruleSetId": nil,
			},
		}, headers, http.StatusOK, nil)
	}
	assertContent(t, client, h.public, access, "owner-pc", "owned.txt", "owner-data")
	testutil.Require(t, requests.Load() == 1, "expected just the member's model request")
}

// Exercise the real binaries, protected TLS transport and SDK with only synthetic inputs.
func TestAutoApproval(t *testing.T) {
	t.Parallel()
	const supplement = "Refer access to payroll documents to a human reviewer."
	var requests atomic.Int32
	reviewing := make(chan struct{})
	resume := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		number := requests.Add(1)
		expectedKey := "test-review-key"
		if number > 2 {
			expectedKey = "private-review-key"
		}
		if r.URL.Path != "/gateway/v1/responses" || r.Header.Get("Authorization") != "Bearer "+expectedKey || (r.TLS != nil) != (number <= 2) {
			t.Error("wrong approval path or credential")
		}
		var input struct {
			Instructions string
			Input        []struct{ Content []struct{ Text string } }
		}
		want := `{"tool":"read_file","platform":"linux","arguments":{"path":"note.txt"}}`
		if number == 6 {
			want = `{"tool":"run_command","platform":"linux","arguments":{"command":"printenv API_TOKEN DATA LABEL","env":{"API_TOKEN":"[redacted]","DATA":"[redacted]","LABEL":"author: Ada"}}}`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || !strings.HasPrefix(input.Instructions, "tool_approval_v1") ||
			strings.Contains(input.Instructions, supplement) != (number <= 2) ||
			len(input.Input) != 1 || len(input.Input[0].Content) != 1 || input.Input[0].Content[0].Text != want {
			t.Error("sync and async requests must send only the reviewed operation")
		}
		verdict := `{"decision":"approve","reason_code":"within_policy"}`
		switch number {
		case 1:
		case 2:
			close(reviewing)
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			}
		case 3:
			verdict = `{"decision":"deny","reason_code":"outside_scope"}`
		case 4:
			http.Error(w, "private gateway failure", http.StatusTooManyRequests)
			return
		case 5:
			// Deliberately ignore the cancelled request and send a late approval.
			time.Sleep(1500 * time.Millisecond)
		case 6:
			for _, term := range []string{"[redacted]", "allowed_roots", "go test", "outside_scope", "external local scripts"} {
				if !strings.Contains(input.Instructions, term) {
					t.Errorf("missing command review guidance for %q", term)
				}
			}
		default:
			t.Error("unexpected retry or restricted disclosure")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":%q}]}]}`, verdict)
	})
	upstream := httptest.NewTLSServer(handler)
	t.Cleanup(upstream.Close)
	private := httptest.NewServer(handler)
	t.Cleanup(private.Close)

	dir, workspace := t.TempDir(), t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "note.txt"), []byte("private sample contents"), 0600))
	cert := filepath.Join(dir, "mock-ca.pem")
	testutil.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0600))
	cfg := newHubConfig(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader)
	cfg.Redaction.ExtraPatterns = []string{"restricted-marker"}
	h := prepareHub(t, cfg, dir)
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	h.env["SSL_CERT_FILE"] = cert
	h.bootstrapProxyAdmin(t, false)
	hub := h.start(t)
	client := newBrowser(t)
	base, console := cfg.PublicURL, cfg.ConsoleOrigin
	admin := proxyConsoleHeaders(true)
	token := createConsoleDevice(t, client, console, "agent1", "Review fixture")
	agent := startTestAgent(t, dir, workspace, "agent1", cfg.AgentWSURL, token)
	var issued issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, console, "/api/tokens", patInput{Name: "review", DeviceScope: device.AllDevicesScope()}, admin, http.StatusCreated, &issued)
	access := claimPAT(t, client, console, issued, admin).Token
	waitFor(t, agent, func() bool { return deviceOnline(client, base, access, "agent1", true) })
	var profiles store.ApprovalUpstreamList
	const profilePath = "/api/account/approval-upstreams"
	readConsoleJSON(t, client, console, profilePath, &profiles)
	configure := func(action string, value any) {
		t.Helper()
		body := expectConsoleJSON(t, client, http.MethodPatch, console, profilePath, map[string]any{
			"expectedRevision": profiles.Revision, action: value,
		}, admin, http.StatusOK, &profiles)
		if bytes.Contains(body, []byte("-review-key")) {
			t.Fatal("the upstream key was returned by settings")
		}
	}
	configure("saveRuleSet", map[string]string{"name": "Office", "instructions": supplement})
	configure("save", map[string]any{
		"name": "Primary", "protocol": "openai_responses", "baseUrl": upstream.URL + "/gateway/",
		"model": "review", "timeoutSeconds": 10, "apiKey": "test-review-key", "active": true, "ruleSetId": profiles.RuleSets[0].ID,
	})
	secondary := map[string]any{
		"name": "Secondary", "protocol": "openai_responses", "baseUrl": private.URL + "/gateway",
		"model": "review", "timeoutSeconds": 10, "apiKey": "private-review-key", "active": false, "allowInsecureHttp": true,
		"ruleSetId": nil,
	}
	configure("save", secondary)
	testutil.Require(t, len(profiles.Items) == 2 && profiles.Items[0].Active && !profiles.Items[1].Active, "saving another upstream switched the active one")
	secondaryID := profiles.Items[1].ID
	putConsolePolicy(t, client, console, "*", "read_file", "auto", admin)
	listed, err := listDevices(client, base, access)
	if err != nil || len(listed) != 1 || slices.Contains(listed[0].Ask, "read_file") {
		t.Fatalf("discovery advertised model review as mandatory human approval: %v", err)
	}
	revision := assertContent(t, client, base, access, "agent1", "note.txt", "private sample contents")

	args := map[string]any{"device": "agent1", "tool": "read_file", "arguments": map[string]any{"path": "note.txt"},
		"timeout_seconds": 30, "wait_seconds": 5, "idempotency_key": "original-submit"}
	id := submitPendingJob(t, client, base, access, 2, args)
	select {
	case <-reviewing:
	case <-time.After(4 * time.Second):
		t.Fatal("submit did not start an independent review")
	}
	testutil.Require(t, submitPendingJob(t, client, base, access, 3, args) == id, "submission retry created another job")
	var pending struct {
		Approvals []struct{ ID, ReasonCode, OnTimeout string }
	}
	readConsoleJSON(t, client, console, "/api/approvals", &pending)
	testutil.Require(t, len(pending.Approvals) == 0, "model phase appeared in the human queue")
	configure("activeId", secondaryID)
	close(resume)
	resolve := func(reason, decision string) {
		t.Helper()
		waitFor(t, hub, func() bool {
			readConsoleJSON(t, client, console, "/api/approvals", &pending)
			return len(pending.Approvals) == 1
		})
		item := pending.Approvals[0]
		if item.ReasonCode != reason || item.OnTimeout != "deny" {
			t.Fatalf("unexpected fallback %+v", item)
		}
		expectConsoleJSON(t, client, http.MethodPost, console, "/api/approvals/"+item.ID+"/resolve", map[string]string{"decision": decision}, admin, http.StatusOK, nil)
	}
	resolve("interrupted", "approve")
	jobs := productJobFixture{client: client, base: base, access: access, hub: hub}
	completed := jobs.waitStatus(t, id, store.JobSucceeded)
	testutil.Require(t, completed.Job.ApprovalSource == device.ApprovalHuman, "stale upstream result took precedence")
	checkDenial := func(outcome toolOutcome, status, source string) {
		t.Helper()
		var fields map[string]string
		if outcome.err != nil || !outcome.result.IsError || json.Unmarshal(outcome.result.Structured, &fields) != nil ||
			fields["status"] != status || fields["approval_source"] != source || bytes.Contains(outcome.result.Structured, []byte(`"reason_code"`)) {
			t.Fatalf("expected %s from %s, got %s (%v)", status, source, outcome.result.Structured, outcome.err)
		}
	}
	read := map[string]any{"device": "agent1", "path": "note.txt"}
	checkDenial(<-startToolCall(t.Context(), client, base, access, 4, "read_file", read), "denied", "auto")
	waiting := startToolCall(t.Context(), client, base, access, 5, "read_file", read)
	resolve("upstream_rate_limited", "deny")
	checkDenial(<-waiting, "denied", "human")
	putConsolePolicy(t, client, console, "agent1", "write_file", "auto", admin)
	writing := startToolCall(t.Context(), client, base, access, 6, "write_file", map[string]any{
		"device": "agent1", "path": "note.txt", "if_revision": revision, "content": strings.Repeat("x", 64<<10) + "restricted-marker",
	})
	resolve("input_restricted", "deny")
	checkDenial(<-writing, "denied", "human")
	data, err := os.ReadFile(filepath.Join(workspace, "note.txt"))
	testutil.NoError(t, err)
	testutil.Require(t, string(data) == "private sample contents" && requests.Load() == 4, "a denied call ran or an upstream received extra data")

	var history struct {
		Items []struct{ Mode, Source, Outcome, ReasonCode, ModelDecision, UpstreamName string }
	}
	body := readConsoleJSON(t, client, console, "/api/approvals/history", &history)
	if len(history.Items) != 5 || history.Items[0].ReasonCode != "input_restricted" || history.Items[1].ReasonCode != "upstream_rate_limited" ||
		history.Items[2].Outcome != "denied" || history.Items[2].Source != "auto" || history.Items[2].UpstreamName != "Secondary" ||
		history.Items[3].UpstreamName != "Primary" || history.Items[4].UpstreamName != "Primary" ||
		history.Items[3].Mode != "async" || history.Items[3].ModelDecision != "" || history.Items[3].ReasonCode != "interrupted" ||
		history.Items[4].Source != "auto" || history.Items[4].ModelDecision != "approve" {
		t.Fatalf("incorrect decision history: %+v", history.Items)
	}
	for _, secret := range []string{"note.txt", "private sample contents", "test-review-key", "private-review-key", "private gateway failure", "restricted-marker", "original-submit", supplement, access} {
		if bytes.Contains(body, []byte(secret)) || strings.Contains(hub.logs.String(), secret) {
			t.Fatal("private input or upstream content escaped into history or logs")
		}
	}

	delete(secondary, "apiKey")
	secondary["id"], secondary["model"], secondary["timeoutSeconds"], secondary["active"] = secondaryID, "slow", 1, true
	configure("save", secondary)
	var settings struct{ ApprovalDefaultsRevision string }
	const settingsPath = "/api/admin/settings"
	readConsoleJSON(t, client, console, settingsPath, &settings)
	expectConsoleJSON(t, client, http.MethodPatch, console, settingsPath, map[string]any{
		"expectedRevision": settings.ApprovalDefaultsRevision,
		"approvalDefaults": store.ApprovalDefaults{SyncHumanTimeoutSeconds: 1, AsyncHumanTimeoutSeconds: 60},
	}, admin, http.StatusOK, &settings)
	checkDenial(<-startToolCall(t.Context(), client, base, access, 7, "read_file", read), "approval_timeout", "timeout")
	var latest struct{ Items []store.Approval }
	readConsoleJSON(t, client, console, "/api/approvals/history?limit=1", &latest)
	testutil.Require(t, len(latest.Items) == 1 && requests.Load() == 5, "expected one slow model request")
	expired := latest.Items[0]
	if expired.Model != "slow" || expired.ModelDecision != "" || expired.ReasonCode != "model_timeout" ||
		expired.Outcome != "denied" || expired.Source != device.ApprovalTimeout || expired.HumanTimeoutSeconds != 1 ||
		expired.HumanStartedAt == nil || expired.HumanStartedAt.Sub(expired.CreatedAt) < time.Second ||
		expired.ResolvedAt == nil || expired.ResolvedAt.Before(expired.ExpiresAt()) {
		t.Fatalf("late approval changed the outcome or consumed the human deadline: %+v", expired)
	}

	putConsolePolicy(t, client, console, "agent1", "run_command", "auto", admin)
	result, err := callTool(t.Context(), client, base, access, 8, "run_command", map[string]any{
		"device": "agent1", "command": "printenv API_TOKEN DATA LABEL",
		"env": map[string]string{"API_TOKEN": "synthetic-value", "DATA": "restricted-marker", "LABEL": "author: Ada"},
	})
	var command struct{ Stdout string }
	if err != nil || result.IsError || requests.Load() != 6 || json.Unmarshal(result.Structured, &command) != nil ||
		command.Stdout != "synthetic-value\nrestricted-marker\nauthor: Ada\n" {
		t.Fatalf("approved command did not receive the original environment: %s (%v)", result.Structured, err)
	}
}
