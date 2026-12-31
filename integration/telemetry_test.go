package integration

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	oteltrace "go.opentelemetry.io/otel/trace"
	collectorv1 "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"
)

type auditEntry struct {
	Event        string          `json:"event"`
	Type         string          `json:"audit_type"`
	AuthType     string          `json:"auth_type"`
	UserID       string          `json:"user_id"`
	OwnerID      string          `json:"owner_user_id"`
	GrantID      string          `json:"grant_id"`
	ToolName     string          `json:"tool_name"`
	Outcome      string          `json:"outcome"`
	ExitCode     int             `json:"exit_code"`
	Code         string          `json:"error_code"`
	Source       string          `json:"result_source"`
	Reason       string          `json:"result_reason"`
	Process      *int64          `json:"agent_process_ms"`
	LegacyBridge json.RawMessage `json:"agent_bridge_ms"`
	TraceID      string          `json:"trace_id"`
	SpanID       string          `json:"span_id"`
}

func findAudit(t *testing.T, logs string, match func(auditEntry) bool) auditEntry {
	t.Helper()
	for line := range strings.SplitSeq(logs, "\n") {
		var entry auditEntry
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Event == "audit" && match(entry) {
			return entry
		}
	}
	t.Fatal("missing expected Hub audit event")
	return auditEntry{}
}

func TestObservabilityWithoutOTLP(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := newHubConfig(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader)
	h := prepareHub(t, cfg, dir)
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	h.bootstrapProxyAdmin(t, true)
	hub := h.start(t)
	client := &http.Client{Timeout: 5 * time.Second}
	const deviceID = "heartbeat-agent"
	token := createConsoleDevice(t, client, cfg.ConsoleOrigin, deviceID, "Heartbeat test host")
	agent := startTestAgent(t, dir, t.TempDir(), deviceID, cfg.AgentWSURL, token)
	var issued issuedConsoleSecret
	expectConsoleJSON(t, client, http.MethodPost, cfg.ConsoleOrigin, "/api/tokens",
		patInput{Name: "heartbeat-check", ExpiresInDays: 1, DeviceScope: device.AllDevicesScope()}, proxyConsoleHeaders(true), http.StatusCreated, &issued)
	pat := claimPAT(t, client, cfg.ConsoleOrigin, issued, proxyConsoleHeaders(false))
	waitFor(t, agent, func() bool { return deviceOnline(client, cfg.PublicURL, pat.Token, deviceID, true) })
	result, err := callTool(t.Context(), client, cfg.PublicURL, pat.Token, 1, "run_command", map[string]any{
		"device": deviceID, "command": "exit 0",
	})
	testutil.Requiref(t, err == nil && !result.IsError, "command without OTLP returned %+v (%v)", result, err)
	adminBase := "http://" + cfg.Listen.Admin
	checkExecutionMetric(t, client, adminBase, "sync", "run_command", "none", "ok", 1)
	audit := findAudit(t, hub.logs.String(), func(row auditEntry) bool {
		return row.GrantID == pat.GrantID && row.ToolName == "run_command"
	})
	if audit.Source != "none" || audit.Reason != "ok" || audit.Process == nil || *audit.Process < 0 || audit.TraceID != "" {
		t.Fatal("unexpected command audit without OTLP")
	}
	waitFor(t, hub, func() bool {
		var inventory consoleInventory
		readConsoleJSON(t, client, cfg.ConsoleOrigin, "/api/devices", &inventory)
		for _, dev := range inventory.Devices {
			if dev.ID == deviceID && dev.Telemetry != nil {
				return !dev.Telemetry.LastHeartbeatAt.IsZero() && dev.Telemetry.RTTMs >= 0 && dev.Telemetry.MemBytes > 0
			}
		}
		return false
	})
	waitFor(t, hub, func() bool {
		status, _, body, err := do(client, http.MethodGet, adminBase+"/metrics", nil, nil)
		_, value, _ := strings.Cut(string(body), "\nremote_mcp_tunnel_heartbeat_rtt_seconds_count ")
		count, _, _ := strings.Cut(value, "\n")
		n, parseErr := strconv.ParseUint(count, 10, 64)
		return err == nil && status == http.StatusOK && parseErr == nil && n > 0
	})
}

type traceCollector struct {
	*httptest.Server
	mu    sync.Mutex
	spans []*tracev1.Span
}

func newTraceCollector(t *testing.T) *traceCollector {
	t.Helper()
	c := &traceCollector{}
	c.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/traces" {
			http.NotFound(w, r)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
		var batch collectorv1.ExportTraceServiceRequest
		if err != nil || proto.Unmarshal(data, &batch) != nil {
			http.Error(w, "invalid OTLP trace payload", http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		for _, resource := range batch.ResourceSpans {
			for _, scope := range resource.ScopeSpans {
				c.spans = append(c.spans, scope.Spans...)
			}
		}
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(c.Close)
	return c
}

func (c *traceCollector) snapshot() []*tracev1.Span {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.spans)
}

func traceAttr(span *tracev1.Span, key string) *commonv1.AnyValue {
	if span == nil {
		return nil
	}
	for _, attr := range span.Attributes {
		if attr.Key == key {
			return attr.Value
		}
	}
	return nil
}

func findSpan(spans []*tracev1.Span, name, key, value string) *tracev1.Span {
	for _, span := range spans {
		if span.Name == name && (key == "" || traceAttr(span, key).GetStringValue() == value) {
			return span
		}
	}
	return nil
}

func checkResultAttributes(t *testing.T, span *tracev1.Span, source, reason string) {
	t.Helper()
	if traceAttr(span, "mcp.result.source").GetStringValue() != source || traceAttr(span, "mcp.result.reason").GetStringValue() != reason {
		t.Fatalf("%s result attributes do not report %s/%s: %v", span.GetName(), source, reason, span.GetAttributes())
	}
}

func checkProcessTiming(t *testing.T, span *tracev1.Span, minimum int64) {
	t.Helper()
	process, exec := traceAttr(span, "agent.process_ms"), traceAttr(span, "agent.exec_ms")
	if process == nil || exec == nil || process.GetIntValue() < minimum || process.GetIntValue() > exec.GetIntValue() {
		t.Fatalf("%s process/exec timing = %v/%v ms, want %d <= process_ms <= exec_ms", span.GetName(), process, exec, minimum)
	}
}

func checkExecutionMetric(t *testing.T, client *http.Client, adminBase, mode, tool, source, reason string, count int) {
	t.Helper()
	line := fmt.Sprintf(`remote_mcp_execution_outcomes_total{mode=%q,reason=%q,source=%q,tool=%q} %d`, mode, reason, source, tool, count)
	status, _, body, err := do(client, http.MethodGet, adminBase+"/metrics", nil, nil)
	if err != nil || status != http.StatusOK || !slices.Contains(strings.Split(string(body), "\n"), line) {
		t.Fatalf("GET /metrics returned %d (%v), want %s", status, err, line)
	}
}

func checkSyncTrace(t *testing.T, c *traceCollector, client *http.Client, base, access string) {
	t.Helper()
	const private = "telemetry-private-command-and-output"
	traceID, parentID := oteltrace.TraceID{1}, oteltrace.SpanID{1}
	parent := oteltrace.NewSpanContext(oteltrace.SpanContextConfig{TraceID: traceID, SpanID: parentID, TraceFlags: oteltrace.FlagsSampled})
	ctx := oteltrace.ContextWithSpanContext(context.Background(), parent)
	result, err := callTool(ctx, client, base, access, 150, "run_command", map[string]any{
		"device": "agent1", "command": "sleep 10; printf " + private, "timeout_seconds": 14,
	})
	if err != nil || result.IsError || !bytes.Contains(result.Structured, []byte(private)) {
		t.Fatalf("command for trace check failed: %+v, %v", result, err)
	}
	var call, dispatch *tracev1.Span
	var trace []*tracev1.Span
	waitFor(t, nil, func() bool {
		spans := c.snapshot()
		trace = slices.DeleteFunc(spans, func(s *tracev1.Span) bool { return !bytes.Equal(s.TraceId, traceID[:]) })
		call = findSpan(trace, "mcp.tools/call", "mcp.tool.name", "run_command")
		dispatch = findSpan(trace, "tunnel.dispatch", "", "")
		return call != nil && dispatch != nil && findSpan(trace, "http.post /mcp", "", "") != nil
	})
	root := findSpan(trace, "http.post /mcp", "", "")
	auth := findSpan(trace, "oauth.authenticate", "", "")
	policy := findSpan(trace, "policy.evaluate", "", "")
	if root.Kind != tracev1.Span_SPAN_KIND_SERVER || !bytes.Equal(root.ParentSpanId, parentID[:]) || !bytes.Equal(call.ParentSpanId, root.SpanId) ||
		auth == nil || !bytes.Equal(auth.ParentSpanId, root.SpanId) ||
		policy == nil || !bytes.Equal(policy.ParentSpanId, call.SpanId) ||
		!bytes.Equal(dispatch.ParentSpanId, call.SpanId) ||
		traceAttr(dispatch, "mcp.outcome").GetStringValue() != "ok" || traceAttr(dispatch, "mcp.exit_code") != nil {
		t.Fatalf("incomplete sync trace: %v", trace)
	}
	checkResultAttributes(t, call, "none", "ok")
	checkProcessTiming(t, dispatch, 9900)
	for _, span := range trace {
		if strings.Contains(span.String(), private) || traceAttr(span, "agent.bridge_ms") != nil {
			t.Fatalf("trace contains command, output or a removed timing: %s", span.Name)
		}
	}
}

func (f *productJobFixture) checkSyncFailureTraces(t *testing.T) {
	t.Helper()
	for i, tc := range []struct {
		name, source, reason, code string
		args                       map[string]any
		dispatch                   bool
	}{
		{"command timeout", "command", "timeout", "command_timeout", map[string]any{
			"device": "agent1", "command": "printf partial-out; printf partial-err >&2; sleep 3", "timeout_seconds": json.Number("1.0"),
		}, true},
		{"invalid schema", "request", "invalid", "invalid", map[string]any{"device": "agent1", "command": 7}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			traceID, parentID := oteltrace.TraceID{1, 1, byte(i + 1)}, oteltrace.SpanID{1}
			parent := oteltrace.NewSpanContext(oteltrace.SpanContextConfig{TraceID: traceID, SpanID: parentID, TraceFlags: oteltrace.FlagsSampled})
			ctx := oteltrace.ContextWithSpanContext(t.Context(), parent)
			result, err := callTool(ctx, f.client, f.base, f.access, 153, "run_command", tc.args)
			if err != nil || !result.IsError {
				t.Fatalf("unexpected command reply: %s (%v)", result.Structured, err)
			}
			if tc.code == "command_timeout" {
				var reply struct{ Status, Stdout, Stderr string }
				testutil.NoError(t, json.Unmarshal(result.Structured, &reply))
				if reply.Status != tc.code || reply.Stdout != "partial-out" || reply.Stderr != "partial-err" {
					t.Fatalf("lost command timeout output: %s", result.Structured)
				}
			}
			waitFor(t, f.hub, func() bool {
				trace := slices.DeleteFunc(f.collector.snapshot(), func(s *tracev1.Span) bool { return !bytes.Equal(s.TraceId, traceID[:]) })
				if findSpan(trace, "http.post /mcp", "", "") == nil {
					return false
				}
				call := findSpan(trace, "mcp.tools/call", "mcp.tool.name", "run_command")
				dispatch := findSpan(trace, "tunnel.dispatch", "", "")
				if call == nil || (dispatch != nil) != tc.dispatch {
					t.Fatalf("unexpected trace for %s: %v", tc.name, trace)
				}
				checkResultAttributes(t, call, tc.source, tc.reason)
				if dispatch != nil {
					testutil.Require(t, traceAttr(dispatch, "mcp.outcome").GetStringValue() == "ok", "a command timeout reply failed the tunnel span")
					checkProcessTiming(t, dispatch, 0)
				}
				return true
			})
			findAudit(t, f.hub.logs.String(), func(row auditEntry) bool {
				return row.TraceID == traceID.String() && row.Code == tc.code && row.Source == tc.source && row.Reason == tc.reason
			})
			checkExecutionMetric(t, f.client, f.adminBase, "sync", "run_command", tc.source, tc.reason, 1)
		})
	}
}

func (c *traceCollector) checkWorkflow(t *testing.T, jobID string, start, end time.Time, private ...string) *tracev1.Span {
	t.Helper()
	var approval, execution, submission *tracev1.Span
	waitFor(t, nil, func() bool {
		spans := c.snapshot()
		approval = findSpan(spans, "approval.resolve", "mcp.job.id", jobID)
		execution = findSpan(spans, "job.execute", "mcp.job.id", jobID)
		if approval == nil || execution == nil || len(execution.Links) == 0 {
			return false
		}
		link := execution.Links[0]
		for _, span := range spans {
			if bytes.Equal(span.TraceId, link.TraceId) && bytes.Equal(span.SpanId, link.SpanId) {
				submission = span
				return true
			}
		}
		return false
	})
	if submission.Name != "mcp.tools/call" || traceAttr(submission, "mcp.tool.name").GetStringValue() != "submit_job" ||
		len(approval.Links) != 1 || len(execution.Links) != 1 ||
		!bytes.Equal(approval.Links[0].TraceId, submission.TraceId) || !bytes.Equal(approval.Links[0].SpanId, submission.SpanId) ||
		bytes.Equal(execution.TraceId, submission.TraceId) || bytes.Equal(approval.TraceId, submission.TraceId) ||
		bytes.Equal(execution.TraceId, approval.TraceId) || traceAttr(execution, "agent.exec_ms") == nil {
		t.Fatalf("incomplete job traces for %s: %v, %v, %v", jobID, submission, approval, execution)
	}
	if execution.StartTimeUnixNano != uint64(start.UnixNano()) || execution.EndTimeUnixNano != uint64(end.UnixNano()) {
		t.Fatalf("job span timestamps differ from the database: %d–%d, want %v–%v", execution.StartTimeUnixNano, execution.EndTimeUnixNano, start, end)
	}
	checkResultAttributes(t, execution, "none", "ok")
	checkProcessTiming(t, execution, 9900)
	for _, span := range []*tracev1.Span{approval, execution} {
		if traceAttr(span, "mcp.approval.source").GetStringValue() != "human" {
			t.Fatalf("%s did not preserve the human approval source", span.Name)
		}
	}
	for _, span := range []*tracev1.Span{submission, approval, execution} {
		for _, value := range private {
			if value != "" && strings.Contains(span.String(), value) {
				t.Fatalf("job span %s contains command, path or output", span.Name)
			}
		}
	}
	return execution
}

func checkJobAudit(t *testing.T, logs, jobID, ownerID string, execution *tracev1.Span, private ...string) {
	t.Helper()
	for line := range strings.SplitSeq(logs, "\n") {
		var audit map[string]json.RawMessage
		if json.Unmarshal([]byte(line), &audit) != nil || string(audit["audit_type"]) != `"mcp.job"` ||
			string(audit["job_id"]) != `"`+jobID+`"` {
			continue
		}
		want := map[string]string{
			"event": "audit", "outcome": "succeeded", "user_id": ownerID, "owner_user_id": ownerID,
			"auth_type": "oauth", "approval_source": "human", "result_source": "none", "result_reason": "ok",
			"trace_id": hex.EncodeToString(execution.TraceId), "span_id": hex.EncodeToString(execution.SpanId),
		}
		for key, value := range want {
			var got string
			if json.Unmarshal(audit[key], &got) != nil || got != value {
				t.Errorf("job audit field %q = %q, want %q", key, got, value)
			}
		}
		var processMS int64
		if err := json.Unmarshal(audit["agent_process_ms"], &processMS); err != nil || processMS != traceAttr(execution, "agent.process_ms").GetIntValue() {
			t.Errorf("job audit process timing %d (%v) does not match the trace", processMS, err)
		}
		for _, key := range []string{"user_sub", "remote_user", "actor_user_id", "target_user_id", "status", "agent_bridge_ms"} {
			if _, found := audit[key]; found {
				t.Errorf("job audit contains removed field %q", key)
			}
		}
		for _, value := range private {
			if value != "" && strings.Contains(line, value) {
				t.Error("job audit contains a command, result or host path")
			}
		}
		return
	}
	t.Fatal("Hub did not audit the completed job")
}
