package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestAttributionInAuditSpanAndExecutionCounters(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	ctx = telemetry.NewWithProvider(provider).Context(ctx)
	ctx = context.WithValue(ctx, requestStateKey{}, &requestState{
		identity: oauth.Identity{UserID: "test-user", ClientID: "test-client", GrantID: "test-grant", UserEpoch: 1, DeviceScope: device.AllDevicesScope()}, httpContext: ctx,
	})
	var logs bytes.Buffer
	registry := prometheus.NewPedanticRegistry()
	s := &server{db: db, metrics: NewToolMetrics(registry), log: slog.New(slog.NewJSONHandler(&logs, nil)),
		tools: map[string]toolRegistration{"run_command": {routed: true}, "read_file": {routed: true}, "write_file": {routed: true}, "get_job": {}, "ping": {}}}
	exit := 7
	execMS, processMS := int64(10), int64(0)
	reply := device.CallStats{ReceivedReply: true, Dispatched: true}
	cases := []struct {
		name, status, code string
		attribution        telemetry.Result
		exit               *int
		stats              device.CallStats
	}{
		{"run_command", "", "", telemetry.Result{Source: "command", Reason: "nonzero_exit"}, &exit, device.CallStats{ReceivedReply: true, ConnID: 42, ExecMS: &execMS, ProcessMS: &processMS}},
		{"run_command", "command_timeout", "command_timeout", telemetry.Result{Source: "command", Reason: "timeout"}, nil, reply},
		{"run_command", "command_failed", "command_failed", telemetry.Result{Source: "executor", Reason: "command_failed"}, nil, reply},
		{"run_command", "panic", "panic", telemetry.Result{Source: "executor", Reason: "panic"}, nil, reply},
		{"read_file", "command_failed", "tool_error", telemetry.Result{Source: "executor", Reason: "tool_error"}, nil, reply},
		{"read_file", "disconnected", "disconnected", telemetry.Result{Source: "tunnel", Reason: "disconnected"}, nil, device.CallStats{Dispatched: true}},
		{"read_file", "approval_context_changed", "approval_context_changed", telemetry.Result{Source: "policy", Reason: "denied"}, nil, device.CallStats{ReceivedReply: true, ApprovalSource: device.ApprovalHuman}},
		{"read_file", "approval_context_changed", "tool_error", telemetry.Result{Source: "executor", Reason: "tool_error"}, nil, reply},
		{"write_file", "file_exists", "file_exists", telemetry.Result{Source: "executor", Reason: "file_exists"}, nil, reply},
		{"write_file", "file_changed", "file_changed", telemetry.Result{Source: "executor", Reason: "file_changed"}, nil, reply},
		{"write_file", "file_published_unsynced", "file_published_unsynced", telemetry.Result{Source: "executor", Reason: "file_published_unsynced"}, nil, reply},
		{"write_file", "execution_outcome_unknown", "execution_outcome_unknown", telemetry.Result{Source: "tunnel", Reason: "execution_outcome_unknown"}, nil, device.CallStats{Dispatched: true, ConnID: 7}},
		{"get_job", "unavailable", "unavailable", telemetry.Result{Source: "hub", Reason: "unavailable"}, nil, device.CallStats{}},
		{"ping", "", "", telemetry.Result{Source: "none", Reason: "ok"}, nil, device.CallStats{}},
		{"unrecognized", "", "", telemetry.Result{Source: "none", Reason: "ok"}, nil, device.CallStats{}},
	}
	for _, tc := range cases {
		logs.Reset()
		call := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: tc.name, Arguments: json.RawMessage(`{}`)}}
		_, err := s.toolMiddleware(func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
			result := device.Result{Value: map[string]any{"status": tc.status}, Meta: &device.ResultMeta{Status: tc.status, ExitCode: tc.exit}, IsError: tc.status != ""}
			return ctx.Value(toolRouteKey{}).(*toolRoute).completeCall(device.CallResult{Result: result, CallStats: tc.stats}, result, false), nil
		})(ctx, "tools/call", call)
		testutil.NoError(t, err)
		var audit map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &audit); err != nil {
			t.Fatalf("decode audit for %s: %v: %s", tc.name, err, &logs)
		}
		if audit["result_source"] != tc.attribution.Source || audit["result_reason"] != tc.attribution.Reason || audit["error_code"] != tc.code {
			t.Fatalf("incorrect audit for %s/%s: %v", tc.name, tc.status, audit)
		}
		if process, ok := audit["agent_process_ms"]; ok != (tc.stats.ProcessMS != nil) || ok && (process != float64(0) || audit["conn_id"] != float64(42)) {
			t.Fatalf("incorrect process timing: %v", audit)
		}
	}
	spans := exporter.GetSpans()
	if len(spans) != len(cases) {
		t.Fatalf("got %d spans, want %d", len(spans), len(cases))
	}
	for i, span := range spans {
		attributes := make(map[string]string)
		for _, attr := range span.Attributes {
			if attr.Key == "mcp.result.source" || attr.Key == "mcp.result.reason" {
				attributes[string(attr.Key)] = attr.Value.AsString()
			}
		}
		if attributes["mcp.result.source"] != cases[i].attribution.Source || attributes["mcp.result.reason"] != cases[i].attribution.Reason {
			t.Fatalf("incorrect span attribution: %v", attributes)
		}
	}
	counts := executionCounterValues(t, registry)
	expected := make(map[[4]string]float64)
	for _, tc := range cases {
		if !s.tools[tc.name].routed {
			continue
		}
		key := [4]string{"sync", tc.name, tc.attribution.Source, tc.attribution.Reason}
		expected[key]++
	}
	if len(counts) != 6+len(expected) { // Six alert anchors plus distinct device results.
		t.Fatalf("unexpected outcome series: %v", counts)
	}
	for key, want := range expected {
		if counts[key] != want {
			t.Fatalf("outcome %v has count %v, want %v", key, counts[key], want)
		}
	}
}

func executionCounterValues(t *testing.T, registry *prometheus.Registry) map[[4]string]float64 {
	t.Helper()
	families, err := registry.Gather()
	testutil.NoError(t, err)
	values := make(map[[4]string]float64)
	for _, family := range families {
		if family.GetName() != "remote_mcp_execution_outcomes_total" {
			continue
		}
		for _, metric := range family.Metric {
			labels := make(map[string]string)
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			values[[4]string{labels["mode"], labels["tool"], labels["source"], labels["reason"]}] = metric.GetCounter().GetValue()
		}
	}
	return values
}

func TestOutcomeCounterRejectsUnboundedLabels(t *testing.T) {
	registry := prometheus.NewPedanticRegistry()
	m := NewToolMetrics(registry)
	m.ObserveJobTool(jobs.JobObservation{ToolName: "run_command", Result: telemetry.Result{Source: "private", Reason: "private"}})
	m.ObserveJobTool(jobs.JobObservation{ToolName: "old-private-tool", Result: telemetry.Result{Source: "hub", Reason: "unavailable"},
		ExecMS: new(int64(10)), Truncated: true})
	counts := executionCounterValues(t, registry)
	testutil.Requiref(t, len(counts) == 6 && counts[[4]string{"async", "unknown", "hub", "unavailable"}] == 1, "unexpected normalized outcomes: %v", counts)
	families, err := registry.Gather()
	testutil.NoError(t, err)
	for _, family := range families {
		if strings.Contains(family.String(), "private") {
			t.Fatalf("private metric label in %s", family.GetName())
		}
	}
}

func TestSchemaFailureCompletesAuditAndCounter(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	var logs bytes.Buffer
	registry := prometheus.NewPedanticRegistry()
	s := &server{db: db, router: router, resolver: device.NewResolver(router), metrics: NewToolMetrics(registry),
		log: slog.New(slog.NewJSONHandler(&logs, nil))}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	p.AddReceivingMiddleware(s.toolMiddleware)
	schema := map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}}
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "read_file", InputSchema: schema}, true, nil))
	serverCtx := context.WithValue(ctx, requestStateKey{}, &requestState{httpContext: ctx})
	client := newTestMCP(t, p, serverCtx, ctx)
	result := callJob(t, client, "read_file", map[string]any{})
	if !result.IsError || !bytes.Contains(structuredJobJSON(t, result), []byte(`"status":"invalid"`)) {
		t.Fatalf("schema failure did not expose invalid: %+v", result)
	}
	var audit map[string]any
	testutil.NoError(t, json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &audit))
	if audit["error_code"] != "invalid" || audit["result_source"] != "request" || audit["result_reason"] != "invalid" {
		t.Fatalf("incorrect schema audit: %v", audit)
	}
	if got := executionCounterValues(t, registry)[[4]string{"sync", "read_file", "request", "invalid"}]; got != 1 {
		t.Fatalf("schema failure counted %v times", got)
	}
	testutil.Require(t, router.target == "", "schema failure reached the router")
}

func TestManagementUnavailableAndProtocolErrorAudit(t *testing.T) {
	client, logs := jobClient(t, &fakeJobs{maxBytes: 4096, err: jobs.ErrUnavailable}, &testRouter{}, oauth.Identity{})
	result := callJob(t, client, "get_job", map[string]any{"job_id": "missing"})
	if !result.IsError || !bytes.Contains(structuredJobJSON(t, result), []byte(`"status":"unavailable"`)) {
		t.Fatalf("job service failure = %+v", result)
	}
	var audit map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &audit); err != nil || audit["result_source"] != "hub" || audit["result_reason"] != "unavailable" || audit["error_code"] != "unavailable" {
		t.Fatalf("unexpected job service audit: %s (%v)", logs, err)
	}

	logs.Reset()
	db := storetest.Open(t)
	s := &server{db: db, log: slog.New(slog.NewJSONHandler(logs, nil))}
	ctx := context.WithValue(t.Context(), requestStateKey{}, &requestState{httpContext: t.Context()})
	_, err := s.toolMiddleware(func(context.Context, string, mcp.Request) (mcp.Result, error) {
		return nil, errors.New("protocol failure")
	})(ctx, "tools/call", &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "secret_tool"}})
	testutil.Require(t, err != nil, "expected the protocol failure")
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &audit); err != nil || audit["tool_name"] != "unknown" || audit["result_source"] != "request" || audit["result_reason"] != "protocol_error" || audit["error_code"] != "protocol_error" {
		t.Fatalf("unexpected protocol audit: %s (%v)", logs, err)
	}
}

func TestEarlyCancellationAndDeadlineReturnDistinctStatuses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		makeCtx func() (context.Context, context.CancelFunc)
		status  string
	}{
		{"cancelled", func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx, cancel
		}, "cancelled"},
		{"deadline", func() (context.Context, context.CancelFunc) {
			return context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		}, "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := tc.makeCtx()
			defer cancel()
			route := &toolRoute{verifiedDeviceID: "pc"}
			result := route.cancelled(ctx)
			if !result.IsError || route.summary.Load().Status != tc.status {
				t.Fatalf("unexpected cancellation: %+v", result)
			}
		})
	}
}

func TestEncodingFailureKeepsVerifiedDevice(t *testing.T) {
	for _, value := range []any{make(chan int), map[string]any{"device": "wrong", "bad": make(chan int)}} {
		route := &toolRoute{verifiedDeviceID: "pc"}
		result := route.complete(device.Result{Value: value, IsError: true})
		var fields map[string]string
		if !result.IsError || !route.summary.Load().encodingError ||
			json.Unmarshal(result.StructuredContent.(json.RawMessage), &fields) != nil ||
			fields["device"] != "pc" || fields["error"] != "tool result could not be encoded" {
			t.Fatalf("encoding failure for %T lost attribution: %+v", value, result)
		}
	}
}

func TestEncodingFailureIsHubInternalError(t *testing.T) {
	db := storetest.Open(t)
	var logs bytes.Buffer
	s := &server{db: db, log: slog.New(slog.NewJSONHandler(&logs, nil)), tools: map[string]toolRegistration{"run_command": {routed: true}}}
	ctx := context.WithValue(t.Context(), requestStateKey{}, &requestState{httpContext: t.Context()})
	_, err := s.toolMiddleware(func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		return ctx.Value(toolRouteKey{}).(*toolRoute).complete(device.Result{Value: make(chan int)}), nil
	})(ctx, "tools/call", &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "run_command"}})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	var audit map[string]any
	if json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &audit) != nil || audit["result_source"] != "hub" || audit["result_reason"] != "internal_error" {
		t.Fatalf("unexpected encoding audit: %s", &logs)
	}
}
