package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestToolObservability(t *testing.T) {
	ctx := context.WithValue(context.Background(), requestStateKey{}, &requestState{
		identity:    oauth.Identity{UserID: "test-user", ClientID: "test-client", GrantID: "test-grant", UserEpoch: 1, DeviceScope: device.AllDevicesScope()},
		httpContext: context.Background(),
	})
	db := storetest.Open(t)
	var logs bytes.Buffer
	registry := prometheus.NewPedanticRegistry()
	s := &server{
		db: db, router: &testRouter{}, metrics: NewToolMetrics(registry),
		log:   slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		tools: map[string]toolRegistration{"run_command": {}, "read_file": {}, "get_job": {}},
	}
	arguments := json.RawMessage(`{"private-arg-name":"private-arg-value","device":"private-device"}`)
	exitCode := 1
	cases := []struct {
		name, tool, code, outcome string
		result                    device.Result
	}{
		{"run_command", "run_command", "", "nonzero_exit", device.Result{
			Value: map[string]any{"stdout": "private-output"},
			Meta:  &device.ResultMeta{ExitCode: &exitCode, Truncated: true},
		}},
		{"read_file", "read_file", "offline", "error", device.StatusFailure("offline", "private-error")},
		{"get_job", "get_job", "result_too_large", "error", device.StatusFailure("result_too_large", "private-error")},
		{"private-tool-name", "unknown", "tool_error", "error", device.Result{IsError: true, Value: map[string]any{
			"status": "private-status",
		}}},
	}
	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			logs.Reset()
			var result *mcp.CallToolResult
			next := func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
				result = ctx.Value(toolRouteKey{}).(*toolRoute).complete(tc.result)
				return result, nil
			}
			req := &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: tc.name, Arguments: arguments}}
			if got, err := s.toolMiddleware(next)(ctx, "tools/call", req); err != nil || got != result {
				t.Fatalf("observing a tool call changed the result: %v, %v", got, err)
			}
			if strings.Contains(logs.String(), "private-") {
				t.Fatalf("audit or debug log included a sensitive field: %s", &logs)
			}
			lines := bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte{'\n'})
			if len(lines) != 2 {
				t.Fatalf("expected a dispatch event and an audit, got %s", &logs)
			}
			var dispatch struct {
				Level     string `json:"level"`
				RequestID string `json:"request_id"`
			}
			testutil.NoError(t, json.Unmarshal(lines[0], &dispatch))
			var audit struct {
				Event          string `json:"event"`
				LogType        string `json:"audit_type"`
				RequestID      string `json:"request_id"`
				Tool           string `json:"tool_name"`
				Outcome        string `json:"outcome"`
				User           string `json:"user_id"`
				Owner          string `json:"owner_user_id"`
				ErrorCode      string `json:"error_code"`
				ArgumentsBytes int    `json:"arguments_bytes"`
				ResultBytes    int    `json:"result_bytes"`
				Truncated      bool   `json:"truncated"`
				ExitCode       *int   `json:"exit_code"`
			}
			testutil.NoError(t, json.Unmarshal(lines[1], &audit))
			if dispatch.Level != "DEBUG" || audit.RequestID == "" || audit.RequestID != dispatch.RequestID ||
				audit.Event != "audit" || audit.LogType != "mcp.tool_call" || audit.Tool != tc.tool || audit.Outcome != tc.outcome ||
				audit.User != "test-user" || audit.Owner != "test-user" || audit.ErrorCode != tc.code ||
				audit.ArgumentsBytes != len(arguments) || audit.ResultBytes != len(result.StructuredContent.(json.RawMessage)) {
				t.Fatalf("unexpected tool logs: %s", &logs)
			}
			if tc.tool == "run_command" {
				if !audit.Truncated || audit.ExitCode == nil || *audit.ExitCode != 1 {
					t.Fatalf("missing truncation or exit code: %s", &logs)
				}
			} else if audit.Truncated || audit.ExitCode != nil {
				t.Fatalf("unexpected truncation or exit code: %s", &logs)
			}
		})
	}
	families, err := registry.Gather()
	testutil.NoError(t, err)
	outcomes := map[string]string{"run_command": "nonzero_exit", "read_file": "offline", "get_job": "result_too_large", "unknown": "tool_error"}
	var calls, durations, truncated int
	for _, family := range families {
		for _, metric := range family.Metric {
			labels := make(map[string]string)
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			switch family.GetName() {
			case "remote_mcp_mcp_tool_calls_total":
				if len(labels) != 2 || labels["outcome"] == "" || outcomes[labels["tool"]] != labels["outcome"] ||
					metric.GetCounter().GetValue() != 1 {
					t.Fatalf("unexpected MCP result counter: %s", metric)
				}
				calls++
			case "remote_mcp_mcp_tool_call_duration_seconds":
				histogram := metric.GetHistogram()
				if len(labels) != 1 || outcomes[labels["tool"]] == "" || histogram.GetSampleCount() != 1 ||
					len(histogram.Bucket) != 17 || histogram.Bucket[15].GetUpperBound() != 120 || histogram.Bucket[16].GetUpperBound() != 180 {
					t.Fatalf("unexpected MCP duration histogram: %s", metric)
				}
				durations++
			case "remote_mcp_mcp_tool_results_truncated_total":
				if labels["tool"] == "unknown" && metric.GetCounter().GetValue() == 0 {
					continue
				}
				if len(labels) != 1 || labels["tool"] != "run_command" || metric.GetCounter().GetValue() != 1 {
					t.Fatalf("unexpected MCP truncation counter: %s", metric)
				}
				truncated++
			}
		}
	}
	testutil.Requiref(t, calls == 4 && durations == 4 && truncated == 1, "unexpected counts: calls=%d durations=%d truncated=%d", calls, durations, truncated)
}

func TestDebugLogsUseFixedRequestMetadata(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	router := &testRouter{}
	handler, err := New("https://mcp.example.test", nil, &oauth.Server{}, &store.Store{}, router, router, nil, log, nil)
	testutil.NoError(t, err)
	r := httptest.NewRequest("private-http-method", "/mcp?private-query", strings.NewReader("private-body"))
	r.Header.Set("Authorization", "private-authorization")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	const challenge = `Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"`
	if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != challenge {
		t.Fatalf("malformed Authorization header returned %d and challenge %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	s := &server{log: log}
	ctx := context.WithValue(context.Background(), requestStateKey{}, &requestState{})
	s.observeRequest(ctx, mcp.StreamableHTTPRequestSummary{Method: "private-rpc-method"})
	s.observeRequest(ctx, mcp.StreamableHTTPRequestSummary{Method: "initialize"})
	s.observeRequest(ctx, mcp.StreamableHTTPRequestSummary{Method: "server/discover"})
	if strings.Contains(logs.String(), "private-") {
		t.Fatalf("debug log included raw input: %s", &logs)
	}
	for _, want := range []string{`"http_method":"other"`, `"reason":"invalid_bearer_header"`, `"rpc_method":"other"`, `"rpc_method":"initialize"`, `"rpc_method":"server/discover"`} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("debug log missing %s: %s", want, &logs)
		}
	}
}

func TestRejectedBearerAuthenticationSpanDoesNotRecordToken(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	tracer := telemetry.NewWithProvider(provider)
	router := &testRouter{}
	handler, err := New("https://mcp.example.test", nil, &oauth.Server{}, &store.Store{}, router, router, nil, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "https://mcp.example.test/mcp", nil)
	req.Header.Set("Authorization", "Bearer private-token")
	response := httptest.NewRecorder()
	tracer.Handler(handler).ServeHTTP(response, req)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", response.Code)
	}
	spans := exporter.GetSpans()
	var auth *tracetest.SpanStub
	for i := range spans {
		if spans[i].Name == "oauth.authenticate" {
			auth = &spans[i]
		}
		for _, attribute := range spans[i].Attributes {
			testutil.Require(t, !strings.Contains(attribute.Value.AsString(), "private-token"), "token leaked into trace")
		}
	}
	testutil.Requiref(t, auth != nil && auth.Parent.IsValid() && !auth.EndTime.Before(auth.StartTime), "missing timed auth span: %+v", spans)
	var outcome string
	for _, attribute := range auth.Attributes {
		if string(attribute.Key) == "mcp.outcome" {
			outcome = attribute.Value.AsString()
		}
	}
	testutil.Requiref(t, outcome == "error", "authentication outcome = %q", outcome)
}

func TestToolSpanAndAuditExcludeUnverifiedInput(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	tracer := telemetry.NewWithProvider(provider)
	ctx, parent := telemetry.Start(tracer.Context(context.Background()), "http.post /mcp")
	defer parent.End()
	db := storetest.Open(t)
	var logs bytes.Buffer
	s := &server{db: db, router: &testRouter{devices: []device.Info{{ID: "pc"}}},
		log:   slog.New(telemetry.NewTraceHandler(slog.NewJSONHandler(&logs, nil))),
		tools: map[string]toolRegistration{"read_file": {routed: true}}}
	ctx = context.WithValue(ctx, requestStateKey{}, &requestState{identity: oauth.Identity{GrantID: "verified-grant", DeviceScope: device.AllDevicesScope()}, httpContext: ctx})
	next := func(ctx context.Context, _ string, req mcp.Request) (mcp.Result, error) {
		call := device.CallResult{Result: device.Failure("failure")}
		if req.(*mcp.CallToolRequest).Params.Name == "secret-tool" {
			call.ExecMS = new(int64)
		} else {
			call.ApprovalSource = device.ApprovalHuman
		}
		return ctx.Value(toolRouteKey{}).(*toolRoute).completeCall(call, call.Result, false), nil
	}
	for _, call := range []struct{ tool, args string }{
		{"read_file", `{"device":"secret-device","secret-field":"secret-value"}`},
		{"secret-tool", `{"anything":"secret-value"}`},
	} {
		_, err := s.toolMiddleware(next)(ctx, "tools/call", &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: call.tool, Arguments: json.RawMessage(call.args)}})
		testutil.NoError(t, err)
	}
	if strings.Contains(logs.String(), "secret-") || !strings.Contains(logs.String(), `"trace_id"`) || !strings.Contains(logs.String(), `"span_id"`) {
		t.Fatalf("unsafe or uncorrelated audit output: %s", logs.String())
	}
	decoder := json.NewDecoder(bytes.NewReader(logs.Bytes()))
	var first, second map[string]any
	testutil.Require(t, decoder.Decode(&first) == nil && decoder.Decode(&second) == nil, "invalid audit records")
	if _, ok := first["agent_exec_ms"]; ok {
		t.Fatal("unobserved agent duration reported as zero")
	}
	testutil.Require(t, second["agent_exec_ms"] == float64(0), "observed zero agent duration was omitted")
	if first["approval_source"] != "human" || second["approval_source"] != nil {
		t.Fatalf("approval source was not scoped to the call: %v / %v", first["approval_source"], second["approval_source"])
	}
	if _, ok := second["agent_bridge_ms"]; ok {
		t.Fatal("unobserved bridge duration reported as zero")
	}
	spans := exporter.GetSpans()
	testutil.Requiref(t, len(spans) == 2, "expected two tool spans, got %+v", spans)
	for _, span := range spans {
		testutil.Requiref(t, span.Name == "mcp.tools/call" && span.Parent.IsValid(), "invalid tool span: %+v", span)
		for _, attr := range span.Attributes {
			testutil.Require(t, !strings.Contains(attr.Value.AsString(), "secret-"), "unverified input leaked into span")
		}
	}
}
