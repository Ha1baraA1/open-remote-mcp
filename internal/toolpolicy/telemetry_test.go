package toolpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func recordPolicySpans(t *testing.T) (context.Context, *tracetest.SpanRecorder) {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	ctx := telemetry.NewWithProvider(provider).Context(identityContext(t.Context()))
	return ctx, recorder
}

func endedPolicySpans(t *testing.T, recorder *tracetest.SpanRecorder) map[string]sdktrace.ReadOnlySpan {
	t.Helper()
	spans := make(map[string]sdktrace.ReadOnlySpan)
	for _, span := range recorder.Ended() {
		spans[span.Name()] = span
		for _, attr := range span.Attributes() {
			if strings.Contains(fmt.Sprint(attr), "private-command") || strings.Contains(fmt.Sprint(attr), "/home/secret") {
				t.Fatalf("sensitive attribute: %v", attr)
			}
		}
	}
	return spans
}

func TestApprovalPolicySpans(t *testing.T) {
	ctx, recorder := recordPolicySpans(t)
	r, _, queue, target := testRouter(t, device.ModeAsk)
	ctx, parent := telemetry.Start(ctx, "mcp.tools/call")
	req := device.ExecRequest{Name: "run_command", Args: json.RawMessage(`{"command":"private-command /home/secret"}`)}
	done := callAsync(ctx, r, target, req)
	resolveHumanApproval(t, queue, awaitPending(t, queue, 1)[0], true)
	if result := awaitCall(t, done); result.IsError {
		t.Fatalf("approved call failed: %v", result.Value)
	}
	parent.End()
	spans := endedPolicySpans(t, recorder)
	for _, name := range []string{"mcp.tools/call", "policy.evaluate", "approval.wait", "policy.recheck", "tunnel.dispatch"} {
		testutil.Requiref(t, spans[name] != nil, "missing %s span: %#v", name, spans)
	}
	policy, wait, recheck, dispatch, call := spans["policy.evaluate"], spans["approval.wait"], spans["policy.recheck"], spans["tunnel.dispatch"], spans["mcp.tools/call"]
	if policy.Parent().SpanID() != call.SpanContext().SpanID() || dispatch.Parent().SpanID() != call.SpanContext().SpanID() ||
		wait.Parent().SpanID() != policy.SpanContext().SpanID() || recheck.Parent().SpanID() != policy.SpanContext().SpanID() {
		t.Fatal("incorrect policy/approval/dispatch span topology")
	}
	if wait.StartTime().Before(policy.StartTime()) || recheck.StartTime().Before(wait.EndTime()) || policy.EndTime().After(dispatch.StartTime()) {
		t.Fatal("incorrect span chronology")
	}
}

func TestApprovalRecheckDenialEndsSpansWithoutDispatch(t *testing.T) {
	ctx, recorder := recordPolicySpans(t)
	r, _, queue, target := testRouter(t, device.ModeAsk)
	var paused atomic.Bool
	r.db = routerPolicyFunc(func(device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error) {
		if paused.Load() {
			return device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceAuthGate, DenyReason: "paused"}, nil
		}
		return device.EvaluateEffective("read_file", "ask", "", false, false), nil
	})
	done := callAsync(ctx, r, target, device.ExecRequest{Name: "read_file"})
	pending := awaitPending(t, queue, 1)[0]
	paused.Store(true)
	resolveHumanApproval(t, queue, pending, true)
	requireCallFailure(t, awaitCall(t, done), "paused")
	spans := endedPolicySpans(t, recorder)
	if spans["policy.evaluate"] == nil || spans["approval.wait"] == nil || spans["policy.recheck"] == nil || spans["tunnel.dispatch"] != nil {
		t.Fatalf("unexpected ended spans: %v", spans)
	}
}

func TestDispatchDoesNotRecordCommandExitCode(t *testing.T) {
	exitCode := 17
	for _, tc := range []struct {
		name string
		tool string
		meta *device.ResultMeta
	}{
		{name: "command_with_meta", tool: "run_command", meta: &device.ResultMeta{ExitCode: &exitCode}},
		{name: "command_without_meta", tool: "run_command"},
		{name: "non_command", tool: "read_file", meta: &device.ResultMeta{ExitCode: &exitCode}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, recorder := recordPolicySpans(t)
			r, next, _, target := testRouter(t, device.ModeAllow)
			next.dispatch = func(context.Context, recordedCall) device.Result {
				return device.Result{Value: map[string]any{"exit_code": 42, "stdout": "private-command /home/secret"}, Meta: tc.meta}
			}
			if result := r.Call(ctx, target, device.ExecRequest{Name: tc.tool}); result.IsError {
				t.Fatalf("call failed: %+v", result)
			}
			span := endedPolicySpans(t, recorder)["tunnel.dispatch"]
			testutil.Require(t, span != nil, "missing dispatch span")
			for _, attr := range span.Attributes() {
				testutil.Require(t, string(attr.Key) != "mcp.exit_code", "dispatch span included an execution exit code")
			}
		})
	}
}
