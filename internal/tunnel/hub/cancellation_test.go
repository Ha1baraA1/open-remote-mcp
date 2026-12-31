package hub

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestToolCancellationUsesCallID(t *testing.T) {
	cp := testControlPlane(t, "pc")
	conn := cp.connect(t, "pc")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	callCtx, cancelCall := context.WithCancel(ctx)
	defer cancelCall()
	results := cp.callAsync(callCtx, "pc", "read_file", nil)
	call, _ := readTestFrame(t, conn)
	if call.Type != proto.KindToolCall {
		t.Fatalf("expected tool.call, got %s", call.Type)
	}
	cancelCall()
	cancellation, _ := readTestFrame(t, conn)
	if cancellation.Type != proto.KindToolCancel || cancellation.ID != call.ID {
		t.Fatalf("expected cancellation of %q, got %+v", call.ID, cancellation)
	}
	requireCallStatus(t, receiveBefore(t, ctx, results, "cancelled caller did not return"), "cancelled")

	answer := proto.ToolResult{Result: device.Result{Value: "finished"}}
	writeTestFrame(t, conn, proto.KindToolResult, call.ID, answer)
}

func TestRevocationKeepsQueuedFileWriteUnsent(t *testing.T) {
	s := &Session{Channel: proto.NewChannel(t.Context(), nil)}
	call := s.calls.reserve()
	// With no writer, revocation can still remove the frame before disconnect.
	out, queued, _ := s.SendCall(t.Context(), []byte("queued"), func() { s.calls.remove(call.id) })
	testutil.Require(t, queued, "file write did not enter the queue")
	call.outbound = out
	s.cancelPendingCalls()
	s.Cancel()
	reply, received := s.awaitCall(t.Context(), call, "write_file")
	testutil.Require(t, !received, "unsent call returned an Agent receipt")
	requireCallStatus(t, reply.Result, device.StatusDisconnected)
}

func TestFileWriteWithoutReceiptHasUnknownOutcome(t *testing.T) {
	for _, name := range []string{"write_file", "edit_file"} {
		t.Run(name, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			conn := cp.connect(t, "pc")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			waiting := cp.callAsync(ctx, "pc", name, nil)
			frame, _ := readTestFrame(t, conn)
			testutil.Require(t, frame.Type == proto.KindToolCall, "expected a dispatched tool call")
			testutil.NoError(t, conn.CloseNow())
			result := receiveBefore(t, ctx, waiting, "lost file write receipt")
			requireCallStatus(t, result, device.StatusExecutionOutcomeUnknown)
			await(t, func() bool { return !cp.registry.Live("pc").Online })
			requireCallStatus(t, cp.call(ctx, "pc", name, nil), device.StatusOffline)
		})
	}
}

func TestCancellationHoldsCapacityUntilAgentStops(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()

	started, finish := make(chan struct{}, proto.MaxCalls), make(chan struct{})
	finishExecution := sync.OnceFunc(func() { close(finish) })
	executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result {
		started <- struct{}{}
		<-finish
		return device.Result{Value: "finished"}
	})
	stop := startTestAgent(t, ctx, srv.URL, "pc", cp.tokens["pc"], testRegistration("pc").Facts, executor, jobTestLogger(), testUpdateHooks("pc"))
	defer stop()
	// LIFO teardown releases the executor before waiting for Agent shutdown.
	defer finishExecution()
	await(t, func() bool { return cp.registry.Live("pc").Online })

	callCtx, cancelCall := context.WithCancel(ctx)
	defer cancelCall()
	cancelled := cp.callAsync(callCtx, "pc", "read_file", nil)
	completed := make(chan device.Result, proto.MaxCalls-1)
	for range proto.MaxCalls - 1 {
		go func() { completed <- cp.call(ctx, "pc", "read_file", nil) }()
	}
	for range proto.MaxCalls {
		receiveBefore(t, ctx, started, "Agent did not fill execution capacity")
	}
	cancelCall()
	requireCallStatus(t, receiveBefore(t, ctx, cancelled, "cancelled call did not return"), "cancelled")

	target := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	overflow := cp.catalog.Call(device.WithCallInfo(ctx, cp.identity), target, "read_file", nil)
	requireCallStatus(t, overflow.Result, "busy")
	testutil.Require(t, overflow.ConnID == 0, "Hub queued a new call while the cancelled execution was still active")
	finishExecution()
	for range proto.MaxCalls - 1 {
		if result := receiveBefore(t, ctx, completed, "in-flight calls did not return"); result.IsError {
			t.Fatalf("in-flight call failed: %+v", result)
		}
	}
}

func TestReceivedResultWinsCancellationAndDisconnect(t *testing.T) {
	for _, isError := range []bool{false, true} {
		for range 30 {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			s := &Session{Channel: &proto.Channel{Ctx: ctx}}
			pending := s.calls.reserve()
			s.calls.complete(pending.id, proto.ToolResult{Result: device.Result{IsError: isError, Value: "received"}})
			reply, received := s.awaitCall(ctx, pending, "write_file")
			testutil.Requiref(t, received && reply.Result.Value == "received" && reply.Result.IsError == isError, "received result lost: %+v", reply)
		}
	}
}

func TestDeadlineReturnsTimeoutAndRetainsPendingCall(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	s := &Session{Channel: proto.NewChannel(t.Context(), nil)}
	call := s.calls.reserve()
	reply, received := s.awaitCall(ctx, call, "read_file")
	requireCallStatus(t, reply.Result, "timeout")
	testutil.Require(t, !received, "local deadline was reported as an Agent reply")
	testutil.Require(t, len(s.calls.pending) == 1, "deadline released Agent capacity")
	select {
	case item := <-s.Control:
		env, _, err := proto.Decode(item.Frame, proto.SideHub)
		testutil.Requiref(t, err == nil && env.Type == proto.KindToolCancel && env.ID == call.id, "deadline did not propagate cancel: %+v (%v)", env, err)
	default:
		t.Fatal("deadline did not enqueue a cancellation")
	}
	s.calls.complete(call.id, proto.ToolResult{Result: device.Result{Value: "stopped"}})
	testutil.Require(t, len(s.calls.pending) == 0, "completion did not release capacity")
}

func requireCallStatus(t *testing.T, result device.Result, status string) {
	t.Helper()
	testutil.Requiref(t, result.IsError && result.Meta != nil && result.Meta.Status == status, "expected %q, got %+v", status, result)
}
