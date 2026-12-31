package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestAgentConnectionDrainsExecutionsBeforeReturning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started, cancelled, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var release sync.Once
		defer release.Do(func() { close(finish) })
		executor := testExecutor(func(ctx context.Context, _ device.ExecRequest) device.Result {
			close(started)
			<-ctx.Done()
			close(cancelled)
			<-finish
			return device.Failure(ctx.Err().Error())
		})
		stopped := errors.New("test stopped reconnecting")
		h := startPipeAgent(t, testUpdateHooks("pc"), executor, jobTestLogger(), RunOptions{
			ReconnectWait: func(context.Context, time.Duration) error { return stopped },
		})
		h.accept()
		h.ack(1)
		h.write(proto.KindToolCall, "call", proto.ToolCall{
			Name: "read_file", Args: json.RawMessage(`{}`), Trace: proto.CallTrace{RequestID: "request", GrantID: "grant"},
		})
		<-started
		h.peer.CloseNow()
		<-cancelled
		synctest.Wait()
		select {
		case <-h.done:
			t.Fatal("connection returned while its cancelled execution was still running")
		default:
		}
		release.Do(func() { close(finish) })
		<-h.done
		if !errors.Is(h.err, stopped) {
			t.Fatalf("agent returned %v", h.err)
		}
	})
}

func TestDefaultReconnectWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- waitReconnect(ctx, time.Second) }()
		synctest.Wait()
		time.Sleep(time.Second - time.Nanosecond)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("reconnect wait returned early: %v", err)
		default:
		}
		time.Sleep(time.Nanosecond)
		if err := <-done; err != nil {
			t.Fatalf("reconnect wait: %v", err)
		}
		cancel()
		if err := waitReconnect(ctx, time.Second); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled reconnect wait: %v", err)
		}
	})
}

func TestAgentReportsExecutionAfterCancellation(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(finish) })
	defer release()
	var logs bytes.Buffer
	c := callConnection(t, slog.New(slog.NewTextHandler(&logs, nil)), testExecutor(func(context.Context, device.ExecRequest) device.Result {
		close(started)
		<-finish
		return device.Result{Value: "side effect completed"}
	}))
	testutil.Require(t, c.startCall("1", &proto.ToolCall{Name: "read_file", Args: json.RawMessage(`{}`)}), "call was rejected")
	<-started
	c.mu.Lock()
	c.active["1"]()
	c.mu.Unlock()
	testutil.Require(t, len(c.slots) == 1, "cancelled execution released its slot before returning")
	release()
	frame := c.finishCall(nil)
	testutil.Require(t, len(c.slots) == 0, "finished execution retained its slot")
	env, payload, err := proto.Decode(frame, proto.SideAgent)
	if err != nil || env.ID != "1" || payload.(*proto.ToolResult).Result.Value != "side effect completed" {
		t.Fatalf("missing terminal result: %+v (%v)", payload, err)
	}
	if !strings.Contains(logs.String(), "outcome=ok") || !strings.Contains(logs.String(), "cancelled=true") || !strings.Contains(logs.String(), "delivery_status=written") {
		t.Fatalf("execution and delivery audit: %s", logs.String())
	}
}

type blockingResult struct {
	started chan struct{}
	finish  chan struct{}
}

func (r *blockingResult) MarshalJSON() ([]byte, error) {
	close(r.started)
	<-r.finish
	return []byte(`"done"`), nil
}

func TestAgentIgnoresCancellationAfterExecution(t *testing.T) {
	value := &blockingResult{started: make(chan struct{}), finish: make(chan struct{})}
	var logs bytes.Buffer
	c := callConnection(t, slog.New(slog.NewTextHandler(&logs, nil)), testExecutor(func(context.Context, device.ExecRequest) device.Result {
		return device.Result{Value: value}
	}))
	testutil.Require(t, c.startCall("1", &proto.ToolCall{Name: "read_file", Args: json.RawMessage(`{}`)}), "call was rejected")
	<-value.started
	c.mu.Lock()
	lateCancel := c.active["1"]
	if lateCancel != nil {
		lateCancel()
	}
	c.mu.Unlock()
	close(value.finish)
	c.finishCall(errors.New("write failed"))
	if lateCancel != nil || !strings.Contains(logs.String(), "outcome=ok") || !strings.Contains(logs.String(), "cancelled=false") || !strings.Contains(logs.String(), "delivery_status=failed") {
		t.Fatalf("late cancellation changed execution state: %s", logs.String())
	}
}
