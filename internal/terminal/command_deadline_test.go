//go:build linux || windows || darwin

package terminal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func testRequest(t *testing.T, tool string, args any) device.ExecRequest {
	t.Helper()
	raw, err := json.Marshal(args)
	testutil.NoError(t, err)
	return device.ExecRequest{Name: tool, Args: raw}
}

func execute(t *testing.T, term *Host, tool string, args any) device.Result {
	t.Helper()
	return term.Execute(t.Context(), testRequest(t, tool, args))
}

func (h *Host) executeAsync(ctx context.Context, req device.ExecRequest) <-chan device.Result {
	done := make(chan device.Result, 1)
	go func() {
		defer close(done)
		done <- h.Execute(ctx, req)
	}()
	return done
}

func awaitCommand(t *testing.T, done <-chan device.Result, timeout time.Duration) device.Result {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-time.After(timeout):
		t.Fatalf("command did not finish within %s", timeout)
		return device.Result{}
	}
}

func checkCommandTimeout(t *testing.T, result device.Result, status string) {
	t.Helper()
	details := result.Value.(map[string]any)
	message := details["error"].(string)
	if !result.IsError || details["status"] != status || result.Meta == nil || result.Meta.Status != status ||
		result.ProcessMs == nil || *result.ProcessMs < 0 {
		t.Fatalf("want %s, got %+v", status, result)
	}
	if !strings.HasPrefix(message, context.DeadlineExceeded.Error()) || !strings.Contains(message, "before retrying") {
		t.Fatalf("missing command timeout guidance: %q", message)
	}
}

type streamExpectation struct {
	first, stderr, last        string
	liveTimeout, finishTimeout time.Duration
	release                    func()
}

func (h *Host) checkLiveOutput(t *testing.T, req device.ExecRequest, want streamExpectation) {
	t.Helper()
	type event struct{ stream, chunk string }
	events := make(chan event, 8)
	req.Sink = func(stream, chunk string) { events <- event{stream, chunk} }
	done := h.executeAsync(t.Context(), req)
	got := map[string]string{}
	for got["stdout"] == "" || got["stderr"] == "" {
		select {
		case e := <-events:
			got[e.stream] += e.chunk
		case result := <-done:
			t.Fatalf("command returned before streaming both outputs: %+v", result)
		case <-time.After(want.liveTimeout):
			t.Fatal("command output was not streamed while running")
		}
	}
	testutil.Requiref(t, got["stdout"] == want.first && got["stderr"] == want.stderr, "unexpected live output: %v", got)
	if want.release != nil {
		want.release()
	}
	result := awaitCommand(t, done, want.finishTimeout)
	value, ok := result.Value.(commandResult)
	if result.IsError || !ok || value.Stdout != want.first+want.last || value.Stderr != want.stderr {
		t.Fatalf("unexpected command result: %+v", result)
	}
	select {
	case e := <-events:
		testutil.Requiref(t, e.stream == "stdout" && e.chunk == want.last, "unexpected final progress: %+v", e)
	default:
		t.Fatal("final progress was not flushed before return")
	}
}

type deadlineOrderDriver struct {
	shellDriver
	started chan struct{}
	first   chan error
	last    chan error
	release chan struct{}
}

func (d *deadlineOrderDriver) RunCommand(ctx context.Context, _ *shellSnapshot, _ commandRequest, _, _ io.Writer) (time.Duration, bool, error) {
	close(d.started)
	<-ctx.Done()
	d.first <- context.Cause(ctx)
	<-d.release
	d.last <- context.Cause(ctx)
	return 0, false, ctx.Err()
}

func TestCommandDeadlineFirstCause(t *testing.T) {
	for _, tc := range []struct {
		name       string
		first      string
		later      string
		wantCause  error
		wantStatus string
	}{
		{name: "command then job deadline", first: "command", later: "deadline", wantCause: errCommandTimeout, wantStatus: "command_timeout"},
		{name: "command then cancellation", first: "command", later: "cancel", wantCause: errCommandTimeout, wantStatus: "command_timeout"},
		{name: "job deadline then command", first: "deadline", later: "command", wantCause: context.DeadlineExceeded, wantStatus: "timeout"},
		{name: "cancellation then command", first: "cancel", later: "command", wantCause: context.Canceled, wantStatus: "cancelled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var ctx context.Context
			var cancel context.CancelFunc
			switch {
			case tc.first == "deadline":
				ctx, cancel = context.WithTimeout(t.Context(), 500*time.Millisecond)
			case tc.later == "deadline":
				ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
			default:
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			driver := &deadlineOrderDriver{
				started: make(chan struct{}),
				first:   make(chan error, 1),
				last:    make(chan error, 1),
				release: make(chan struct{}),
			}
			release := sync.OnceFunc(func() { close(driver.release) })
			defer release()
			host := &Host{shell: driver}
			snapshot := &shellSnapshot{workspace: t.TempDir()}
			resultCh := make(chan device.Result, 1)
			go func() {
				resultCh <- host.runCommand(ctx, snapshot, device.ExecRequest{
					Name: "run_command", Args: json.RawMessage(`{"command":"ignored","timeout_seconds":1}`),
				})
			}()
			testutil.Receive(t, driver.started, 5*time.Second, "command did not start")
			commandDeadlinePassed := time.NewTimer(1100 * time.Millisecond)
			defer commandDeadlinePassed.Stop()
			if tc.first == "cancel" {
				cancel()
			}
			select {
			case cause := <-driver.first:
				if !errors.Is(cause, tc.wantCause) {
					t.Fatalf("first cause = %v, want %v", cause, tc.wantCause)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("first deadline was not observed")
			}
			switch tc.later {
			case "cancel":
				cancel()
			case "deadline":
				testutil.Receive(t, ctx.Done(), 5*time.Second, "job deadline did not expire")
			case "command":
				<-commandDeadlinePassed.C
			}
			release()
			if cause := <-driver.last; !errors.Is(cause, tc.wantCause) {
				t.Fatalf("cause after later cancellation = %v, want %v", cause, tc.wantCause)
			}
			result := <-resultCh
			details, _ := result.Value.(map[string]any)
			if !result.IsError || result.Meta == nil || result.Meta.Status != tc.wantStatus || details["status"] != tc.wantStatus {
				t.Fatalf("result = %+v, want status %q", result, tc.wantStatus)
			}
		})
	}
}
