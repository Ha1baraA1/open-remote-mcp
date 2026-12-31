package agent

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestAgentSyncProcessTimingInResultAndAudit(t *testing.T) {
	var logs bytes.Buffer
	zero := int64(0)
	c := callConnection(t, slog.New(slog.NewJSONHandler(&logs, nil)), testExecutor(func(context.Context, device.ExecRequest) device.Result {
		return device.Result{Value: "ok", ProcessMs: &zero}
	}))
	call := jobTestToolCall()
	call.Name = "run_command"
	testutil.Require(t, c.startCall("sync", call), "call was rejected")
	result := resultFromFrame(t, c.finishCall(nil), proto.KindToolResult)
	if result.Stats == nil || result.Stats.ProcessMs == nil || *result.Stats.ProcessMs != 0 {
		t.Fatalf("missing zero process duration: %+v", result.Stats)
	}
	if !strings.Contains(logs.String(), `"process_ms":0`) {
		t.Fatalf("missing local audit process duration: %s", logs.String())
	}
}

func TestAgentJobCommandTimeoutAndOuterCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, returned, want, wantOutcome      string
		cancel, deadline, cancelLate, stopLate bool
	}{
		{name: "command timeout", returned: "command_timeout", want: "command_timeout", wantOutcome: "error"},
		{name: "outer cancellation", returned: "command_timeout", want: "cancelled", wantOutcome: "cancelled", cancel: true},
		{name: "outer deadline", returned: "tool_error", want: "timeout", wantOutcome: "timeout", deadline: true},
		{name: "command timeout before outer deadline", returned: "command_timeout", want: "command_timeout", wantOutcome: "error", deadline: true},
		{name: "cancel after outer deadline", returned: "command_timeout", want: "cancelled", wantOutcome: "cancelled", deadline: true, cancelLate: true},
		{name: "shutdown after outer deadline", returned: "command_timeout", want: "cancelled", wantOutcome: "cancelled", deadline: true, stopLate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				started := make(chan struct{})
				deadlineObserved, returnResult := make(chan struct{}), make(chan struct{})
				zero := int64(0)
				executor := testExecutor(func(ctx context.Context, req device.ExecRequest) device.Result {
					req.Sink("stdout", "queued progress")
					close(started)
					if tc.cancel || tc.deadline {
						<-ctx.Done()
					}
					if tc.cancelLate || tc.stopLate {
						close(deadlineObserved)
						<-returnResult
					}
					result := device.StatusFailure(tc.returned, "execution failed")
					result.ProcessMs = &zero
					return result
				})
				parent, stop := context.WithCancel(t.Context())
				defer stop()
				jobs := newAgentJobs(parent, "pc", executor, slog.New(slog.NewJSONHandler(&logs, nil)))
				jobs.attach(proto.NewChannel(t.Context(), nil))
				job := jobStart()
				job.Name = "run_command"
				startTime := time.Now()
				testutil.Require(t, jobs.start("job", job), "job rejected")
				<-started
				if tc.cancel {
					jobs.cancel("job")
				}
				if tc.cancelLate || tc.stopLate {
					<-deadlineObserved
					if tc.stopLate {
						stop()
					} else {
						jobs.cancel("job")
					}
					close(returnResult)
				}
				jobs.wait()
				result := resultFromFrame(t, jobs.pending["job"].frame, proto.KindJobResult)
				if result.Result.Meta == nil || result.Result.Meta.Status != tc.want {
					t.Fatalf("status = %+v, want %s", result.Result.Meta, tc.want)
				}
				if tc.want == device.StatusTimeout {
					message := result.Result.Value.(map[string]any)["error"].(string)
					if !strings.HasPrefix(message, context.DeadlineExceeded.Error()) || !strings.Contains(message, "before retrying") {
						t.Fatalf("missing command timeout guidance: %q", message)
					}
				}
				if result.Stats == nil || result.Stats.ProcessMs == nil || *result.Stats.ProcessMs != 0 {
					t.Fatalf("process duration lost: %+v", result.Stats)
				}
				if result.Stats.DroppedProgress != 1 {
					t.Fatalf("queued progress not accounted for: %+v", result.Stats)
				}
				if tc.deadline && time.Since(startTime) != 10*time.Second {
					t.Fatalf("cancelled job waited to drain progress: %v", time.Since(startTime))
				}
				if !strings.Contains(logs.String(), `"process_ms":0`) {
					t.Fatalf("missing local audit process duration: %s", logs.String())
				}
				if !strings.Contains(logs.String(), `"outcome":"`+tc.wantOutcome+`"`) || !strings.Contains(logs.String(), `"error_code":"`+tc.want+`"`) {
					t.Fatalf("audit disagrees with result: %s", logs.String())
				}
			})
		})
	}
}
