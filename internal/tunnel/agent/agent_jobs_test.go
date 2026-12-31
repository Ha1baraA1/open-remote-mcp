package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func jobStart() *proto.JobStart {
	return &proto.JobStart{
		Name: "read_file", Args: json.RawMessage(`{}`), TimeoutSeconds: 10,
		Trace: proto.CallTrace{RequestID: "request_fixture", GrantID: "grant_fixture"},
	}
}

func (jobs *agentJobs) runTestJob(t *testing.T, id string) {
	t.Helper()
	testutil.Requiref(t, jobs.start(id, jobStart()), "job %s rejected", id)
	jobs.wait()
}

func resultFromFrame(t *testing.T, frame []byte, kind proto.Kind) *proto.ToolResult {
	t.Helper()
	envelope, payload, err := proto.Decode(frame, proto.SideAgent)
	if err != nil || envelope.Type != kind {
		t.Fatalf("invalid %s frame: kind=%s error=%v", kind, envelope.Type, err)
	}
	return payload.(*proto.ToolResult)
}

func progressFromOutbound(t *testing.T, item proto.Outbound) *proto.JobProgress {
	t.Helper()
	envelope, payload, err := proto.Decode(item.FrameSource(), proto.SideAgent)
	if err != nil || envelope.Type != proto.KindJobProgress {
		t.Fatalf("invalid progress frame: kind=%s error=%v", envelope.Type, err)
	}
	return payload.(*proto.JobProgress)
}

func TestAgentUpdateWaitsForConfiguration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &agentConnection{Channel: &proto.Channel{Ctx: t.Context()}, jobs: &agentJobs{}}
		c.configPending.Add(1)
		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		testutil.Require(t, !c.awaitUpdateIdle(ctx), "update became idle while configuration was being applied")
		c.configPending.Add(-1)
		testutil.Require(t, c.awaitUpdateIdle(t.Context()), "update did not become idle after configuration completed")
	})
}

func TestAgentJobSurvivesConnectionAndReplaysResult(t *testing.T) {
	started, finish, completed := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var executions atomic.Int32
	executor := testExecutor(func(ctx context.Context, _ device.ExecRequest) device.Result {
		if executions.Add(1) == 1 {
			close(started)
			defer close(completed)
		}
		select {
		case <-finish:
			return device.Result{Value: "finished after reconnect"}
		case <-ctx.Done():
			return device.Failure(ctx.Err().Error())
		}
	})
	reconnect := make(chan struct{}, 1)
	h := startTCPAgent(t, testUpdateHooks("pc"), executor, RunOptions{
		ReconnectWait: func(ctx context.Context, _ time.Duration) error {
			select {
			case <-reconnect:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	if jobs := h.accept().Jobs; len(jobs.Active) != 0 || len(jobs.PendingResult) != 0 {
		t.Fatalf("unexpected initial jobs: %+v", jobs)
	}
	h.ack(1)
	h.write(proto.KindJobStart, "job_1", jobStart())
	waitSignal(t, h.ctx, started)
	h.write(proto.KindJobStart, "job_1", jobStart())
	_ = h.peer.CloseNow()
	reconnect <- struct{}{}
	if jobs := h.accept().Jobs; !slices.Equal(jobs.Active, []string{"job_1"}) || len(jobs.PendingResult) != 0 {
		t.Fatalf("active job missing from registration: %+v", jobs)
	}
	// Completion between registration and acknowledgement must also be replayed.
	close(finish)
	waitSignal(t, h.ctx, completed)
	h.ack(1)
	result := h.read(proto.KindJobResult, "job_1").(*proto.ToolResult)
	testutil.Requiref(t, result.Result.Value == "finished after reconnect" && result.Stats != nil, "missing replayed result: %+v", result)
	_ = h.peer.CloseNow()
	reconnect <- struct{}{}
	if jobs := h.accept().Jobs; len(jobs.Active) != 0 || !slices.Equal(jobs.PendingResult, []string{"job_1"}) {
		t.Fatalf("unacknowledged result not retained: %+v", jobs)
	}
	h.ack(1)
	h.read(proto.KindJobResult, "job_1")
	h.write(proto.KindJobResultAck, "job_1", nil)
	h.ping()
	_ = h.peer.CloseNow()
	reconnect <- struct{}{}
	if jobs := h.accept().Jobs; len(jobs.Active) != 0 || len(jobs.PendingResult) != 0 {
		t.Fatalf("acknowledged result retained: %+v", jobs)
	}
	h.cancel()
	h.wait()
	if executions.Load() != 1 {
		t.Fatalf("duplicate job executed %d times", executions.Load())
	}
}

func TestAgentStopsJobsOnExplicitRevocationWithoutCancelFrame(t *testing.T) {
	for _, tc := range []struct {
		reason string
		code   websocket.StatusCode
		stop   bool
	}{
		{"device_revoked", websocket.StatusPolicyViolation, true},
		{"user_disabled", websocket.StatusPolicyViolation, true},
		{"instance_replaced", websocket.StatusPolicyViolation, true},
		{"replaced", websocket.StatusPolicyViolation, false},
		{"device_revoked", websocket.StatusGoingAway, false},
		{"registration_unavailable", websocket.StatusGoingAway, false},
	} {
		t.Run(tc.reason+"/"+tc.code.String(), func(t *testing.T) {
			started := make(chan context.Context, 1)
			executor := testExecutor(func(ctx context.Context, _ device.ExecRequest) device.Result {
				started <- ctx
				<-ctx.Done()
				return device.Failure(ctx.Err().Error())
			})
			waiting, release := make(chan struct{}), make(chan struct{})
			h := startPipeAgent(t, testUpdateHooks("pc"), executor, jobTestLogger(), RunOptions{
				ReconnectWait: func(ctx context.Context, _ time.Duration) error {
					close(waiting)
					select {
					case <-release:
					case <-ctx.Done():
					}
					return context.Canceled
				},
			})
			h.accept()
			h.ack(1)
			h.write(proto.KindJobStart, "job_1", jobStart())
			execution := waitSignal(t, h.ctx, started)
			_ = h.peer.Close(tc.code, tc.reason)
			waitSignal(t, h.ctx, waiting)
			if (execution.Err() == context.Canceled) != tc.stop {
				t.Errorf("execution after close: %v, want cancellation=%v", execution.Err(), tc.stop)
			}
			close(release)
			h.wait()
		})
	}
}

func TestAgentJobCancellationAndDeadline(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline_%t", timeout), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				started, cancelled, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
				executor := testExecutor(func(ctx context.Context, _ device.ExecRequest) device.Result {
					close(started)
					<-ctx.Done()
					close(cancelled)
					<-finish
					return device.Result{Value: "completed despite cancellation"}
				})
				jobs := newAgentJobs(t.Context(), "pc", executor, jobTestLogger())
				testutil.Require(t, jobs.start("job_cancel", jobStart()), "job rejected")
				<-started
				if !timeout {
					jobs.cancel("job_cancel")
				}
				<-cancelled
				active := len(jobs.active) == 1
				close(finish)
				jobs.wait()
				testutil.Require(t, active, "job released before executor returned")
				msg := resultFromFrame(t, jobs.pending["job_cancel"].frame, proto.KindJobResult)
				want := "cancelled"
				if timeout {
					want = "timeout"
				}
				if !msg.Result.IsError || msg.Result.Meta == nil || msg.Result.Meta.Status != want || len(jobs.active) != 0 {
					t.Fatalf("incorrect cancellation result: %+v", msg)
				}
			})
		})
	}
}

func TestFileJobPreservesKnownOutcomeAcrossDeadline(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		result     device.Result
	}{
		{"published", "write_file", device.Result{Value: map[string]string{"file_revision": "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}},
		{"sync failed", "edit_file", device.StatusFailure(device.StatusFilePublishedUnsynced, "directory sync failed")},
		{"conflict", "edit_file", device.StatusFailure(device.StatusFileChanged, "changed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				executor := testExecutor(func(ctx context.Context, _ device.ExecRequest) device.Result {
					<-ctx.Done()
					return tc.result
				})
				jobs := newAgentJobs(t.Context(), "pc", executor, jobTestLogger())
				start := jobStart()
				start.Name = tc.tool
				testutil.Require(t, jobs.start("file", start), "file job rejected")
				jobs.wait()
				result := resultFromFrame(t, jobs.pending["file"].frame, proto.KindJobResult).Result
				got, err := json.Marshal(result)
				testutil.NoError(t, err)
				want, err := json.Marshal(tc.result)
				testutil.NoError(t, err)
				if !bytes.Equal(got, want) {
					t.Fatalf("job receipt = %s, want %s", got, want)
				}
			})
		})
	}
}

func TestAgentJobSlotsAndIdempotency(t *testing.T) {
	ctx := t.Context()
	started := make(chan struct{}, limits.JobSlots)
	finish := make(chan struct{})
	var executions atomic.Int32
	executor := testExecutor(func(context.Context, device.ExecRequest) device.Result {
		executions.Add(1)
		started <- struct{}{}
		<-finish
		return device.Result{Value: "ok"}
	})
	jobs := newAgentJobs(ctx, "pc", executor, jobTestLogger())
	for i := 0; i < limits.JobSlots; i++ {
		testutil.Require(t, jobs.start(fmt.Sprintf("job_%d", i), jobStart()), "valid job rejected")
	}
	for i := 0; i < limits.JobSlots; i++ {
		<-started
	}
	testutil.Require(t, jobs.start("job_0", jobStart()) && jobs.start("job_busy", jobStart()), "duplicate or busy job rejected")
	busy := resultFromFrame(t, jobs.pending["job_busy"].frame, proto.KindJobResult)
	if !busy.Result.IsError || busy.Result.Meta == nil || busy.Result.Meta.Status != "busy" || busy.Stats != nil {
		t.Fatalf("expected busy result: %+v", busy)
	}
	close(finish)
	jobs.wait()
	jobs.ack("job_0")
	testutil.Require(t, jobs.start("job_0", jobStart()), "acknowledged duplicate rejected")
	jobs.wait()
	if executions.Load() != limits.JobSlots {
		t.Fatalf("acknowledged duplicate executed again: %d", executions.Load())
	}
}

func TestAgentDeduplicatesRecentlyAcknowledgedJobs(t *testing.T) {
	jobs := newAgentJobs(t.Context(), "pc", noToolResult, jobTestLogger())
	jobs.runTestJob(t, "late_ack")
	for i := range recentAgentJobIDs {
		id := fmt.Sprintf("job_%d", i)
		jobs.runTestJob(t, id)
		jobs.ack(id)
	}
	jobs.ack("late_ack")
	jobs.runTestJob(t, "late_ack")
	testutil.Require(t, len(jobs.pending) == 0, "job executed again immediately after its delayed acknowledgement")
}

func TestAgentNeverReexecutesJobAfterResultEncodingFailure(t *testing.T) {
	for _, tc := range []struct {
		id        string
		processMs int64
	}{
		{"negative", -1},
		{"excessive", time.Hour.Milliseconds()},
		// Bypass the wire decoder to force even the fallback frame to fail.
		{"invalid id", 0},
	} {
		t.Run(tc.id, func(t *testing.T) {
			executions := 0
			jobs := newAgentJobs(t.Context(), "pc", testExecutor(func(context.Context, device.ExecRequest) device.Result {
				executions++
				return device.Result{Value: "done", ProcessMs: &tc.processMs}
			}), jobTestLogger())
			jobs.runTestJob(t, tc.id)
			jobs.runTestJob(t, tc.id)
			testutil.Requiref(t, executions == 1, "executed %d times", executions)
			if tc.id == "invalid id" {
				return
			}
			entry := jobs.pending[tc.id]
			testutil.Require(t, entry != nil, "missing result receipt")
			msg := resultFromFrame(t, entry.frame, proto.KindJobResult)
			if msg.Result.Value != "done" || msg.Stats == nil || msg.Stats.ProcessMs != nil {
				t.Fatalf("expected the result without invalid process timing, got %+v", msg)
			}
		})
	}
}

func TestAgentProgressBoundedAndSignalsDrops(t *testing.T) {
	ctx := t.Context()
	jobs := newAgentJobs(ctx, "pc", testExecutor(nil), jobTestLogger())
	c := proto.NewChannel(ctx, nil)
	jobs.attach(c)
	job := &agentJob{}
	chunk := strings.Repeat("界", limits.JobProgressChunkBytes/3+2) + "\xff"
	jobs.progress("job_1", job, "stdout", chunk)
	for i := 0; i < 2; i++ {
		item := <-c.Progress
		progress := progressFromOutbound(t, item)
		if len(progress.Chunk) > limits.JobProgressChunkBytes || !utf8.ValidString(progress.Chunk) || progress.DroppedChunks != 0 {
			t.Fatalf("invalid progress frame: %+v", progress)
		}
		item.AfterWrite(nil)
	}
	for i := 0; i < cap(c.Progress)+3; i++ {
		jobs.sendProgress("job_1", job, "stdout", "x")
	}
	first := <-c.Progress
	if progress := progressFromOutbound(t, first); progress.DroppedChunks != 3 {
		t.Fatalf("first queued frame reported %d drops, want 3", progress.DroppedChunks)
	}
	jobs.sendProgress("job_1", job, "stdout", "fills the freed slot")
	jobs.sendProgress("job_1", job, "stdout", "lost during the first write")
	first.AfterWrite(nil)
	for i := 0; i < cap(c.Progress); i++ {
		item := <-c.Progress
		progress := progressFromOutbound(t, item)
		var want int64
		if i == 0 {
			want = 1
		}
		if progress.DroppedChunks != want {
			t.Fatalf("frame %d reported %d drops, want %d", i, progress.DroppedChunks, want)
		}
		item.AfterWrite(nil)
	}
	jobs.sendProgress("job_1", job, "stdout", "queued past completion")
	marker := <-c.Progress
	if dropped := job.finishProgress(); dropped != 5 {
		t.Fatalf("terminal dropped count = %d, want 5", dropped)
	}
	if frame := marker.FrameSource(); frame != nil {
		t.Fatal("queued progress remained deliverable after completion")
	}
}

func TestAgentProgressRestoresUnwrittenDropsAfterReconnect(t *testing.T) {
	ctx := t.Context()
	jobs := newAgentJobs(ctx, "pc", testExecutor(nil), jobTestLogger())
	job := &agentJob{}
	jobs.active["job_1"] = job
	jobs.sendProgress("job_1", job, "stdout", "lost while disconnected")

	first := proto.NewChannel(ctx, nil)
	jobs.attach(first)
	jobs.sendProgress("job_1", job, "stdout", "queued but never written")
	first.Cancel()
	jobs.detach(first)

	second := proto.NewChannel(ctx, nil)
	jobs.attach(second)
	jobs.sendProgress("job_1", job, "stdout", "write fails")
	item := <-second.Progress
	if progress := progressFromOutbound(t, item); progress.DroppedChunks != 2 {
		t.Fatalf("first reconnect reported %d drops, want 2", progress.DroppedChunks)
	}
	item.AfterWrite(errors.New("connection closed"))
	second.Cancel()
	jobs.detach(second)

	third := proto.NewChannel(ctx, nil)
	jobs.attach(third)
	jobs.sendProgress("job_1", job, "stdout", "after reconnect")
	item = <-third.Progress
	if progress := progressFromOutbound(t, item); progress.DroppedChunks != 3 {
		t.Fatalf("second reconnect reported %d drops, want 3", progress.DroppedChunks)
	}
	item.AfterWrite(nil)
	jobs.sendProgress("job_1", job, "stdout", "nothing more dropped")
	item = <-third.Progress
	if progress := progressFromOutbound(t, item); progress.DroppedChunks != 0 {
		t.Fatalf("subsequent frame repeated %d drops", progress.DroppedChunks)
	}
	item.AfterWrite(nil)
	if got := job.finishProgress(); got != 3 {
		t.Fatalf("terminal dropped progress = %d, want 3", got)
	}
}

func TestAgentProgressFailedWriteIsCountedBeforeResult(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		finish := make(chan struct{})
		executor := testExecutor(func(_ context.Context, req device.ExecRequest) device.Result {
			req.Sink("stdout", "in flight")
			<-finish
			return device.Result{Value: "done"}
		})
		jobs := newAgentJobs(ctx, "pc", executor, jobTestLogger())
		c := proto.NewChannel(ctx, nil)
		jobs.attach(c)
		testutil.Require(t, jobs.start("job_1", jobStart()), "job rejected")
		item := <-c.Progress
		if got := progressFromOutbound(t, item).Chunk; got != "in flight" {
			t.Fatalf("progress was not claimed: %q", got)
		}
		jobs.mu.Lock()
		job := jobs.active["job_1"]
		jobs.mu.Unlock()
		close(finish)
		synctest.Wait()
		testutil.Require(t, job.finished, "job did not start finalizing the result")
		testutil.Require(t, len(jobs.active) == 1, "job slot released before the result was ready")
		if _, published := jobs.pending["job_1"]; published {
			t.Fatal("result was published before the in-flight write completed")
		}
		item.AfterWrite(errors.New("connection closed"))
		jobs.wait()
		msg := resultFromFrame(t, jobs.pending["job_1"].frame, proto.KindJobResult)
		if msg.Stats == nil || msg.Stats.DroppedProgress != 1 {
			t.Fatalf("failed write missing from result statistics: %+v", msg.Stats)
		}
	})
}

func TestAgentPendingJobCountRetainsResultsAndRejectsNewExecution(t *testing.T) {
	ctx := t.Context()
	release, started := make(chan struct{}), make(chan struct{})
	const slowArgs = `{"path":"slow"}`
	var executions atomic.Int32
	jobs := newAgentJobs(ctx, "pc", testExecutor(func(ctx context.Context, req device.ExecRequest) device.Result {
		executions.Add(1)
		if string(req.Args) == slowArgs {
			close(started)
			select {
			case <-ctx.Done():
			case <-release:
			}
		}
		return device.Result{Value: "read result"}
	}), jobTestLogger())
	var want []string
	for i := 0; i < limits.JobPendingResults-2; i++ {
		id := fmt.Sprintf("job_%d", i)
		want = append(want, id)
		jobs.runTestJob(t, id)
	}
	const activeID = "job_active"
	slow := jobStart()
	slow.Args = json.RawMessage(slowArgs)
	testutil.Require(t, jobs.start(activeID, slow), "could not reserve a receipt for the last accepted job")
	testutil.Receive(t, started, 3*time.Second, "accepted job did not start")
	const busyID = "job_not_executed"
	testutil.Require(t, jobs.start(busyID, jobStart()), "saturated agent did not accept a rejection receipt")
	close(release)
	jobs.wait()
	want = append(want, busyID, activeID)
	if active, pending := jobs.snapshot(); len(active) != 0 || !slices.Equal(pending, want) ||
		executions.Load() != limits.JobPendingResults-1 {
		t.Fatalf("saturation changed retained results or executed new work: active=%v pending=%v executions=%d", active, pending, executions.Load())
	}
	first := proto.NewChannel(ctx, nil)
	jobs.attach(first)
	oldest := nextJobResult(t, first)
	if got := resultFromFrame(t, oldest.FrameSource(), proto.KindJobResult); got.Result.Value != "read result" {
		t.Fatalf("oldest accepted result was not replayed: %+v", got)
	}
	// A second start beyond capacity closes this connection without discarding
	// the results that still need to be acknowledged.
	testutil.Require(t, !jobs.start("job_without_capacity", jobStart()), "start without room for a rejection should close the connection")
	jobs.detach(first)
	second := proto.NewChannel(ctx, nil)
	jobs.attach(second)
	for _, id := range want {
		frame := nextJobResult(t, second)
		env, payload, err := proto.Decode(frame.FrameSource(), proto.SideAgent)
		if err != nil || env.ID != id || env.Type != proto.KindJobResult {
			t.Fatalf("replay = %s %q, want result %q: %v", env.Type, env.ID, id, err)
		}
		if id == busyID {
			result := payload.(*proto.ToolResult)
			if !result.Result.IsError || result.Result.Meta == nil || result.Result.Meta.Status != "busy" || result.Stats != nil {
				t.Fatalf("replayed rejection = %+v", result)
			}
		}
	}
	jobs.ack(want[0])
	jobs.ack(busyID)
	testutil.Require(t, oldest.FrameSource() == nil, "acknowledged frame is still retained by the write queue")
	testutil.Require(t, jobs.start(want[0], jobStart()) && jobs.start("job_after_ack", jobStart()), "did not resume admission after acknowledgement")
	jobs.wait()
	if executions.Load() != limits.JobPendingResults {
		t.Fatalf("acknowledging results resumed the wrong execution: executions=%d", executions.Load())
	}
	jobs.ack("job_after_ack")
	jobs.runTestJob(t, "job_without_capacity")
	testutil.Require(t, executions.Load() == limits.JobPendingResults+1, "a start refused before admission was mistaken for a duplicate")
}

func TestAgentKeepsPageWhenOnlyRevisionExceedsReceiptBuffer(t *testing.T) {
	content := strings.Repeat("line\n", 2000)
	result := device.Result{Value: map[string]any{"content": content, "file_revision": "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
	jobs := newAgentJobs(t.Context(), "pc", testExecutor(func(context.Context, device.ExecRequest) device.Result {
		return result
	}), jobTestLogger())
	_, frame, err := proto.EncodeToolResult(proto.KindJobResult, "read", result, &proto.ExecStats{})
	testutil.NoError(t, err)
	// Simulate earlier unacknowledged receipts leaving one byte less than this frame requires.
	jobs.pendingBytes = limits.JobPendingResultBytes - jobReceiptBytes - len(frame) + 1
	jobs.runTestJob(t, "read")
	got := resultFromFrame(t, jobs.pending["read"].frame, proto.KindJobResult).Result
	fields, ok := got.Value.(map[string]any)
	if !ok || got.IsError || fields["content"] != content || fields["file_revision"] != nil {
		t.Fatal("optional revision displaced the page in the Agent receipt buffer")
	}
}

func TestAgentKeepsEditRevisionWhenDiffAloneFits(t *testing.T) {
	const revision = "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	result := device.Result{Value: map[string]any{"diff": strings.Repeat("x", 12<<10), "file_revision": revision}}
	jobs := newAgentJobs(t.Context(), "pc", testExecutor(func(context.Context, device.ExecRequest) device.Result {
		return result
	}), jobTestLogger())
	_, frame, err := proto.EncodeToolResult(proto.KindJobResult, "edit", result, &proto.ExecStats{})
	testutil.NoError(t, err)
	// Removing the revision would make the full diff fit, but lose the next edit's precondition.
	jobs.pendingBytes = limits.JobPendingResultBytes - jobReceiptBytes - len(frame) + 1
	start := jobStart()
	start.Name = device.ToolEditFile
	testutil.Require(t, jobs.start("edit", start), "edit rejected")
	jobs.wait()
	got := resultFromFrame(t, jobs.pending["edit"].frame, proto.KindJobResult).Result
	fields := got.Value.(map[string]any)
	if got.IsError || fields["file_revision"] != revision || fields["truncated"] != true || got.Meta == nil || !got.Meta.Truncated {
		t.Fatal("diff displaced the published revision in the Agent receipt buffer")
	}
}

func TestAgentKeepsFileOutcomeWhenOnlyReceiptFits(t *testing.T) {
	const revision = "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	large := strings.Repeat("x", 24<<10)
	for _, tc := range []struct {
		name, tool string
		result     device.Result
	}{
		{"published", "edit_file", device.Result{Value: map[string]any{"file_revision": revision, "diff": large}}},
		{"sync failed", "write_file", device.StatusFailure(device.StatusFilePublishedUnsynced, large)},
		{"conflict", "write_file", device.StatusFailure(device.StatusFileExists, large)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs := newAgentJobs(t.Context(), "pc", testExecutor(func(context.Context, device.ExecRequest) device.Result {
				return tc.result
			}), jobTestLogger())
			// Only the terminal receipt and the next rejection slot are free.
			jobs.pendingBytes = limits.JobPendingResultBytes - 2*jobReceiptBytes
			start := jobStart()
			start.Name = tc.tool
			id := strings.Repeat("&", 128)
			testutil.Require(t, jobs.start(id, start), "file job rejected")
			jobs.wait()
			c := proto.NewChannel(t.Context(), nil)
			defer c.Cancel()
			jobs.attach(c)
			frame := nextJobResult(t, c).FrameSource()
			got := resultFromFrame(t, frame, proto.KindJobResult).Result
			if len(frame) > jobReceiptBytes || got.IsError != tc.result.IsError || got.Meta == nil || !got.Meta.Truncated {
				t.Fatalf("lost file outcome or exceeded reserved receipt: bytes=%d result=%+v", len(frame), got)
			}
			fields := got.Value.(map[string]any)
			if got.IsError {
				testutil.Require(t, got.Meta.Status == tc.result.Meta.Status && fields["status"] == tc.result.Meta.Status, "lost file status")
			} else {
				testutil.Require(t, fields["file_revision"] == revision && fields["truncated"] == true && fields["diff"] == nil, "lost published revision")
			}
		})
	}
}

func TestAgentPendingJobBytesRetainEarlierResultsAndTerminalSummary(t *testing.T) {
	ctx := t.Context()
	large := strings.Repeat("x", proto.MaxResultMessage-(4<<10))
	var executions atomic.Int32
	jobs := newAgentJobs(ctx, "pc", testExecutor(func(context.Context, device.ExecRequest) device.Result {
		executions.Add(1)
		return device.Result{Value: large}
	}), jobTestLogger())
	want := []string{"job_0", "job_1", "job_2", "job_3", strings.Repeat("&", 128)}
	for _, id := range want {
		jobs.runTestJob(t, id)
	}
	if active, pending := jobs.snapshot(); len(active) != 0 || !slices.Equal(pending, want) || executions.Load() != 5 {
		t.Fatalf("byte pressure evicted a result: active=%v pending=%v executions=%d", active, pending, executions.Load())
	}
	c := proto.NewChannel(ctx, nil)
	jobs.attach(c)
	total := 0
	for i, id := range want {
		frame := nextJobResult(t, c).FrameSource()
		env, payload, err := proto.Decode(frame, proto.SideAgent)
		if err != nil || env.ID != id {
			t.Fatalf("replayed result = %q, want %q: %v", env.ID, id, err)
		}
		total += len(frame)
		result := payload.(*proto.ToolResult)
		if i < len(want)-1 {
			testutil.Requiref(t, !result.Result.IsError && result.Result.Value == large, "accepted result %q did not retain its value", id)
		} else if !result.Result.IsError || result.Result.Meta == nil || result.Result.Meta.Status != "result_unavailable" || result.Stats == nil {
			t.Fatalf("byte pressure did not retain a terminal summary: kind=%s error=%t metadata=%+v", env.Type, result.Result.IsError, result.Result.Meta)
		}
	}
	if total > limits.JobPendingResultBytes {
		t.Fatalf("retained %d result bytes, limit %d", total, limits.JobPendingResultBytes)
	}
}

func nextJobResult(t *testing.T, c *proto.Channel) proto.Outbound {
	t.Helper()
	select {
	case frame := <-c.Outgoing:
		testutil.Require(t, frame.FrameSource != nil, "result did not reference a retained frame")
		return frame
	default:
		t.Fatal("expected pending result was not replayed")
		return proto.Outbound{}
	}
}

func TestAgentPendingResultFrameLimit(t *testing.T) {
	jobs := newAgentJobs(t.Context(), "pc", testExecutor(func(_ context.Context, req device.ExecRequest) device.Result {
		req.Sink("status", "offline")
		return device.Result{Value: strings.Repeat("x", proto.MaxResultMessage)}
	}), jobTestLogger())
	jobs.runTestJob(t, "job_large")
	frame := jobs.pending["job_large"].frame
	if len(frame) > proto.MaxResultMessage {
		t.Fatalf("result frame exceeds limit: %d", len(frame))
	}
	msg := resultFromFrame(t, frame, proto.KindJobResult)
	if msg.Stats == nil || msg.Stats.ExecMs < 0 || msg.Stats.DroppedProgress != 1 {
		t.Fatalf("result stats lost during truncation: %+v", msg.Stats)
	}
}

func TestAgentProgressDrainsTrailingFramesBeforeCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		executor := testExecutor(func(_ context.Context, req device.ExecRequest) device.Result {
			req.Sink("stdout", "line-1\n")
			req.Sink("stderr", "line-2\n")
			return device.Result{Value: map[string]any{"exit_code": 0}}
		})
		jobs := newAgentJobs(ctx, "pc", executor, jobTestLogger())
		c := proto.NewChannel(ctx, nil)
		jobs.attach(c)
		testutil.Require(t, jobs.start("job_drain", jobStart()), "job rejected")
		// Wait until Execute has returned and the job is waiting for the
		// queued progress, then let the simulated writer claim both frames.
		synctest.Wait()
		jobs.mu.Lock()
		job := jobs.active["job_drain"]
		jobs.mu.Unlock()
		testutil.Require(t, job != nil, "job completed before its progress was drained")
		job.progressMu.Lock()
		waiting := job.drained != nil && job.queued == 2
		job.progressMu.Unlock()
		testutil.Require(t, waiting, "job is not waiting for both trailing frames")
		var delivered []string
		for range 2 {
			item := <-c.Progress
			delivered = append(delivered, progressFromOutbound(t, item).Chunk)
			item.AfterWrite(nil)
		}
		jobs.wait()
		msg := resultFromFrame(t, jobs.pending["job_drain"].frame, proto.KindJobResult)
		if msg.Stats == nil || msg.Stats.DroppedProgress != 0 {
			t.Fatalf("expected 0 dropped progress after drain, got %+v", msg.Stats)
		}
		if len(delivered) != 2 || delivered[0] != "line-1\n" || delivered[1] != "line-2\n" {
			t.Fatalf("delivered = %v, want [line-1\\n line-2\\n]", delivered)
		}
	})
}

func TestAgentJobAuditLogsNonZeroExitCode(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	exitCode := 2
	executor := testExecutor(func(context.Context, device.ExecRequest) device.Result {
		return device.Result{
			Value: map[string]any{"exit_code": 99, "stdout": "", "stderr": "boom"},
			Meta:  &device.ResultMeta{ExitCode: &exitCode, Status: "nonzero_exit"},
		}
	})
	jobs := newAgentJobs(t.Context(), "pc", executor, logger)
	call := jobStart()
	call.Name = "run_command"
	testutil.Require(t, jobs.start("job_nz", call), "job rejected")
	jobs.wait()
	var record struct {
		Outcome  string `json:"outcome"`
		ExitCode *int   `json:"exit_code"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(logs.Bytes()), &record); err != nil {
		t.Fatalf("unmarshal audit log: %v (%s)", err, logs.String())
	}
	if record.Outcome != "nonzero_exit" || record.ExitCode == nil || *record.ExitCode != 2 {
		t.Fatalf("got outcome=%q exit_code=%v, want nonzero_exit / 2", record.Outcome, record.ExitCode)
	}
}

func TestAgentJobPassesTimeoutAndProgress(t *testing.T) {
	ctx := t.Context()
	timeouts := make(chan time.Duration, 1)
	finish := make(chan struct{})
	executor := testExecutor(func(ctx context.Context, req device.ExecRequest) device.Result {
		timeouts <- req.Timeout
		req.Sink("stdout", "live output")
		select {
		case <-finish:
			return device.Result{Value: "complete"}
		case <-ctx.Done():
			return device.Failure(ctx.Err().Error())
		}
	})
	jobs := newAgentJobs(ctx, "pc", executor, jobTestLogger())
	c := proto.NewChannel(ctx, nil)
	jobs.attach(c)
	testutil.Require(t, jobs.start("job_stream", jobStart()), "stream job rejected")
	if timeout := <-timeouts; timeout != 10*time.Second {
		t.Fatalf("timeout override = %v", timeout)
	}
	item := <-c.Progress
	if progress := progressFromOutbound(t, item); progress.Chunk != "live output" {
		t.Fatalf("live output missing: %+v", progress)
	}
	item.AfterWrite(nil)
	close(finish)
	jobs.wait()
	msg := resultFromFrame(t, jobs.pending["job_stream"].frame, proto.KindJobResult)
	testutil.Requiref(t, !msg.Result.IsError && msg.Stats != nil && msg.Stats.DroppedProgress == 0, "stream result failed: %+v", msg)
}

func jobTestToolCall() *proto.ToolCall {
	job := jobStart()
	return &proto.ToolCall{Name: job.Name, Args: job.Args, Trace: job.Trace}
}

func TestAgentSyncResultIncludesExecutionStats(t *testing.T) {
	c := callConnection(t, jobTestLogger(), testExecutor(func(context.Context, device.ExecRequest) device.Result {
		return device.Result{Value: "ok"}
	}))
	testutil.Require(t, c.startCall("sync_1", jobTestToolCall()), "sync call rejected")
	result := resultFromFrame(t, c.finishCall(nil), proto.KindToolResult)
	if result.Stats == nil || result.Stats.ExecMs < 0 {
		t.Fatalf("sync execution stats missing: %+v", result)
	}
}

func TestAgentCallLimitOmitsExecutionStats(t *testing.T) {
	c := callConnection(t, jobTestLogger(), nil)
	for range cap(c.slots) {
		c.slots <- struct{}{}
	}
	testutil.Require(t, c.startCall("sync_busy", jobTestToolCall()), "busy call rejected without a result")
	result := resultFromFrame(t, (<-c.Outgoing).Frame, proto.KindToolResult)
	if !result.Result.IsError || result.Result.Meta == nil || result.Result.Meta.Status != "busy" || result.Stats != nil {
		t.Fatalf("invalid busy result: %+v", result)
	}
}

func TestAgentPanicOmitsDetailsFromLogsAndResults(t *testing.T) {
	const secret = "/private/path and secret command"
	for _, async := range []bool{false, true} {
		t.Run(fmt.Sprintf("async_%t", async), func(t *testing.T) {
			ctx := t.Context()
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			executor := testExecutor(func(context.Context, device.ExecRequest) device.Result {
				panic(secret)
			})
			var frame []byte
			kind := proto.KindToolResult
			if async {
				jobs := newAgentJobs(ctx, "pc", executor, logger)
				jobs.runTestJob(t, "job_panic")
				frame = jobs.pending["job_panic"].frame
				kind = proto.KindJobResult
			} else {
				c := callConnection(t, logger, executor)
				testutil.Require(t, c.startCall("sync_panic", jobTestToolCall()), "call rejected")
				frame = c.finishCall(nil)
			}
			result := resultFromFrame(t, frame, kind)
			testutil.Requiref(t, result.Result.IsError && result.Result.Meta != nil && result.Result.Meta.Status == "panic", "missing panic failure: %+v", result)
			testutil.Require(t, !strings.Contains(logs.String(), secret) && !bytes.Contains(frame, []byte(secret)), "panic details leaked to logs or result")
		})
	}
}
