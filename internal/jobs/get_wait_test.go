package jobs

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// Within a synctest bubble, let the reader reach its wait before changing the job.
func beginGetWait(t *testing.T, ctx context.Context, s *Service, jobID string, cursor ProgressCursor, lines func(string) bool) <-chan submitResult {
	t.Helper()
	done := make(chan submitResult, 1)
	go func() {
		view, err := s.GetForMCP(ctx, jobID, GetOptions{Cursor: cursor, IncludeResult: true, WaitSeconds: 25}, lines)
		done <- submitResult{view, err}
	}()
	synctest.Wait()
	select {
	case got := <-done:
		t.Fatalf("poll returned before a change: %+v", got)
	default:
	}
	return done
}

func TestGetWaitVisibleProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _, ctx, _ := fixture(t)
		job := submitAndDispatch(t, s, ctx, "run_command")
		send := func(stream, chunk string) {
			s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: stream, Chunk: chunk})
		}
		send("status", "ready\n")
		first, err := s.Get(ctx, job.ID, 0, false)
		testutil.NoError(t, err)
		testutil.Require(t, first.LastOutputAt.IsZero(), "status counted as command output")
		cursor := ProgressCursor{Seq: first.LastSeq, Generation: first.StreamGeneration}
		filter := func(string) bool { return true }
		before := time.Now()
		projected, err := s.GetForMCP(ctx, job.ID, GetOptions{Cursor: cursor, WaitSeconds: 25}, filter)
		testutil.NoError(t, err)
		if projected.StreamGeneration == cursor.Generation || time.Since(before) != 0 || len(projected.Events) != 1 {
			t.Fatalf("projection change did not immediately return the retained prefix: %+v", projected)
		}
		lineCursor := ProgressCursor{Seq: projected.LastSeq, Generation: projected.StreamGeneration}
		raw := beginGetWait(t, ctx, s, job.ID, cursor, func(string) bool { return false })
		lines := beginGetWait(t, ctx, s, job.ID, lineCursor, filter)
		sendTime := time.Now()
		send("stdout", "password=")
		time.Sleep(progressCoalesceWindow)
		synctest.Wait()
		if len(raw) != 1 || len(lines) != 0 {
			t.Fatalf("partial line woke wrong readers: raw=%d lines=%d", len(raw), len(lines))
		}
		got := <-raw
		if got.err != nil || len(got.view.Events) != 1 || got.view.Events[0].Chunk != "password=" || !got.view.LastOutputAt.Equal(sendTime) {
			t.Fatalf("incremental output: %+v", got)
		}
		page, err := s.List(ctx, Filter{})
		testutil.NoError(t, err)
		testutil.Require(t, len(page.Jobs) == 1 && page.Jobs[0].LastOutputAt.Equal(got.view.LastOutputAt), "list lost output time")
		// A second reader entering with an unfinished line must also wait.
		other := beginGetWait(t, ctx, s, job.ID, lineCursor, filter)
		time.Sleep(time.Second)
		lineTime := time.Now()
		send("stdout", "value\n")
		time.Sleep(progressCoalesceWindow)
		synctest.Wait()
		for _, result := range []<-chan submitResult{lines, other} {
			testutil.Require(t, len(result) == 1, "complete line did not wake every reader")
			got := <-result
			if got.err != nil || got.view.StreamGeneration != lineCursor.Generation || len(got.view.Events) != 3 || got.view.Events[0].Seq != cursor.Seq || !got.view.LastOutputAt.Equal(lineTime) {
				t.Fatalf("missing retained prefix or output time: %+v", got)
			}
		}
		start := time.Now()
		view, err := s.GetForMCP(ctx, job.ID, GetOptions{WaitSeconds: 25}, filter)
		testutil.NoError(t, err)
		testutil.Require(t, len(view.Events) == 3 && time.Since(start) == 0, "unread lines did not return immediately")
	})
}

func TestGetWaitStatusAndCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, db, transport, ctx, _ := fixture(t)
		testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
		job := submit(t, s, ctx, "write_file").Job
		lines := func(string) bool { return true }
		pending := beginGetWait(t, ctx, s, job.ID, ProgressCursor{}, lines)
		testutil.NoError(t, s.ResolveApproval(ctx, job.OwnerUserID, job.ID, true, device.ApprovalHuman))
		synctest.Wait()
		testutil.Require(t, len(pending) == 1, "approval did not wake reader")
		approved := <-pending
		if approved.err != nil || approved.view.Job.Status != store.JobQueued {
			t.Fatalf("approved snapshot: %+v", approved)
		}
		observed := &observedJobStore{Store: db, firstGet: make(chan struct{}), releaseFirstGet: make(chan struct{})}
		s.db = observed
		queued := beginGetWait(t, ctx, s, job.ID, ProgressCursor{}, lines)
		<-observed.firstGet
		// Commit and publish the new revision before the initial query returns.
		_, err := s.dispatch(ctx, approved.view.Job)
		testutil.NoError(t, err)
		close(observed.releaseFirstGet)
		synctest.Wait()
		testutil.Require(t, len(queued) == 1, "lost transition before subscription")
		if got := <-queued; got.err != nil || got.view.Job.Status != store.JobRunning {
			t.Fatalf("running snapshot: %+v", got)
		}
		running := beginGetWait(t, ctx, s, job.ID, ProgressCursor{}, lines)
		testutil.Require(t, s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "done"}, nil), "result not committed")
		synctest.Wait()
		testutil.Require(t, len(running) == 1, "terminal status did not wake reader")
		if got := <-running; got.err != nil || got.view.Job.Status != store.JobSucceeded || !strings.Contains(string(got.view.Job.ResultJSON), "done") {
			t.Fatalf("terminal snapshot: %+v", got)
		}
	})
}

func TestGetWaitRechecksPolicyAndAuthorization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, db, _, ctx, _ := fixture(t)
		job := submitAndDispatch(t, s, ctx, "run_command")
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stderr", Chunk: "before"})
		first, err := s.Get(ctx, job.ID, 0, false)
		testutil.NoError(t, err)
		cursor := ProgressCursor{Seq: first.LastSeq}
		filter := false
		lines := func(id string) bool { return id == job.DeviceID && filter }
		poll := beginGetWait(t, ctx, s, job.ID, cursor, lines)
		filter = true
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stderr", Chunk: "after\n"})
		time.Sleep(progressCoalesceWindow)
		synctest.Wait()
		testutil.Require(t, len(poll) == 1, "progress did not wake reader")
		got := <-poll
		if got.err != nil || len(got.view.Events) != 2 || got.view.Events[0].Seq != cursor.Seq {
			t.Fatalf("updated policy did not restore full stream: %+v", got)
		}
		cursor.Seq = got.view.LastSeq
		cancelCtx, cancel := context.WithCancel(ctx)
		cancelled := beginGetWait(t, cancelCtx, s, job.ID, cursor, lines)
		cancel()
		testutil.Require(t, errors.Is((<-cancelled).err, context.Canceled), "cancelled poll returned a snapshot")
		woken := beginGetWait(t, ctx, s, job.ID, cursor, lines)
		revokeTestGrant(t, db, ctx)
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", DroppedChunks: 1})
		time.Sleep(progressCoalesceWindow)
		synctest.Wait()
		testutil.Require(t, len(woken) == 1, "progress gap did not wake reader")
		if got := <-woken; !errors.Is(got.err, ErrUnauthorized) || got.view.Job.ID != "" || len(got.view.Events) != 0 {
			t.Fatalf("revoked reader received output: %+v", got)
		}
	})
}

func TestGetWaitTimeoutReadsLatestSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, db, _, ctx, _ := fixture(t)
		job := submitAndDispatch(t, s, ctx, "run_command")
		observed := &observedJobStore{Store: db}
		s.db = observed
		start := time.Now()
		poll := beginGetWait(t, ctx, s, job.ID, ProgressCursor{}, func(string) bool { return true })
		time.Sleep(5 * time.Second)
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stderr", Chunk: "partial"})
		got := <-poll
		if got.err != nil || time.Since(start) != 25*time.Second || !got.view.LastOutputAt.Equal(start.Add(5*time.Second)) || observed.authCalls.Load() != 2 {
			t.Fatalf("timeout: elapsed=%s reads=%d result=%+v", time.Since(start), observed.authCalls.Load(), got)
		}
	})
}

func TestGetWaitAfterGapIgnoresUnusableLines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _, ctx, _ := fixture(t)
		job := submitAndDispatch(t, s, ctx, "run_command")
		lines := func(string) bool { return true }
		first := beginGetWait(t, ctx, s, job.ID, ProgressCursor{}, lines)
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", DroppedChunks: 1})
		time.Sleep(progressCoalesceWindow)
		synctest.Wait()
		testutil.Require(t, len(first) == 1, "missing gap signal")
		gap := <-first
		testutil.Require(t, gap.err == nil && gap.view.EventsTruncated, "missing progress gap")
		next := beginGetWait(t, ctx, s, job.ID, ProgressCursor{Seq: gap.view.LastSeq}, lines)
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "untrusted\n"})
		synctest.Wait()
		testutil.Require(t, len(next) == 0, "a line with missing context woke the reader")
		_, err := s.Cancel(ctx, job.ID)
		testutil.NoError(t, err)
		synctest.Wait()
		testutil.Require(t, len(next) == 1 && (<-next).view.Job.Status == store.JobCancelled, "terminal transition did not wake the reader")
	})
}

func TestGetWaitCoalescesCompletionAfterTrailingProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, transport, ctx, _ := fixture(t)
		job := submitAndDispatch(t, s, ctx, "run_command")
		poll := beginGetWait(t, ctx, s, job.ID, ProgressCursor{}, func(string) bool { return false })
		start := time.Now()
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "{\"ok\":true}\n"})
		synctest.Wait()
		testutil.Require(t, len(poll) == 0, "poll returned before coalesce window or terminal result")
		time.Sleep(2 * time.Millisecond)
		testutil.Require(t, s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: map[string]any{"exit_code": 0}}, nil), "result not committed")
		synctest.Wait()
		testutil.Require(t, len(poll) == 1, "terminal commit did not end coalesce wait immediately")
		got := <-poll
		if got.err != nil || got.view.Job.Status != store.JobSucceeded || time.Since(start) != 2*time.Millisecond ||
			len(got.view.Events) != 1 || got.view.Events[0].Chunk != "{\"ok\":true}\n" || !strings.Contains(string(got.view.Job.ResultJSON), `"exit_code":0`) {
			t.Fatalf("coalesced terminal poll: elapsed=%s result=%+v", time.Since(start), got)
		}
	})

	synctest.Test(t, func(t *testing.T) {
		s, _, _, ctx, _ := fixture(t)
		job := submitAndDispatch(t, s, ctx, "run_command")
		done := make(chan submitResult, 1)
		start := time.Now()
		go func() {
			view, err := s.GetForMCP(ctx, job.ID, GetOptions{WaitSeconds: 1}, func(string) bool { return false })
			done <- submitResult{view, err}
		}()
		synctest.Wait()
		time.Sleep(time.Second - 10*time.Millisecond)
		s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "late\n"})
		got := <-done
		if got.err != nil || time.Since(start) != time.Second || got.view.Job.Status != store.JobRunning || len(got.view.Events) != 1 {
			t.Fatalf("coalesce exceeded wait_seconds deadline: elapsed=%s result=%+v", time.Since(start), got)
		}
	})
}
