package jobs

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestJobHooksCoalesceProgressAndOrderTerminal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		events := make(chan JobEvent, 8)
		s := &Service{ctx: ctx, cfg: Config{OnJobEvent: func(event JobEvent) { events <- event }}}
		s.startJobHooks()
		defer func() {
			cancel()
			s.wg.Wait()
		}()
		job := store.Job{ID: "job", DeviceID: "pc", OwnerUserID: "owner", Status: store.JobQueued}
		wantEvent := func(status store.JobStatus, seq int64) {
			t.Helper()
			synctest.Wait()
			select {
			case got := <-events:
				want := JobEvent{JobID: job.ID, OwnerUserID: job.OwnerUserID, Status: status, LastSeq: seq,
					ProgressOnly: status == store.JobRunning && seq != 0}
				testutil.Requiref(t, got == want, "event = %+v, want %+v", got, want)
			default:
				t.Fatalf("missing %s event", status)
			}
		}
		noEvent := func() {
			t.Helper()
			synctest.Wait()
			select {
			case got := <-events:
				t.Fatalf("unexpected event: %+v", got)
			default:
			}
		}

		s.publishJob(job)
		wantEvent(store.JobQueued, 0)
		job.Status = store.JobRunning
		job.Revision++
		s.streams.activate(job.ID, job.DeviceID, job.OwnerUserID, false)
		s.publishJob(job)
		wantEvent(store.JobRunning, 0)

		s.streams.append(job.ID, job.DeviceID, job.OwnerUserID, "stdout", "first", false)
		s.streams.append(job.ID, job.DeviceID, job.OwnerUserID, "stderr", "second", false)
		last := s.streams.read(job.ID, 0).LastSeq
		time.Sleep(progressInterval - time.Nanosecond)
		noEvent()
		time.Sleep(time.Nanosecond)
		wantEvent(store.JobRunning, last)
		noEvent()

		// A gap in the final interval still appears in the terminal cursor.
		s.streams.append(job.ID, job.DeviceID, job.OwnerUserID, "stdout", "", true)
		final := s.streams.read(job.ID, last)
		if !final.EventsTruncated || final.LastSeq <= last {
			t.Fatalf("gap: truncated=%t final=%d previous=%d", final.EventsTruncated, final.LastSeq, last)
		}
		stale := job
		job.Status = store.JobSucceeded
		job.Revision++
		s.publishJob(job)
		wantEvent(store.JobSucceeded, final.LastSeq)
		s.publishJob(stale)
		s.streams.append(job.ID, job.DeviceID, job.OwnerUserID, "stdout", "late", false)
		time.Sleep(progressInterval)
		noEvent()
	})
}

func TestJobHooksActiveCountsRejectStaleScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		counts := make(chan ActiveJobCounts, 8)
		s := &Service{ctx: ctx, cfg: Config{OnActiveJobs: func(snapshot ActiveJobCounts) { counts <- snapshot }}}
		rows := []store.JobWithPolicy{
			{Job: store.Job{ID: "pending", Status: store.JobPendingApproval}},
			{Job: store.Job{ID: "queued", Status: store.JobQueued}},
			{Job: store.Job{ID: "running", Status: store.JobRunning, Revision: 1}},
			{Job: store.Job{ID: "orphaned", Status: store.JobOrphaned}},
		}
		s.refreshActiveJobs(s.activeSnapshotVersion(), rows)
		s.startJobHooks()
		defer func() {
			cancel()
			s.wg.Wait()
		}()
		wantCounts := func(want ActiveJobCounts) {
			t.Helper()
			synctest.Wait()
			testutil.Require(t, len(counts) != 0, "missing active count snapshot")
			for len(counts) > 1 {
				<-counts
			}
			if got := <-counts; got != want {
				t.Fatalf("active counts = %+v, want %+v", got, want)
			}
		}
		wantCounts(ActiveJobCounts{PendingApproval: 1, Queued: 1, Running: 1, Orphaned: 1})

		version := s.activeSnapshotVersion()
		late := rows[2].Job
		late.Status = store.JobQueued
		late.Revision--
		s.publishJob(late)
		if got := s.activeSnapshotVersion(); got != version {
			t.Fatalf("late publication changed active snapshot version to %d, want %d", got, version)
		}

		finished := rows[2].Job
		finished.Status = store.JobSucceeded
		finished.Revision++
		s.publishJob(finished)
		s.refreshActiveJobs(version, rows)
		wantCounts(ActiveJobCounts{PendingApproval: 1, Queued: 1, Orphaned: 1})

		s.refreshActiveJobs(s.activeSnapshotVersion(), rows[:1])
		wantCounts(ActiveJobCounts{PendingApproval: 1})
	})
}

func TestJobHooksFollowCommittedServiceTransitions(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	events := make(chan JobEvent, 16)
	counts := make(chan ActiveJobCounts, 16)
	s.cfg.OnJobEvent = func(event JobEvent) { events <- event }
	s.cfg.OnActiveJobs = func(snapshot ActiveJobCounts) { counts <- snapshot }
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	testutil.NoError(t, s.Start(t.Context()))
	t.Cleanup(func() { _ = s.Close() })
	job := submit(t, s, ctx, "write_file").Job
	waitCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	waitEvent := func(status store.JobStatus, progress bool) JobEvent {
		t.Helper()
		for {
			select {
			case got := <-events:
				testutil.Requiref(t, got.JobID == job.ID && got.OwnerUserID == job.OwnerUserID, "event routed for another job or owner: %+v", got)
				if got.Status == status && (got.LastSeq > 0) == progress {
					return got
				}
			case <-waitCtx.Done():
				t.Fatalf("missing %s event (has progress=%t)", status, progress)
			}
		}
	}
	waitCounts := func(want ActiveJobCounts) {
		t.Helper()
		for {
			select {
			case got := <-counts:
				if got == want {
					return
				}
			case <-waitCtx.Done():
				t.Fatalf("missing active counts %+v", want)
			}
		}
	}

	waitEvent(store.JobPendingApproval, false)
	waitCounts(ActiveJobCounts{PendingApproval: 1, PendingHuman: 1})
	testutil.NoError(t, s.ResolveApproval(ctx, job.OwnerUserID, job.ID, true, device.ApprovalHuman))
	waitEvent(store.JobRunning, false)
	waitCounts(ActiveJobCounts{Running: 1})
	s.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "some output"})
	progress := waitEvent(store.JobRunning, true)
	if !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "done"}, nil) {
		t.Fatal("result was not committed")
	}
	finished := waitEvent(store.JobSucceeded, true)
	if finished.LastSeq != progress.LastSeq {
		t.Fatalf("terminal seq = %d, want %d", finished.LastSeq, progress.LastSeq)
	}
	waitCounts(ActiveJobCounts{})
	raw, err := json.Marshal(finished)
	testutil.NoError(t, err)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || len(fields) != 3 || fields["jobId"] == nil || fields["status"] == nil || fields["lastSeq"] == nil {
		t.Fatalf("unexpected event payload %s: %v", raw, err)
	}
}
