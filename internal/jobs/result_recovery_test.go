package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestResultWriteUncertainCommitObservesOnlyConfirmedCandidate(t *testing.T) {
	for _, name := range []string{"confirmed", "confirmation_read_fails", "rolled_back"} {
		t.Run(name, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			job := submitAndDispatch(t, s, ctx, "read_file")
			observer := &recordingJobObserver{}
			s.cfg.Observer = observer
			var failures, attempts int
			readFails := name == "confirmation_read_fails"
			s.cfg.OnResultPersistError = func() { failures++ }
			s.db = &hookStore{jobStore: db,
				getJob: func(ctx context.Context, id string, includeResult bool) (store.Job, error) {
					if readFails {
						readFails = false
						return store.Job{}, errors.New("injected confirmation read failure")
					}
					return db.GetJob(ctx, id, includeResult)
				},
				completeJob: func(ctx context.Context, id string, completion store.JobCompletion) (store.Job, bool, error) {
					attempts++
					if attempts == 1 && name == "rolled_back" {
						candidate, err := db.GetJob(ctx, id, false)
						if err != nil {
							return store.Job{}, false, err
						}
						finishedAt := time.Now().UTC()
						candidate.Status, candidate.Revision, candidate.FinishedAt = store.JobSucceeded, candidate.Revision+1, &finishedAt
						return candidate, false, errors.New("injected rollback after candidate")
					}
					committed, changed, err := db.CompleteJob(ctx, id, completion)
					if attempts == 1 && err == nil && changed {
						return committed, false, errors.New("injected loss of commit reply")
					}
					return committed, changed, err
				},
			}
			result := device.Result{Value: "done"}
			first := s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, result, nil)
			testutil.Requiref(t, first == (name == "confirmed"), "first acknowledgement = %v", first)
			if !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, result, nil) {
				t.Fatal("committed result replay was not acknowledged")
			}
			wantObservations := 1
			if name == "confirmation_read_fails" {
				wantObservations = 0
			}
			if failures != 1 || len(observer.jobs) != wantObservations || attempts != 2 {
				t.Fatalf("write failures=%d observations=%+v attempts=%d", failures, observer.jobs, attempts)
			}
		})
	}
}

func TestReconnectPublishesCommittedJobResultAfterUncertainReply(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	ctx := testGrant(t, db, "remote-recovery")
	const deviceID = "pc"
	token, err := db.CreateDeviceOwned(ctx, deviceID, "result recovery", device.CallInfoFrom(ctx).OwnerUserID)
	testutil.NoError(t, err)
	cp, logger := flowControlPlane(t, db)
	events := make(chan JobEvent, 16)
	s := NewService(db, cp.JobBridge(), Config{Logger: logger, OnJobEvent: func(event JobEvent) { events <- event }})
	var attempts atomic.Int32
	var failConfirmation atomic.Bool
	s.db = &hookStore{jobStore: db,
		completeJob: func(writeCtx context.Context, id string, completion store.JobCompletion) (store.Job, bool, error) {
			job, changed, err := db.CompleteJob(writeCtx, id, completion)
			if attempts.Add(1) == 1 && err == nil && changed {
				failConfirmation.Store(true)
				return job, false, errors.New("injected loss of commit reply")
			}
			return job, changed, err
		},
		getJob: func(ctx context.Context, id string, result bool) (store.Job, error) {
			if failConfirmation.Swap(false) {
				return store.Job{}, errors.New("injected confirmation read failure")
			}
			return db.GetJob(ctx, id, result)
		},
	}
	cp.JobBridge().SetJobHandler(s)
	t.Cleanup(func() { cp.JobBridge().SetJobHandler(nil) })
	testutil.NoError(t, s.Start(t.Context()))
	defer s.Close()

	conn := registerFlowAgent(t, cp, deviceID, token, proto.JobInventory{})
	target := resolveFlowTarget(t, ctx, cp, deviceID)
	args := json.RawMessage(`{"path":"fixture"}`)
	view, err := s.Submit(ctx, target, "read_file", args, 30, 0)
	testutil.NoError(t, err)
	id := view.Job.ID
	readFlowFrame(t, conn, proto.KindJobStart, id)
	waitForRecoveryJobEvent(t, events, id, store.JobRunning)
	writeFlowFrame(t, conn, proto.KindJobResult, id, proto.ToolResult{
		Result: device.Result{Value: map[string]string{"content": "persisted output"}},
	})
	readCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	_, _, err = conn.Read(readCtx)
	cancel()
	testutil.Requiref(t, websocket.CloseStatus(err) != -1, "expected disconnect after uncertain commit, got %v", err)
	view, err = s.Get(ctx, id, 0, true)
	if err != nil || view.Job.Status != store.JobSucceeded || !strings.Contains(string(view.Job.ResultJSON), `"content":"persisted output"`) {
		t.Fatalf("result was not committed before reconnect: %s, %v", view.Job.Status, err)
	}
	pending := proto.JobInventory{PendingResult: []string{id}}
	reconnected := registerFlowAgent(t, cp, deviceID, token, pending)
	readFlowFrame(t, reconnected, proto.KindJobResultAck, id)
	waitForRecoveryJobEvent(t, events, id, store.JobSucceeded)
	repeated := registerFlowAgent(t, cp, deviceID, token, pending)
	readFlowFrame(t, repeated, proto.KindJobResultAck, id)

	// A later status event is ordered after any events caused by the repeated ACK.
	target = resolveFlowTarget(t, ctx, cp, deviceID)
	next, err := s.Submit(ctx, target, "read_file", args, 30, 0)
	testutil.NoError(t, err)
	select {
	case event := <-events:
		if event.JobID != next.Job.ID || event.Status != store.JobQueued || attempts.Load() != 1 {
			t.Fatalf("reconnect repeated the terminal notification or result write: event=%+v attempts=%d", event, attempts.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("next queued status did not publish")
	}
}

func TestPendingResultUsesOriginalOrphanDeadline(t *testing.T) {
	for _, order := range []string{"result_first", "scan_first", "never_replayed", "still_running"} {
		t.Run(order, func(t *testing.T) {
			db := openFlowStore(t)
			seedJobStore(t, db)
			s, transport, ctx := fixtureWithDB(t, db)
			defer s.Close()
			job := submitAndDispatch(t, s, ctx, "read_file")
			s.JobDisconnected(ctx, job.DeviceID, job.OwnerUserID, 1)
			orphan, err := db.GetJob(ctx, job.ID, false)
			testutil.Requiref(t, err == nil && orphan.OrphanedAt != nil && orphan.StartedAt != nil, "orphan: %+v, %v", orphan, err)
			info := device.Info{ID: job.DeviceID, OwnerUserID: job.OwnerUserID}
			active, pending := []string(nil), []string{job.ID}
			if order == "still_running" {
				active, pending = pending, nil
			}
			for conn := uint64(2); conn <= 3; conn++ {
				cancel, ack, err := s.JobConnected(ctx, job.DeviceID, transport.hash, conn, info, active, pending)
				testutil.Requiref(t, err == nil && len(cancel)+len(ack) == 0, "reconnect cancel=%v ack=%v error=%v", cancel, ack, err)
				if conn == 2 {
					s.JobDisconnected(ctx, job.DeviceID, job.OwnerUserID, conn)
				}
			}
			scan := func(now time.Time) {
				t.Helper()
				row, err := db.GetJob(ctx, job.ID, false)
				testutil.NoError(t, err)
				if row.Status == store.JobOrphaned && (row.OrphanedAt == nil || !orphan.OrphanedAt.Equal(*row.OrphanedAt)) {
					t.Fatal("reconnection extended the result deadline")
				}
				testutil.NoError(t, s.scanJob(ctx, row, device.PolicyDecision{Mode: device.ModeAllow}, now))
			}
			late := orphan.StartedAt.Add(70 * time.Second)
			if order != "result_first" {
				scan(late)
			}
			wantStatus, wantCode := store.JobSucceeded, ""
			switch order {
			case "still_running":
				wantStatus, wantCode = store.JobFailed, "execution_timeout"
			case "never_replayed":
				scan(orphan.OrphanedAt.Add(s.cfg.OrphanGrace + time.Second))
				wantStatus, wantCode = store.JobFailed, "agent_disconnected"
			default:
				for _, output := range []string{"original output", "duplicate"} {
					if !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 3, job.ID, device.Result{Value: output}, nil) {
						t.Fatal("missing result acknowledgement")
					}
				}
				scan(late)
				if frames := transport.snapshot(); len(frames) != 1 || frames[0] != "start:"+job.ID {
					t.Fatalf("unexpected start or cancellation during replay: %v", frames)
				}
			}
			got, err := db.GetJob(ctx, job.ID, true)
			if err != nil || got.Status != wantStatus || got.ErrorCode != wantCode ||
				wantStatus == store.JobSucceeded && !strings.Contains(string(got.ResultJSON), "original output") {
				t.Fatalf("status=%s code=%s result=%s error=%v", got.Status, got.ErrorCode, got.ResultJSON, err)
			}
		})
	}
}

func TestReconnectSettlesJobsFromAvailableEvidence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		resultCode string
		wantCode   string
	}{
		{name: "pending_summary", resultCode: "result_unavailable", wantCode: "result_unavailable"},
		{name: "pending_rejection", resultCode: "busy", wantCode: "busy"},
		{name: "missing_inventory", wantCode: "execution_outcome_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := openFlowStore(t)
			seedJobStore(t, db)
			s, transport, ctx := fixtureWithDB(t, db)
			events := make(chan JobEvent, 16)
			s.cfg.OnJobEvent = func(event JobEvent) { events <- event }
			s.cfg.ScanInterval = time.Hour
			testutil.NoError(t, s.Start(t.Context()))
			defer s.Close()
			job := submit(t, s, ctx, "read_file").Job
			waitForRecoveryJobEvent(t, events, job.ID, store.JobRunning)
			s.JobDisconnected(ctx, job.DeviceID, job.OwnerUserID, 1)
			waitForRecoveryJobEvent(t, events, job.ID, store.JobOrphaned)

			var pending []string
			if tc.resultCode != "" {
				pending = []string{job.ID}
			}
			info := device.Info{ID: job.DeviceID, OwnerUserID: job.OwnerUserID}
			cancel, ack, err := s.JobConnected(ctx, job.DeviceID, transport.hash, 2, info, nil, pending)
			testutil.Requiref(t, err == nil && len(cancel) == 0 && len(ack) == 0, "reconnect cancel=%v ack=%v error=%v", cancel, ack, err)
			if tc.resultCode != "" {
				result := device.StatusFailure(tc.resultCode, "result recovery fixture")
				testutil.Require(t, s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 2, job.ID, result, nil), "Agent result should have been committed")
			}
			waitForRecoveryJobEvent(t, events, job.ID, store.JobFailed)
			view, err := s.Get(ctx, job.ID, 0, true)
			if err != nil || view.Job.Status != store.JobFailed || view.Job.ErrorCode != tc.wantCode ||
				(len(view.Job.ResultJSON) != 0) != (tc.resultCode != "") {
				t.Fatalf("reconciled job status=%s errorCode=%s resultBytes=%d error=%v, want %s",
					view.Job.Status, view.Job.ErrorCode, len(view.Job.ResultJSON), err, tc.wantCode)
			}
			next := submit(t, s, ctx, "read_file").Job
			waitForRecoveryJobEvent(t, events, next.ID, store.JobRunning)
			frames := transport.snapshot()
			testutil.Requiref(t, len(frames) == 2 && frames[0] == "start:"+job.ID && frames[1] == "start:"+next.ID, "reconnect redispatched original job: %v", frames)
		})
	}
}

func waitForRecoveryJobEvent(t *testing.T, events <-chan JobEvent, id string, status store.JobStatus) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case event := <-events:
			if event.JobID == id && event.Status == status {
				return
			}
		case <-timer.C:
			t.Fatalf("job %q did not notify status %s", id, status)
		}
	}
}
