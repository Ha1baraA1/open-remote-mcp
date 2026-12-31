package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestScanContinuesAfterIndividualFailure(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	s.cfg.QueuedTimeout = time.Nanosecond
	first := submit(t, s, ctx, "read_file")
	second := submit(t, s, ctx, "read_file")
	s.db = &hookStore{jobStore: db, terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
		if id == first.Job.ID {
			return store.Job{}, false, errors.New("injected transition failure")
		}
		return db.TerminateJob(ctx, id, change)
	}}
	testutil.Require(t, s.scan(ctx) != nil, "scan did not report the failed transition")
	view, err := s.AdminGet(ctx, second.Job.ID, 0, false)
	if err != nil || view.Job.Status != store.JobFailed || view.Job.ErrorCode != "dispatch_timeout" {
		t.Fatalf("later job was not processed: %+v, %v", view.Job, err)
	}
}

func TestScanLogsJobContextWithoutSensitiveErrors(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	s.cfg.QueuedTimeout = time.Nanosecond
	job := submit(t, s, ctx, "read_file")
	secret := "token-secret-password-argument"
	var logs bytes.Buffer
	s.cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	s.db = &hookStore{jobStore: db, terminateJob: func(context.Context, string, store.JobTermination) (store.Job, bool, error) {
		return store.Job{}, false, fmt.Errorf("dsn=%s: %w", secret, store.ErrConflict)
	}}
	if err := s.scan(ctx); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("failure was not returned: %v", err)
	}
	output := logs.String()
	if !strings.Contains(output, job.Job.ID) || !strings.Contains(output, "device_id=pc") || !strings.Contains(output, "error=state_conflict") || strings.Contains(output, secret) {
		t.Fatalf("job failure log lacked context or exposed data: %s", output)
	}
}

func TestScanRechecksStaleDeniedPolicy(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	job := submit(t, s, ctx, "read_file")
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "deny"}))
	s.db = &hookStore{jobStore: db, activeJobsWithPolicies: func(ctx context.Context) ([]store.JobWithPolicy, error) {
		rows, err := db.ActiveJobsWithPolicies(ctx)
		if err == nil {
			err = db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "allow"})
		}
		return rows, err
	}}
	testutil.NoError(t, s.scan(ctx))
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + job.Job.ID}) {
		t.Fatalf("stale denial cancelled a now-authorized job: %v", got)
	}
}

func TestDispatchContinuesAndReportsIndividualFailure(t *testing.T) {
	s, _, transport, ctx, _ := fixture(t)
	failure := errors.New("injected dispatch failure")
	var calls atomic.Int32
	s.transport = &hookTransport{Transport: transport, startJob: func(ctx context.Context, target device.ResolvedTarget, tool string, max int, prepare func(context.Context) (hub.JobStart, error), failed func(context.Context, hub.JobStartFailure) error) error {
		if calls.Add(1) == 1 {
			return failure
		}
		return transport.StartJob(ctx, target, tool, max, prepare, failed)
	}}
	_ = submit(t, s, ctx, "read_file")
	second := submit(t, s, ctx, "read_file")
	if err := s.dispatchQueued(ctx); !errors.Is(err, failure) {
		t.Fatalf("dispatch failure not reported: %v", err)
	}
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + second.Job.ID}) {
		t.Fatalf("later job was not dispatched: %v", got)
	}
}

func TestDispatchUnsentBackpressurePreservesQueueAndFIFO(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	first := submit(t, s, ctx, "read_file")
	second := submit(t, s, ctx, "read_file")
	select {
	case <-s.wake:
	default:
	}
	var calls int
	s.transport = &hookTransport{Transport: transport, startJob: func(ctx context.Context, target device.ResolvedTarget, tool string, max int, prepare func(context.Context) (hub.JobStart, error), failed func(context.Context, hub.JobStartFailure) error) error {
		calls++
		if calls > 1 {
			return transport.StartJob(ctx, target, tool, max, prepare, failed)
		}
		start, err := prepare(ctx)
		if err != nil {
			return err
		}
		if start.ID != first.Job.ID {
			t.Fatalf("first dispatch was %s", start.ID)
		}
		if err := failed(ctx, hub.JobStartRetryUnsent); err != nil {
			return errors.Join(hub.ErrJobCompensation, err)
		}
		return hub.ErrJobBusy
	}}
	testutil.NoError(t, s.dispatchQueued(ctx))
	testutil.Requiref(t, calls == 1, "later queued job bypassed backpressure: %d attempts", calls)
	current, err := db.GetJob(ctx, first.Job.ID, false)
	if err != nil || current.Status != store.JobQueued || current.StartedAt != nil || current.QueuedAt == nil || first.Job.QueuedAt == nil || current.QueuedExpiresAt == nil || first.Job.QueuedExpiresAt == nil ||
		current.Revision != first.Job.Revision+2 || !current.QueuedAt.Equal(*first.Job.QueuedAt) || !current.QueuedExpiresAt.Equal(*first.Job.QueuedExpiresAt) {
		t.Fatalf("unsent job was not restored with its original queue deadline: %+v, %v", current, err)
	}
	s.JobProgress("pc", first.Job.OwnerUserID, 1, first.Job.ID, proto.JobProgress{Stream: "stdout", Chunk: "unexpected"})
	if view := s.streams.read(first.Job.ID, 0); len(view.Events) != 0 || view.EventsTruncated {
		t.Fatalf("unsent queued job accepted progress or gained a gap: %v, truncated=%v", view.Events, view.EventsTruncated)
	}
	select {
	case <-s.wake:
		t.Fatal("backpressure scheduled an immediate retry")
	default:
	}
	testutil.NoError(t, s.dispatchQueued(ctx))
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + first.Job.ID}) {
		t.Fatalf("retry did not respect FIFO: %v", got)
	}
	current, err = db.GetJob(ctx, second.Job.ID, false)
	testutil.Requiref(t, err == nil && current.Status == store.JobQueued, "second job should remain queued: %+v, %v", current, err)
}

func TestDispatchBusyBeforeClaimPreservesFIFO(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	first := submit(t, s, ctx, "read_file").Job
	second := submit(t, s, ctx, "read_file").Job
	var attempts int
	s.transport = &hookTransport{Transport: transport, startJob: func(context.Context, device.ResolvedTarget, string, int, func(context.Context) (hub.JobStart, error), func(context.Context, hub.JobStartFailure) error) error {
		attempts++
		return hub.ErrJobBusy
	}}
	if err := s.dispatchQueued(ctx); err != nil || attempts != 1 {
		t.Fatalf("pre-claim backpressure: attempts=%d err=%v", attempts, err)
	}
	for _, job := range []store.Job{first, second} {
		current, err := db.GetJob(ctx, job.ID, false)
		if err != nil || current.Status != store.JobQueued || current.Revision != job.Revision {
			t.Fatalf("pre-claim backpressure changed job: %+v, %v", current, err)
		}
	}
}

// failedStart exercises the same prepare/compensate boundary as the transport.
type failedStart struct {
	Transport
	failure  hub.JobStartFailure
	cause    error
	attempts int
	check    func(device.ApprovalSource, hub.JobStart)
}

func (t *failedStart) StartJob(ctx context.Context, target device.ResolvedTarget, _ string, _ int, prepare func(context.Context) (hub.JobStart, error), failed func(context.Context, hub.JobStartFailure) error) error {
	t.attempts++
	start, err := prepare(ctx)
	if err != nil {
		return err
	}
	if t.check != nil {
		t.check(target.ApprovalSource, start)
	}
	if err := failed(ctx, t.failure); err != nil {
		return errors.Join(hub.ErrJobCompensation, err)
	}
	return t.cause
}

func TestDispatchRetryUnsentErrorPreservesFIFO(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	first := submit(t, s, ctx, "read_file")
	second := submit(t, s, ctx, "read_file")
	failure := errors.New("injected pre-enqueue failure")
	interrupted := &failedStart{Transport: transport, failure: hub.JobStartRetryUnsent, cause: failure}
	s.transport = interrupted
	if err := s.dispatchQueued(ctx); !errors.Is(err, failure) || interrupted.attempts != 1 {
		t.Fatalf("unsent dispatch error: calls=%d err=%v", interrupted.attempts, err)
	}
	for _, job := range []store.Job{first.Job, second.Job} {
		current, err := db.GetJob(ctx, job.ID, false)
		testutil.Requiref(t, err == nil && current.Status == store.JobQueued && current.StartedAt == nil, "job bypassed failed dispatch: %+v err=%v", current, err)
	}
	s.transport = transport
	testutil.NoError(t, s.dispatchQueued(ctx))
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + first.Job.ID}) {
		t.Fatalf("retry did not preserve FIFO: %v", got)
	}
}

func TestDispatchAmbiguousSendAndCompensationFailure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failure      hub.JobStartFailure
		failRequeue  bool
		wantReported bool
	}{
		{name: "possibly enqueued", failure: hub.JobStartDeliveryUnknown},
		{name: "requeue failure", failure: hub.JobStartRetryUnsent, failRequeue: true, wantReported: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			failure := errors.New("injected requeue failure")
			if tc.failRequeue {
				s.db = &hookStore{jobStore: db, requeueUnsentJob: func(context.Context, string, int64, string) (store.Job, bool, error) {
					return store.Job{}, false, failure
				}}
			}
			job := submit(t, s, ctx, "read_file")
			s.transport = &failedStart{Transport: transport, failure: tc.failure, cause: hub.ErrJobSendFailed}
			stop, err := s.dispatch(ctx, job.Job)
			if tc.wantReported {
				testutil.Requiref(t, stop && errors.Is(err, failure), "compensation error was swallowed: stop=%v err=%v", stop, err)
			} else if stop || err != nil {
				t.Fatalf("ambiguous send: stop=%v err=%v", stop, err)
			}
			current, getErr := db.GetJob(ctx, job.Job.ID, false)
			truncated := s.streams.read(job.Job.ID, 0).EventsTruncated
			wantStatus, wantCode := store.JobOrphaned, ""
			if tc.failRequeue {
				wantStatus, wantCode = store.JobFailed, "dispatch_failed"
			}
			if getErr != nil || current.Status != wantStatus || current.ErrorCode != wantCode || truncated == tc.failRequeue {
				t.Fatalf("incorrect compensation: %+v, truncated=%v, err=%v", current, truncated, getErr)
			}
		})
	}
}

type recordingJobObserver struct{ jobs []JobObservation }

func (o *recordingJobObserver) ObserveJob(job JobObservation) { o.jobs = append(o.jobs, job) }

func TestDispatchUsesCommittedDenialFromStartJob(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{job.ToolName: "deny"}))
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	var starts int
	s.db = &hookStore{jobStore: db,
		startJob: func(ctx context.Context, id, deviceID string, max int) (store.Job, error) {
			starts++
			return db.StartJob(ctx, id, deviceID, max)
		},
		evaluateToolCall: func(ctx context.Context, target device.ResolvedTarget, tool string, call device.CallInfo) (device.PolicyDecision, error) {
			t.Error("dispatcher read policy separately from StartJob")
			return db.EvaluateToolCall(ctx, target, tool, call)
		},
		getJob: func(ctx context.Context, id string, includeResult bool) (store.Job, error) {
			t.Error("dispatcher reread committed denial")
			return db.GetJob(ctx, id, includeResult)
		},
		terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
			t.Error("dispatcher tried to terminate a job already denied by StartJob")
			return db.TerminateJob(ctx, id, change)
		},
	}
	if stop, err := s.dispatch(ctx, job); stop || err != nil || starts != 1 {
		t.Fatalf("denied dispatch: stop=%v err=%v starts=%d", stop, err, starts)
	}
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobDenied || current.ErrorCode != "policy_changed" || current.Revision != job.Revision+1 || current.FinishedAt == nil {
		t.Fatalf("denial was not committed: %+v, %v", current, err)
	}
	if len(observer.jobs) != 1 || observer.jobs[0].JobID != job.ID || observer.jobs[0].OwnerUserID != job.OwnerUserID || observer.jobs[0].Status != string(store.JobDenied) {
		t.Fatalf("denial was not observed exactly once: %+v", observer.jobs)
	}
	if len(transport.snapshot()) != 0 {
		t.Fatalf("denied job executed: frames=%v", transport.snapshot())
	}
}

func TestDispatchUnsentDenialAndInvalidFrameFinishClaimedRevision(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failure  hub.JobStartFailure
		dispatch error
		status   store.JobStatus
		code     string
		approved bool
	}{
		{name: "credential changed", failure: hub.JobStartDeniedUnsent, dispatch: hub.ErrJobCredentialChanged, status: store.JobDenied, code: "policy_changed"},
		{name: "tool denied after approval", failure: hub.JobStartDeniedUnsent, dispatch: hub.ErrJobToolDenied, status: store.JobDenied, code: "policy_changed", approved: true},
		{name: "capability contract changed", failure: hub.JobStartApprovalChangedUnsent, dispatch: hub.ErrJobApprovalChanged, status: store.JobDenied, code: device.ApprovalContextChanged},
		{name: "capability contract changed after approval", failure: hub.JobStartApprovalChangedUnsent, dispatch: hub.ErrJobApprovalChanged, status: store.JobDenied, code: device.ApprovalContextChanged, approved: true},
		{name: "invalid frame", failure: hub.JobStartInvalidUnsent, dispatch: errors.New("invalid job dispatch frame"), status: store.JobFailed, code: "dispatch_invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			s.cfg.MaxActive = 1
			observer := &recordingJobObserver{}
			s.cfg.Observer = observer
			if tc.approved {
				testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "ask"}))
			}
			job := submit(t, s, ctx, "read_file").Job
			if tc.approved {
				testutil.NoError(t, s.ResolveApproval(ctx, job.OwnerUserID, job.ID, true, device.ApprovalHuman))
				var err error
				job, err = db.GetJob(ctx, job.ID, false)
				testutil.NoError(t, err)
			}
			s.transport = &failedStart{Transport: transport, failure: tc.failure, cause: tc.dispatch, check: func(source device.ApprovalSource, start hub.JobStart) {
				if (source == device.ApprovalHuman) != tc.approved || start.ApprovalSource != source {
					t.Errorf("approval sources = %v and %v, want human=%v", source, start.ApprovalSource, tc.approved)
				}
			}}
			stop, err := s.dispatch(ctx, job)
			if stop || (tc.status == store.JobDenied && err != nil) || (tc.status == store.JobFailed && !errors.Is(err, tc.dispatch)) {
				t.Fatalf("dispatch: stop=%v err=%v", stop, err)
			}
			current, err := db.GetJob(ctx, job.ID, false)
			if err != nil || current.Status != tc.status || current.ErrorCode != tc.code || current.Revision != job.Revision+2 || current.FinishedAt == nil || current.StartedAt != nil || current.OrphanedAt != nil || (current.ApprovedAt != nil) != tc.approved {
				t.Fatalf("terminal job: %+v err=%v", current, err)
			}
			if len(observer.jobs) != 1 || observer.jobs[0].Status != string(tc.status) || observer.jobs[0].ErrorCode != tc.code || observer.jobs[0].StartedAt != nil || (observer.jobs[0].ApprovedAt != nil) != tc.approved || observer.jobs[0].ApprovalSource != current.ApprovalSource {
				t.Fatalf("completion observations: %+v", observer.jobs)
			}
			s.JobProgress("pc", job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "unexpected"})
			if view := s.streams.read(job.ID, 0); len(view.Events) != 0 || view.EventsTruncated {
				t.Fatalf("unsent job accepted progress or gained a gap: %v truncated=%v", view.Events, view.EventsTruncated)
			}
			s.streams.mu.Lock()
			buffer := s.streams.items[job.ID]
			finished := buffer != nil && !buffer.active && !buffer.finishedAt.IsZero()
			s.streams.mu.Unlock()
			testutil.Require(t, finished, "unsent terminal stream was not finished")
			if tc.approved {
				testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "allow"}))
			}
			_ = submit(t, s, ctx, "read_file")
		})
	}
}

func TestDisconnectAfterUnsentRetryDoesNotOrphanJob(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	job := submit(t, s, ctx, "read_file").Job
	s.transport = &failedStart{Transport: transport, failure: hub.JobStartRetryUnsent, cause: hub.ErrJobSendFailed}
	if _, err := s.dispatch(ctx, job); err != nil {
		t.Fatal(err)
	}
	s.JobDisconnected(ctx, job.DeviceID, job.OwnerUserID, 1)
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobQueued || current.Revision != job.Revision+2 || current.StartedAt != nil || current.OrphanedAt != nil {
		t.Fatalf("unqueued disconnect: %+v err=%v", current, err)
	}
	if view := s.streams.read(job.ID, 0); len(view.Events) != 0 || view.EventsTruncated {
		t.Fatalf("unqueued disconnect created a stream gap: %v truncated=%v", view.Events, view.EventsTruncated)
	}
}

func TestDispatchDenialConfirmsOnlyItsOwnCommit(t *testing.T) {
	for _, outcome := range []string{"lost reply", "rolled back", "competing denial"} {
		t.Run(outcome, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			job := submit(t, s, ctx, "read_file").Job
			observer := &recordingJobObserver{}
			s.cfg.Observer = observer
			failure := errors.New("injected denial commit error")
			s.db = &hookStore{jobStore: db, terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
				testutil.Require(t, change.Unsent, "unsent compensation did not use the running claim fence")
				if change.ErrorCode == "dispatch_failed" {
					return db.TerminateJob(ctx, id, change)
				}
				if outcome == "rolled back" {
					candidate, err := db.GetJob(ctx, id, false)
					testutil.NoError(t, err)
					now := time.Now().UTC()
					candidate.Status, candidate.ErrorCode = change.Status, change.ErrorCode
					candidate.StartedAt, candidate.FinishedAt = nil, &now
					candidate.Revision++
					return candidate, false, failure
				}
				candidate, changed, err := db.TerminateJob(ctx, id, change)
				testutil.Requiref(t, err == nil && changed, "write denial changed=%v err=%v", changed, err)
				if outcome == "competing denial" {
					// A different transaction committed the same outcome at this revision.
					candidate.FinishedAt = new(candidate.FinishedAt.Add(-time.Nanosecond))
				}
				return candidate, false, failure
			}}
			s.transport = &failedStart{Transport: transport, failure: hub.JobStartDeniedUnsent, cause: hub.ErrJobCredentialChanged}
			stop, err := s.dispatch(ctx, job)
			confirmed := outcome == "lost reply"
			if confirmed && (stop || err != nil) || !confirmed && (!stop || !errors.Is(err, failure)) {
				t.Fatalf("compensation result: stop=%v err=%v", stop, err)
			}
			wantStatus, wantCode := store.JobDenied, "policy_changed"
			if outcome == "rolled back" {
				wantStatus, wantCode = store.JobFailed, "dispatch_failed"
			}
			current, getErr := db.GetJob(ctx, job.ID, false)
			if getErr != nil || current.Status != wantStatus || current.ErrorCode != wantCode || current.Revision != job.Revision+2 || current.StartedAt != nil {
				t.Fatalf("terminal compensation: %+v err=%v", current, getErr)
			}
			if outcome == "competing denial" {
				testutil.Require(t, len(observer.jobs) == 0, "reported another writer's denial")
			} else if len(observer.jobs) != 1 || observer.jobs[0].ErrorCode != wantCode {
				t.Fatalf("observations=%+v", observer.jobs)
			}
			if s.streams.read(job.ID, 0).EventsTruncated {
				t.Fatal("unsent denial created a stream gap")
			}
		})
	}
}

func TestDispatchRequeueCompensationDoesNotOverwriteCommittedRetry(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	job := submit(t, s, ctx, "read_file").Job
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	failure := errors.New("injected requeue commit error")
	s.db = &hookStore{jobStore: db, requeueUnsentJob: func(ctx context.Context, id string, revision int64, claimID string) (store.Job, bool, error) {
		queued, changed, err := db.RequeueUnsentJob(ctx, id, revision, claimID)
		testutil.Requiref(t, err == nil && changed, "simulated committed requeue changed=%v err=%v", changed, err)
		return queued, false, failure
	}}
	s.transport = &failedStart{Transport: transport, failure: hub.JobStartRetryUnsent, cause: hub.ErrJobBusy}
	stop, err := s.dispatch(ctx, job)
	testutil.Requiref(t, stop && errors.Is(err, failure), "compensation error: stop=%v err=%v", stop, err)
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobQueued || current.Revision != job.Revision+2 || current.StartedAt != nil || current.FinishedAt != nil || len(observer.jobs) != 0 {
		t.Fatalf("committed requeue overwritten: %+v observations=%+v err=%v", current, observer.jobs, err)
	}
	if s.streams.read(job.ID, 0).EventsTruncated {
		t.Fatal("unsent requeue created a stream gap")
	}
}

func TestRevocationContinuesAndAggregatesFailures(t *testing.T) {
	for _, method := range []string{"invalidate", "credentials"} {
		t.Run(method, func(t *testing.T) {
			s, db, _, ctx, _ := fixture(t)
			first := submit(t, s, ctx, "read_file")
			second := submit(t, s, ctx, "read_file")
			running := submit(t, s, ctx, "read_file")
			last := submit(t, s, ctx, "read_file")
			if _, err := s.dispatch(ctx, running.Job); err != nil {
				t.Fatal(err)
			}
			firstErr, secondErr := errors.New("first transition failed"), errors.New("second transition failed")
			s.db = &hookStore{jobStore: db, terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
				switch id {
				case first.Job.ID:
					return store.Job{}, false, firstErr
				case second.Job.ID:
					return store.Job{}, false, secondErr
				default:
					return db.TerminateJob(ctx, id, change)
				}
			}}
			var cancelled []string
			var err error
			if method == "invalidate" {
				err = s.Invalidate(ctx, "", "pc")
			} else {
				cancelled, err = s.JobCredentialsChanged(ctx, "pc", device.CallInfoFrom(ctx).OwnerUserID)
			}
			testutil.Requiref(t, errors.Is(err, firstErr) && errors.Is(err, secondErr), "missing aggregated errors: %v", err)
			if method == "credentials" && !reflect.DeepEqual(cancelled, []string{running.Job.ID}) {
				t.Fatalf("running cancellation lost on partial failure: %v", cancelled)
			}
			for _, job := range []View{running, last} {
				current, getErr := db.GetJob(ctx, job.Job.ID, false)
				testutil.Requiref(t, getErr == nil && current.Status.Terminal() && current.ErrorCode == "revoked", "later job was not revoked: %+v, %v", current, getErr)
			}
		})
	}
}

func TestScanSkipsHealthyDeviceGatesAndOfflineQueueRetries(t *testing.T) {
	s, _, transport, ctx, _ := fixture(t)
	var starts, gates atomic.Int32
	s.transport = &hookTransport{
		Transport: transport,
		startJob: func(ctx context.Context, target device.ResolvedTarget, tool string, max int, prepare func(context.Context) (hub.JobStart, error), failed func(context.Context, hub.JobStartFailure) error) error {
			starts.Add(1)
			return transport.StartJob(ctx, target, tool, max, prepare, failed)
		},
		withJobDevice: func(ctx context.Context, id string, fn func(context.Context, device.Info, string, bool) error) error {
			gates.Add(1)
			return transport.WithJobDevice(ctx, id, fn)
		},
	}
	first := submit(t, s, ctx, "read_file")
	if stop, err := s.dispatch(ctx, first.Job); stop || err != nil {
		t.Fatalf("initial dispatch: stop=%v err=%v", stop, err)
	}
	if err := s.scan(ctx); err != nil || gates.Load() != 0 {
		t.Fatalf("healthy device gate calls=%d err=%v", gates.Load(), err)
	}
	_ = submit(t, s, ctx, "read_file")
	_ = submit(t, s, ctx, "read_file")
	transport.mu.Lock()
	transport.online = false
	transport.mu.Unlock()
	starts.Store(0)
	testutil.NoError(t, s.scan(ctx))
	if gates.Load() != 1 || starts.Load() != 1 {
		t.Fatalf("offline reconciliation: gates=%d dispatch attempts=%d", gates.Load(), starts.Load())
	}
	view, err := s.AdminGet(ctx, first.Job.ID, 0, false)
	if err != nil || view.Job.Status != store.JobOrphaned {
		t.Fatalf("missed disconnect: %+v, %v", view.Job, err)
	}
}

func TestWakeDoesNotRepeatFullScanAndCleanup(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	s.cfg.ScanInterval = time.Hour
	observed := &observedJobStore{Store: db, cleanup: make(chan struct{}, 2)}
	s.db = observed
	testutil.NoError(t, s.Start(ctx))
	defer s.Close()
	testutil.Receive(t, observed.cleanup, time.Second, "cold-start scan did not run cleanup")
	for range 5 {
		s.signal()
	}
	select {
	case <-observed.cleanup:
		t.Fatal("scheduler wake repeated retention cleanup")
	case <-time.After(100 * time.Millisecond):
	}
}

func TestCleanupIntervalDoesNotChangeScansOrStreamEviction(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	if s.cfg.ScanInterval != 10*time.Second || s.cfg.CleanupInterval != time.Minute {
		t.Fatalf("unexpected default intervals: scan=%v cleanup=%v", s.cfg.ScanInterval, s.cfg.CleanupInterval)
	}
	if got := NewService(db, nil, Config{CleanupInterval: 5 * time.Minute}).cfg.CleanupInterval; got != 5*time.Minute {
		t.Fatalf("configured cleanup interval=%v", got)
	}
	s.cfg.ScanInterval = 20 * time.Millisecond
	s.cfg.CleanupInterval = time.Hour
	observed := &observedJobStore{Store: db, cleanup: make(chan struct{}, 4)}
	s.db = observed
	testutil.NoError(t, s.Start(ctx))
	defer s.Close()
	testutil.Receive(t, observed.cleanup, time.Second, "startup cleanup did not run")

	s.streams.restore(store.Job{ID: "finished", DeviceID: "pc", OwnerUserID: device.CallInfoFrom(ctx).OwnerUserID})
	s.streams.finish("finished")
	s.streams.mu.Lock()
	s.streams.items["finished"].finishedAt = time.Now().Add(-streamRetention)
	s.streams.mu.Unlock()
	select {
	case <-observed.cleanup:
		t.Fatal("database cleanup ran at the scan interval")
	case <-time.After(120 * time.Millisecond):
	}
	s.streams.mu.Lock()
	_, retained := s.streams.items["finished"]
	s.streams.mu.Unlock()
	if retained || observed.scanCalls.Load() < 3 {
		t.Fatalf("scan interval not preserved: expired stream retained=%v scans=%d", retained, observed.scanCalls.Load())
	}
}

func TestPendingCountPropagatesStoreError(t *testing.T) {
	s, _, _, ctx, _ := fixture(t)
	want := errors.New("count failed")
	s.db = &hookStore{jobStore: s.db, pendingCountOwned: func(context.Context, string) (int, error) { return 0, want }}
	count, err := s.PendingCountForUser(ctx, device.CallInfoFrom(ctx).OwnerUserID)
	testutil.Requiref(t, count == 0 && errors.Is(err, want), "pending count=%d error=%v", count, err)
}

type blockedDeviceTransport struct {
	hashes  map[string]string
	owner   string
	blocked chan struct{}
	started chan string
}

func (t *blockedDeviceTransport) IsOnline(id string) bool {
	_, ok := t.hashes[id]
	return ok
}
func (t *blockedDeviceTransport) StartJob(ctx context.Context, target device.ResolvedTarget, _ string, _ int, prepare func(context.Context) (hub.JobStart, error), _ func(context.Context, hub.JobStartFailure) error) error {
	if target.DeviceID == "slow" {
		close(t.blocked)
		<-ctx.Done()
		return ctx.Err()
	}
	job, err := prepare(ctx)
	if err == nil {
		t.started <- job.ID
	}
	return err
}
func (t *blockedDeviceTransport) CancelJob(ctx context.Context, _, _, _ string, prepare func(context.Context) (bool, error)) error {
	_, err := prepare(ctx)
	return err
}
func (t *blockedDeviceTransport) WithJobDevice(ctx context.Context, id string, fn func(context.Context, device.Info, string, bool) error) error {
	hash, online := t.hashes[id]
	info := device.Info{ID: id, OwnerUserID: t.owner, Online: online}
	return fn(ctx, info, hash, online)
}

func TestBlockedDeviceDoesNotBlockOtherDevicesOrCleanup(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	transport := &blockedDeviceTransport{hashes: make(map[string]string), owner: device.CallInfoFrom(ctx).OwnerUserID, blocked: make(chan struct{}), started: make(chan string, 1)}
	for _, id := range []string{"slow", "fast"} {
		if _, err := db.CreateDeviceOwned(ctx, id, "test", transport.owner); err != nil {
			t.Fatal(err)
		}
		dev, err := db.Device(ctx, id)
		testutil.NoError(t, err)
		transport.hashes[id] = dev.TokenHash
	}
	s.transport = transport
	if _, err := s.Submit(ctx, resolveTarget(t, db, ctx, "slow"), "read_file", json.RawMessage(`{}`), 30, 0); err != nil {
		t.Fatal(err)
	}
	fast, err := s.Submit(ctx, resolveTarget(t, db, ctx, "fast"), "read_file", json.RawMessage(`{}`), 30, 0)
	testutil.NoError(t, err)
	observed := &observedJobStore{Store: db, cleanup: make(chan struct{}, 4)}
	s.db = observed
	s.cfg.ScanInterval = time.Hour
	s.cfg.CleanupInterval = 100 * time.Millisecond
	testutil.NoError(t, s.Start(ctx))
	defer s.Close()
	testutil.Receive(t, transport.blocked, time.Second, "slow device did not enter its gate")
	select {
	case id := <-transport.started:
		testutil.Requiref(t, id == fast.Job.ID, "unexpected started job: %s", id)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("slow device blocked dispatch for another device")
	}
	for range 2 {
		testutil.Receive(t, observed.cleanup, time.Second, "slow device blocked periodic retention cleanup")
	}
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		testutil.Requiref(t, err == nil, "close: %v", err)
	case <-time.After(time.Second):
		t.Fatal("scan did not stop after device gate cancellation")
	}
}

func TestDeviceGroupsKeepContextAndContinueInOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	failure := errors.New("injected failure")
	var seen []int
	err := processDeviceGroups(ctx, [][]int{{1, 2, 3}}, func(groupCtx context.Context, item int) (bool, error) {
		if got, ok := groupCtx.Deadline(); !ok || !got.Equal(deadline) {
			t.Errorf("worker changed caller deadline: %v, %v", got, ok)
		}
		seen = append(seen, item)
		if item == 1 {
			return false, failure
		}
		return false, nil
	})
	testutil.Requiref(t, errors.Is(err, failure) && reflect.DeepEqual(seen, []int{1, 2, 3}), "ordered processing after failure: seen=%v err=%v", seen, err)
}

func TestSubmitCapabilityRejectsStaleContractHash(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	hashV1 := strings.Repeat("1", 64)
	hashV2 := strings.Repeat("2", 64)
	capV1 := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read logs",
		ParamsSummary:     []string{"pod"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":128}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 60,
		ContractHash:      hashV1,
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"cap.k3s_logs": "allow"}))
	// Seed devices.capabilities_json through a direct report.
	target := resolveTarget(t, db, ctx, "pc")
	testutil.NoError(t, db.RecordReport(ctx, target.OwnerUserID, target.TokenHash, proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto:    proto.Version,
			DeviceID: "pc",
			Agent:    agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		},
		HostEnv: proto.HostEnv{OSUser: "agent", InstanceID: "12345678-1234-4000-8000-123456789abc"},
		Facts: proto.HostFacts{
			ResolvedPaths: proto.ResolvedPaths{Workspace: "/work", Shell: "/bin/sh"},
			Capabilities:  []device.CapabilityManifest{capV1},
		},
		Config:  tunneltest.NewManaged("/work").Current(),
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
	}))
	target.Info = device.Info{ID: "pc", OwnerUserID: target.OwnerUserID, Online: true, CapabilityManifests: []device.CapabilityManifest{capV1}}

	staleArgs := json.RawMessage(`{"contract_hash":"` + hashV2 + `","arguments":{"pod":"api-0"}}`)
	_, err := s.Submit(ctx, target, "cap.k3s_logs", staleArgs, 30, 0)
	if !errors.Is(err, ErrApprovalContextChanged) || !errors.Is(err, ErrDenied) {
		t.Fatalf("Submit with stale contract_hash error = %v, want ErrApprovalContextChanged", err)
	}
	active, err := db.ActiveJobs(ctx, store.JobFilter{DeviceID: "pc"})
	testutil.Requiref(t, err == nil && len(active) == 0, "stale capability submission persisted active jobs: %+v (%v)", active, err)

	validArgs := json.RawMessage(`{"contract_hash":"` + hashV1 + `","arguments":{"pod":"api-0"}}`)
	created, err := s.Submit(ctx, target, "cap.k3s_logs", validArgs, 30, 0)
	testutil.Requiref(t, err == nil && created.Job.Status == store.JobQueued, "valid capability Submit = (%+v, %v)", created.Job, err)
}
