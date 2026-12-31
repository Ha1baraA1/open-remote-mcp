package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

func claimFixture(t *testing.T) (*Service, *store.Store, *testTransport, context.Context, store.Job) {
	t.Helper()
	s, db, transport, ctx, _ := fixture(t)
	return s, db, transport, ctx, submit(t, s, ctx, "read_file").Job
}

func uncertainSnapshot(job store.Job) store.Job {
	return store.Job{ID: job.ID, DeviceID: job.DeviceID, Revision: job.Revision, DispatchClaimID: job.DispatchClaimID}
}

var (
	errClaimCommit = errors.New("claim commit error")
	errRequeue     = errors.New("recovery unavailable")
)

type claimFault struct {
	attempts  atomic.Int32
	available atomic.Bool
}

// Lose the first successful claim reply and keep recovery unavailable until
// the test restores it. Later claims must use the real store.
func interruptClaim(s *Service, db *store.Store) *claimFault {
	fault := &claimFault{}
	s.db = &hookStore{jobStore: db,
		startJob: func(ctx context.Context, id, deviceID string, max int) (store.Job, error) {
			started, err := db.StartJob(ctx, id, deviceID, max)
			if err == nil && fault.attempts.Add(1) == 1 {
				return uncertainSnapshot(started), errClaimCommit
			}
			return started, err
		},
		requeueUnsentJob: func(ctx context.Context, id string, revision int64, claimID string) (store.Job, bool, error) {
			if !fault.available.Load() {
				return store.Job{}, false, errRequeue
			}
			return db.RequeueUnsentJob(ctx, id, revision, claimID)
		},
	}
	return fault
}

func TestUncertainClaimImmediateRecoveryBeforeDispatch(t *testing.T) {
	s, db, transport, base, job := claimFixture(t)
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	failure := errors.New("injected claim commit error")
	var attempted bool
	s.db = &hookStore{jobStore: db,
		startJob: func(ctx context.Context, id, deviceID string, max int) (store.Job, error) {
			started, err := db.StartJob(ctx, id, deviceID, max)
			testutil.Requiref(t, err == nil && started.DispatchClaimID != "", "claim: %+v err=%v", started, err)
			cancel()
			return uncertainSnapshot(started), failure
		},
		requeueUnsentJob: func(ctx context.Context, id string, revision int64, claimID string) (store.Job, bool, error) {
			attempted = true
			if ctx.Err() != nil {
				t.Errorf("recovery inherited cancelled context: %v", ctx.Err())
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Error("recovery has no deadline")
			}
			return db.RequeueUnsentJob(ctx, id, revision, claimID)
		},
	}
	stop, err := s.dispatch(ctx, job)
	testutil.Requiref(t, stop && errors.Is(err, failure) && attempted, "claim error: stop=%v attempted=%v err=%v", stop, attempted, err)
	current, err := db.GetJob(context.Background(), job.ID, false)
	if err != nil || current.Status != store.JobQueued || current.Revision != job.Revision+2 || current.StartedAt != nil || current.DispatchClaimID != "" ||
		!reflect.DeepEqual(current.QueuedAt, job.QueuedAt) || !reflect.DeepEqual(current.QueuedExpiresAt, job.QueuedExpiresAt) || s.pendingDevice(job.DeviceID) {
		t.Fatalf("recovered claim: %+v err=%v", current, err)
	}
	if got := transport.snapshot(); len(got) != 0 {
		t.Fatalf("uncertain claim executed: frames=%v", got)
	}
	if view := s.streams.read(job.ID, 0); len(view.Events) != 0 || view.EventsTruncated {
		t.Fatalf("uncertain claim created a stream gap: %v truncated=%v", view.Events, view.EventsTruncated)
	}
}

func TestUncertainClaimDeferredRecoveryWithoutQueuedJobs(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	fault := interruptClaim(s, db)
	stop, err := s.dispatch(ctx, job)
	testutil.Requiref(t, stop && errors.Is(err, errClaimCommit) && errors.Is(err, errRequeue), "uncertain dispatch: stop=%v err=%v", stop, err)
	claimed, err := db.GetJob(ctx, job.ID, false)
	if err != nil || claimed.Status != store.JobRunning || claimed.Revision != job.Revision+1 || !s.pendingClaim(claimed) {
		t.Fatalf("pending claim: %+v err=%v", claimed, err)
	}
	testutil.NoError(t, s.scanJob(ctx, claimed, device.PolicyDecision{Mode: device.ModeAllow}, time.Now().Add(24*time.Hour)))
	if s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "unexpected"}, nil) {
		t.Fatal("pending unsent claim accepted a result")
	}
	s.JobDisconnected(ctx, job.DeviceID, job.OwnerUserID, 1)
	cancel, ack, err := s.JobConnected(ctx, job.DeviceID, transport.hash, 2, device.Info{ID: job.DeviceID, OwnerUserID: job.OwnerUserID, Online: true}, []string{job.ID}, nil)
	if err != nil || !reflect.DeepEqual(cancel, []string{job.ID}) || len(ack) != 0 {
		t.Fatalf("pending claim registration: cancel=%v ack=%v err=%v", cancel, ack, err)
	}
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobRunning || current.Revision != claimed.Revision {
		t.Fatalf("pending claim was reconciled prematurely: %+v err=%v", current, err)
	}
	if s.streams.read(job.ID, 0).EventsTruncated {
		t.Fatal("pending claim gained a disconnect gap")
	}
	if err := s.dispatchQueued(ctx); !errors.Is(err, errRequeue) || fault.attempts.Load() != 1 || len(transport.snapshot()) != 0 {
		t.Fatalf("recovery failure: attempts=%d frames=%v err=%v", fault.attempts.Load(), transport.snapshot(), err)
	}
	fault.available.Store(true)
	testutil.NoError(t, s.scan(ctx))
	current, err = db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobQueued || s.pendingDevice(job.DeviceID) || fault.attempts.Load() != 1 {
		t.Fatalf("claim not restored before the next dispatch: %+v attempts=%d err=%v", current, fault.attempts.Load(), err)
	}
	testutil.NoError(t, s.dispatchQueued(ctx))
	current, err = db.GetJob(ctx, job.ID, false)
	if err != nil || s.pendingDevice(job.DeviceID) || fault.attempts.Load() != 2 || current.Revision < job.Revision+3 {
		t.Fatalf("deferred recovery: %+v attempts=%d err=%v", current, fault.attempts.Load(), err)
	}
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + job.ID}) || current.Status != store.JobRunning {
		t.Fatalf("remote retry: %+v frames=%v", current, got)
	}
}

func TestUncertainClaimScanStillHonorsRevocation(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	interruptClaim(s, db)
	if _, err := s.dispatch(ctx, job); err == nil {
		t.Fatal("uncertain claim was not reported")
	}
	current, err := db.GetJob(ctx, job.ID, false)
	testutil.Requiref(t, err == nil && s.pendingClaim(current), "missing pending claim: %+v err=%v", current, err)
	revokeTestGrant(t, db, ctx)
	decision := device.PolicyDecision{Mode: device.ModeDeny, Source: device.SourceAuthGate, DenyReason: "revoked"}
	testutil.NoError(t, s.scanJob(ctx, current, decision, time.Now()))
	current, err = db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobCancelled || current.ErrorCode != "revoked" || len(transport.snapshot()) != 0 {
		t.Fatalf("revocation ignored or sent cancellation: %+v frames=%v err=%v", current, transport.snapshot(), err)
	}
}

func TestUncertainClaimBlocksLaterJobsUntilRecovery(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	second := submit(t, s, ctx, "read_file").Job
	fault := interruptClaim(s, db)
	if err := s.dispatchQueued(ctx); !errors.Is(err, errClaimCommit) || !errors.Is(err, errRequeue) {
		t.Fatalf("first dispatch: %v", err)
	}
	if err := s.dispatchQueued(ctx); !errors.Is(err, errRequeue) || fault.attempts.Load() != 1 || len(transport.snapshot()) != 0 {
		t.Fatalf("later job bypassed pending claim: attempts=%d frames=%v err=%v", fault.attempts.Load(), transport.snapshot(), err)
	}
	fault.available.Store(true)
	testutil.NoError(t, s.dispatchQueued(ctx))
	if fault.attempts.Load() != 1 || len(transport.snapshot()) != 0 {
		t.Fatalf("recovered device dispatched within the same sweep: attempts=%d frames=%v", fault.attempts.Load(), transport.snapshot())
	}
	testutil.NoError(t, s.dispatchQueued(ctx))
	current, err := db.GetJob(ctx, second.ID, false)
	if err != nil || current.Status != store.JobQueued || !reflect.DeepEqual(transport.snapshot(), []string{"start:" + job.ID}) {
		t.Fatalf("recovered FIFO: second=%+v frames=%v err=%v", current, transport.snapshot(), err)
	}
}

func TestUncertainClaimRecoveryDoesNotBlockOtherDevices(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	if _, err := db.CreateDeviceOwned(ctx, "nas", "other device", job.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	other, err := s.Submit(ctx, resolveTarget(t, db, ctx, "nas"), "read_file", json.RawMessage(`{}`), 30, 0)
	testutil.NoError(t, err)
	fault := interruptClaim(s, db)
	if _, err := s.dispatch(ctx, job); err == nil {
		t.Fatal("uncertain claim was not reported")
	}
	select {
	case <-s.wake:
	default:
	}
	entered, release, otherStarted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	s.transport = &hookTransport{Transport: transport,
		withJobDevice: func(ctx context.Context, _ string, fn func(context.Context, device.Info, string, bool) error) error {
			close(entered)
			select {
			case <-release:
				return fn(ctx, device.Info{}, "", false)
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		startJob: func(ctx context.Context, target device.ResolvedTarget, tool string, max int, prepare func(context.Context) (hub.JobStart, error), failed func(context.Context, hub.JobStartFailure) error) error {
			if target.DeviceID != "nas" {
				return transport.StartJob(ctx, target, tool, max, prepare, failed)
			}
			started, err := prepare(ctx)
			if err == nil && started.ID == other.Job.ID {
				close(otherStarted)
			}
			return err
		},
	}
	done := make(chan error, 1)
	go func() { done <- s.dispatchQueued(ctx) }()
	testutil.Receive(t, entered, 2*time.Second, "pending recovery did not start")
	testutil.Receive(t, otherStarted, 2*time.Second, "another device waited for pending recovery")
	fault.available.Store(true)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.wake:
	default:
		t.Fatal("successful recovery did not wake the dispatcher")
	}
	select {
	case <-s.wake:
		t.Fatal("successful recovery scheduled duplicate wakeups")
	default:
	}
	current, err := db.GetJob(ctx, other.Job.ID, false)
	testutil.Requiref(t, err == nil && current.Status == store.JobRunning && !s.pendingDevice(job.DeviceID), "independent dispatch: %+v err=%v", current, err)
}

func TestUncertainClaimDoesNotUndoCancellationOrSendCancel(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	fault := interruptClaim(s, db)
	if _, err := s.dispatch(ctx, job); err == nil {
		t.Fatal("uncertain claim was not reported")
	}
	cancelled, err := s.UserCancel(ctx, job.OwnerUserID, job.ID)
	if err != nil || cancelled.Status != store.JobCancelled || len(transport.snapshot()) != 0 {
		t.Fatalf("cancel pending claim: %+v frames=%v err=%v", cancelled, transport.snapshot(), err)
	}
	if !s.pendingDevice(job.DeviceID) || !s.JobResult(ctx, job.DeviceID, job.OwnerUserID, transport.hash, 1, job.ID, device.Result{Value: "ignored"}, nil) {
		t.Fatal("cancelled job was not acknowledged with an unresolved claim")
	}
	fault.available.Store(true)
	testutil.NoError(t, s.dispatchQueued(ctx))
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobCancelled || current.Revision != cancelled.Revision || current.ResultBytes != 0 || s.pendingDevice(job.DeviceID) {
		t.Fatalf("recovery overwrote cancellation: %+v err=%v", current, err)
	}
}

func TestUncertainClaimDoesNotRequeueDifferentClaimAtSameRevision(t *testing.T) {
	s, db, _, ctx, job := claimFixture(t)
	started, err := db.StartJob(ctx, job.ID, job.DeviceID, s.cfg.MaxJobsPerDevice)
	testutil.NoError(t, err)
	claim := claimFor(started)
	claim.claimID = "different-claim"
	s.pendingMu.Lock()
	s.pending = map[unsentClaim]struct{}{claim: {}}
	s.pendingMu.Unlock()
	testutil.NoError(t, s.retryClaims(ctx, s.pendingSnapshot()))
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobRunning || current.Revision != started.Revision || current.DispatchClaimID != started.DispatchClaimID || s.pendingDevice(job.DeviceID) {
		t.Fatalf("different claim was changed: %+v err=%v", current, err)
	}
}

func TestUncertainClaimRestartRemainsConservative(t *testing.T) {
	s, db, transport, ctx, job := claimFixture(t)
	interruptClaim(s, db)
	if _, err := s.dispatch(ctx, job); err == nil {
		t.Fatal("uncertain claim was not reported")
	}
	cfg := s.cfg
	cfg.ScanInterval = time.Hour
	restarted := NewService(db, transport, cfg)
	testutil.NoError(t, restarted.Start(ctx))
	defer restarted.Close()
	current, err := db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobOrphaned || current.ErrorCode != "" || restarted.pendingDevice(job.DeviceID) || len(transport.snapshot()) != 0 {
		t.Fatalf("restart recovered claim unsafely: %+v frames=%v err=%v", current, transport.snapshot(), err)
	}
}
