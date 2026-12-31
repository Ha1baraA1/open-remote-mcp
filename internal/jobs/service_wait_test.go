package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type submitResult struct {
	view View
	err  error
}

func beginWaitingSubmit(s *Service, ctx context.Context) <-chan submitResult {
	result := make(chan submitResult, 1)
	go func() {
		view, err := s.Submit(ctx, fixtureTarget(ctx), "read_file", json.RawMessage(`{}`), 30, 2)
		result <- submitResult{view, err}
	}()
	return result
}

func TestJobWaitLimitsAndRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _, ctx, _ := fixture(t)
		target := fixtureTarget(ctx)
		opts := SubmitOptions{TimeoutSeconds: 30, IdempotencyKey: "retry-with-longer-wait"}
		first, err := s.SubmitWithOptions(ctx, target, "read_file", nil, opts)
		testutil.NoError(t, err)
		for _, wait := range []int{0, 25, 30, 60} {
			opts.WaitSeconds = wait
			start := time.Now()
			retry, err := s.SubmitWithOptions(ctx, target, "read_file", nil, opts)
			testutil.NoError(t, err)
			if retry.Job.ID != first.Job.ID || retry.Job.TimeoutSeconds != 30 || time.Since(start) != time.Duration(wait)*time.Second {
				t.Fatalf("submit wait=%d: elapsed=%s job=%+v", wait, time.Since(start), retry.Job)
			}
			start = time.Now()
			view, err := s.GetForMCP(ctx, first.Job.ID, GetOptions{WaitSeconds: wait}, func(string) bool { return false })
			testutil.NoError(t, err)
			if view.Job.Status != store.JobQueued || time.Since(start) != time.Duration(wait)*time.Second {
				t.Fatalf("get wait=%d: elapsed=%s job=%+v", wait, time.Since(start), view.Job)
			}
		}
		opts.WaitSeconds = 61
		if _, err := s.SubmitWithOptions(ctx, target, "read_file", nil, opts); !errors.Is(err, ErrInvalid) {
			t.Fatalf("submit wait=61: %v", err)
		}
		if _, err := s.GetForMCP(ctx, first.Job.ID, GetOptions{WaitSeconds: 61}, func(string) bool { return false }); !errors.Is(err, ErrInvalid) {
			t.Fatalf("get wait=61: %v", err)
		}
	})
}

func TestSubmitWaitUsesCompletionSignal(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	observed := &observedJobStore{Store: db, created: make(chan store.Job, 1), firstGet: make(chan struct{})}
	s.db = observed
	result := beginWaitingSubmit(s, ctx)
	created := <-observed.created
	<-observed.firstGet
	select {
	case got := <-result:
		t.Fatalf("returned before completion: %+v", got)
	case <-time.After(260 * time.Millisecond):
	}
	if got := observed.authCalls.Load(); got != 1 {
		t.Fatalf("waiting performed repeated authorization reads: %d", got)
	}
	if got := observed.getCalls.Load(); got != 1 {
		t.Fatalf("waiting performed repeated job reads: %d", got)
	}
	s.dispatch(ctx, created)
	if !s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, created.ID, device.Result{Value: map[string]any{"ok": true}}, nil) {
		t.Fatal("result was not committed")
	}
	select {
	case got := <-result:
		if got.err != nil || got.view.Job.Status != store.JobSucceeded || !strings.Contains(string(got.view.Job.ResultJSON), `"ok":true`) {
			t.Fatalf("completion: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("completion did not wake waiter")
	}
}

func TestSubmitWaitCompletionBeforeInitialReadReturns(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	observed := &observedJobStore{Store: db, created: make(chan store.Job, 1), firstGet: make(chan struct{}), releaseFirstGet: make(chan struct{})}
	s.db = observed
	result := beginWaitingSubmit(s, ctx)
	created := <-observed.created
	<-observed.firstGet
	s.dispatch(ctx, created)
	if !s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, created.ID, device.Result{Value: "finished"}, nil) {
		t.Fatal("result was not committed")
	}
	close(observed.releaseFirstGet)
	select {
	case got := <-result:
		if got.err != nil || got.view.Job.Status != store.JobSucceeded || len(got.view.Job.ResultJSON) == 0 {
			t.Fatalf("already completed: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("completion notification was lost")
	}
}

func TestSubmitWaitCompletionBeforeSubscription(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	s.db = &hookStore{jobStore: db, createJob: func(ctx context.Context, job store.Job, opts store.JobCreateOptions) (store.Job, device.PolicyDecision, error) {
		created, decision, err := db.CreateJob(ctx, job, opts)
		if err != nil {
			return created, decision, err
		}
		if _, err := db.StartJob(ctx, created.ID, created.DeviceID, 1); err != nil {
			return created, decision, err
		}
		raw := json.RawMessage(`{"ok":true}`)
		_, _, err = db.CompleteJob(ctx, created.ID, store.JobCompletion{
			OwnerUserID: created.OwnerUserID, DeviceID: created.DeviceID, DeviceTokenHash: created.DeviceTokenHash,
			Status: store.JobSucceeded, ResultJSON: raw, ResultBytes: int64(len(raw)),
		})
		return created, decision, err
	}}
	view, err := s.Submit(ctx, fixtureTarget(ctx), "read_file", json.RawMessage(`{}`), 30, 2)
	if err != nil || view.Job.Status != store.JobSucceeded || string(view.Job.ResultJSON) != `{"ok":true}` {
		t.Fatalf("job already finished before subscription: %+v, %v", view.Job, err)
	}
}

func TestSubmitWaitCancellationTimeoutAndRevocation(t *testing.T) {
	t.Run("cancellation during initial read", func(t *testing.T) {
		s, db, _, base, _ := fixture(t)
		ctx, cancel := context.WithCancel(base)
		observed := &observedJobStore{Store: db, firstGet: make(chan struct{}), releaseFirstGet: make(chan struct{})}
		s.db = observed
		result := beginWaitingSubmit(s, ctx)
		<-observed.firstGet
		cancel()
		close(observed.releaseFirstGet)
		got := <-result
		if !errors.Is(got.err, context.Canceled) || got.view.Job.ID != "" {
			t.Fatalf("cancelled read: job=%q err=%v", got.view.Job.ID, got.err)
		}
	})
	t.Run("context cancellation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, _, _, base, _ := fixture(t)
			ctx, cancel := context.WithCancel(base)
			result := beginWaitingSubmit(s, ctx)
			// The initial authorized read must finish before cancelling the wait.
			synctest.Wait()
			testutil.Require(t, len(result) == 0, "submit returned before cancellation")
			cancel()
			synctest.Wait()
			testutil.Require(t, len(result) == 1, "cancelled context did not wake waiter")
			got := <-result
			testutil.Requiref(t, got.err == nil && got.view.Job.Status == store.JobQueued, "cancelled wait: status=%s err=%v", got.view.Job.Status, got.err)
		})
	})
	t.Run("timeout", func(t *testing.T) {
		s, db, _, ctx, _ := fixture(t)
		observed := &observedJobStore{Store: db}
		s.db = observed
		view, err := s.Submit(ctx, fixtureTarget(ctx), "read_file", json.RawMessage(`{}`), 30, 1)
		if err != nil || view.Job.Status != store.JobQueued || observed.authCalls.Load() != 2 || observed.getCalls.Load() != 2 {
			t.Fatalf("timeout view=%+v err=%v auth=%d reads=%d", view.Job, err, observed.authCalls.Load(), observed.getCalls.Load())
		}
	})
	t.Run("grant revoked", func(t *testing.T) {
		s, db, _, ctx, _ := fixture(t)
		observed := &observedJobStore{Store: db, created: make(chan store.Job, 1), firstGet: make(chan struct{})}
		s.db = observed
		result := beginWaitingSubmit(s, ctx)
		<-observed.firstGet
		grant := device.CallInfoFrom(ctx).GrantID
		revokeTestGrant(t, db, ctx)
		testutil.NoError(t, s.Invalidate(context.Background(), grant, ""))
		select {
		case got := <-result:
			testutil.Requiref(t, errors.Is(got.err, ErrUnauthorized), "revoked waiter: %+v", got)
		case <-time.After(time.Second):
			t.Fatal("revoked waiter was not woken")
		}
	})
}

func TestSubmitWaitApprovalAndQueueCapacity(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	s.cfg.MaxActive = 1
	view, err := s.Submit(ctx, fixtureTarget(ctx), "write_file", json.RawMessage(`{}`), 30, 2)
	if err != nil || view.Job.Status != store.JobPendingApproval {
		t.Fatalf("pending approval: %+v, %v", view.Job, err)
	}
	if _, err := s.Submit(ctx, fixtureTarget(ctx), "read_file", json.RawMessage(`{}`), 30, 2); !errors.Is(err, store.ErrCapacity) {
		t.Fatalf("full queue: %v", err)
	}
}
