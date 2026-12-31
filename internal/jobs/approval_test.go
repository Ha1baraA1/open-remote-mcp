package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestModelReviewBelongsToOneCommittedJob(t *testing.T) {
	s, db, _, caller, _ := fixture(t)
	testutil.NoError(t, db.SetToolRules(caller, "pc", map[string]store.ToolRule{
		"read_file": {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(60)},
	}))
	var calls atomic.Int32
	entered, release := make(chan struct{}, 2), make(chan struct{})
	events := make(chan JobEvent, 8)
	s.cfg.OnJobEvent = func(event JobEvent) { events <- event }
	const body = `{"path":"fixture.txt"}`
	s.cfg.Review = func(ctx context.Context, review store.ModelRequest) (store.ModelReview, error) {
		calls.Add(1)
		entered <- struct{}{}
		select {
		case <-ctx.Done():
			return store.ModelReview{}, ctx.Err()
		case <-release:
		}
		if review.Tool != "read_file" || string(review.Args) != body {
			t.Error("review did not receive the submitted operation")
		}
		return store.ModelReview{Model: "mock", ModelDecision: "escalate", ReasonCode: "ambiguous_effect"}, nil
	}
	testutil.NoError(t, s.Start(t.Context()))
	defer s.Close()
	ctx, cancel := context.WithCancel(caller)
	args := json.RawMessage(body)
	opts := SubmitOptions{WaitSeconds: 10, IdempotencyKey: "once"}
	first, err := s.SubmitWithOptions(ctx, fixtureTarget(caller), "read_file", args, opts)
	cancel()
	testutil.NoError(t, err)
	job := first.Job
	if job.Status != store.JobPendingApproval || job.ApprovalExpiresAt != nil {
		t.Fatalf("not in model phase: %s deadline=%v", job.Status, job.ApprovalExpiresAt)
	}
	args[0] = ' '
	testutil.Receive(t, entered, 5*time.Second, "no model request")
	retry, err := s.SubmitWithOptions(caller, fixtureTarget(caller), "read_file", json.RawMessage(body), opts)
	testutil.NoError(t, err)
	testutil.Require(t, retry.Job.ID == job.ID, "idempotent retry created a new job")
	ev := testutil.Receive(t, events, 5*time.Second, "no creation event")
	if ev.Status != store.JobPendingApproval || ev.ApprovalChanged || ev.PendingDelta != 0 {
		t.Fatalf("model phase advertised a human approval: %+v", ev)
	}
	count, err := s.PendingCountForUser(caller, job.OwnerUserID)
	testutil.Requiref(t, err == nil && count == 0, "model phase pending count=%d err=%v", count, err)
	audit, err := s.ListPendingAudit(caller)
	testutil.Requiref(t, err == nil && len(audit) == 0, "model phase pending audit=%v err=%v", audit, err)
	if err := s.ResolveApproval(caller, job.OwnerUserID, job.ID, true, device.ApprovalHuman); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("human decision during model review: %v", err)
	}
	testutil.NoError(t, db.SetToolRules(caller, "pc", map[string]store.ToolRule{
		"read_file": {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(1)},
	}))
	earliestExpiry := time.Now().Add(time.Minute)
	close(release)
	ev = testutil.Receive(t, events, 5*time.Second, "no handoff event")
	if ev.Status != store.JobPendingApproval || !ev.ApprovalChanged || ev.PendingDelta != 1 {
		t.Fatalf("unexpected handoff event: %+v", ev)
	}
	items, err := s.PendingForUser(caller, job.OwnerUserID)
	if err != nil || len(items) != 1 || items[0].ReasonCode != "ambiguous_effect" || items[0].OnTimeout != "deny" ||
		items[0].ExpiresAt.Before(earliestExpiry) || string(items[0].Args) != body {
		t.Fatalf("human handoff lost the frozen rule or preview: %+v, %v", items, err)
	}
	audit, err = s.ListPendingAudit(caller)
	if err != nil || len(audit) != 1 || audit[0].ReasonCode != "ambiguous_effect" || audit[0].OnTimeout != "deny" || audit[0].Args != nil {
		t.Fatalf("unexpected audit metadata: %+v, %v", audit, err)
	}
	testutil.NoError(t, s.ResolveApproval(caller, job.OwnerUserID, job.ID, false, device.ApprovalHuman))
	ev = testutil.Receive(t, events, 5*time.Second, "no denial event")
	if ev.Status != store.JobDenied || ev.PendingDelta != -1 || !ev.ApprovalChanged || calls.Load() != 1 {
		t.Fatalf("denial event=%+v calls=%d", ev, calls.Load())
	}
	history, _, err := db.ApprovalHistory(caller, job.OwnerUserID, store.ApprovalHistoryFilter{Limit: 10})
	if err != nil || len(history) != 1 || history[0].Source != device.ApprovalHuman || history[0].DecidedBy != job.OwnerUserID ||
		history[0].ModelDecision != "escalate" || history[0].Outcome != "denied" {
		t.Fatalf("approval history=%+v err=%v", history, err)
	}
}

func TestReviewCancellationAndRecovery(t *testing.T) {
	for _, action := range []string{"cancel", "revoke", "policy", "restart"} {
		t.Run(action, func(t *testing.T) {
			s, db, transport, ctx, _ := fixture(t)
			testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
				"read_file": {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(30)},
			}))
			entered := make(chan struct{})
			s.cfg.Review = func(ctx context.Context, _ store.ModelRequest) (store.ModelReview, error) {
				close(entered)
				<-ctx.Done()
				return store.ModelReview{ModelDecision: "approve", ReasonCode: "within_policy"}, nil
			}
			testutil.NoError(t, s.Start(t.Context()))
			defer s.Close()
			job := submit(t, s, ctx, "read_file").Job
			testutil.Receive(t, entered, 5*time.Second, "no model request")
			want := store.JobDenied
			switch action {
			case "cancel":
				_, err := s.Cancel(ctx, job.ID)
				testutil.NoError(t, err)
				want = store.JobCancelled
			case "revoke":
				revokeTestGrant(t, db, ctx)
				testutil.NoError(t, s.Invalidate(ctx, job.GrantID, ""))
			case "policy":
				testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
					"read_file": {Mode: "auto", OnTimeout: "deny"},
				}))
				testutil.NoError(t, s.RecheckPolicies(ctx, "pc", map[string]string{"read_file": "auto"}))
			case "restart":
				testutil.NoError(t, s.Close())
				var expires time.Time
				for range 2 {
					restarted := NewService(db, transport, s.cfg)
					testutil.NoError(t, restarted.Recover(ctx))
					items, err := restarted.PendingForUser(ctx, job.OwnerUserID)
					testutil.NoError(t, restarted.Close())
					if err != nil || len(items) != 1 || items[0].ReasonCode != "interrupted" ||
						!expires.IsZero() && !items[0].ExpiresAt.Equal(expires) {
						t.Fatalf("restart lost approval or reset deadline: %+v, %v", items, err)
					}
					expires = items[0].ExpiresAt
				}
				want = store.JobPendingApproval
			}
			testutil.NoError(t, s.Close())
			current, err := db.GetJob(ctx, job.ID, false)
			if err != nil || current.Status != want || current.ApprovalSource != device.ApprovalNone || len(transport.snapshot()) != 0 {
				t.Fatalf("late approval won: status=%s source=%s frames=%v err=%v", current.Status, current.ApprovalSource, transport.snapshot(), err)
			}
		})
	}
}

func TestModelAndTimeoutDispatchUseOriginalScope(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	ctx := testGrant(t, db, "model dispatch")
	token, err := db.CreateDeviceOwned(ctx, "pc", "fixture", device.CallInfoFrom(ctx).OwnerUserID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
		"read_file":     {Mode: "auto", OnTimeout: "deny"},
		"get_file_info": {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(1)},
	}))
	cp, logger := flowControlPlane(t, db)
	agent := registerFlowAgent(t, cp, "pc", token, proto.JobInventory{})
	s := NewService(db, cp.JobBridge(), Config{Logger: logger, ScanInterval: 20 * time.Millisecond,
		Review: func(_ context.Context, review store.ModelRequest) (store.ModelReview, error) {
			if review.Target.Info.Platform != "linux" {
				t.Errorf("review platform=%q", review.Target.Info.Platform)
			}
			if review.Tool == "read_file" {
				return store.ModelReview{Model: "mock", ModelDecision: "approve", ReasonCode: "within_policy"}, nil
			}
			return store.ModelReview{ReasonCode: "not_configured"}, nil
		}})
	cp.JobBridge().SetJobHandler(s)
	defer cp.JobBridge().SetJobHandler(nil)
	testutil.NoError(t, s.Start(ctx))
	defer s.Close()
	target := resolveFlowTarget(t, ctx, cp, "pc")
	for _, tc := range []struct {
		tool   string
		source device.ApprovalSource
	}{{"read_file", device.ApprovalAuto}, {"get_file_info", device.ApprovalTimeout}} {
		view, err := s.Submit(ctx, target, tc.tool, json.RawMessage(`{"path":"fixture.txt"}`), 30, 0)
		testutil.NoError(t, err)
		frame := readFlowFrame(t, agent, proto.KindJobStart, view.Job.ID).(*proto.JobStart)
		if frame.ApprovalFingerprint != target.Info.ApprovalScope().Fingerprint() {
			t.Fatalf("dispatch lost %s approval scope", tc.source)
		}
		current, err := db.GetJob(ctx, view.Job.ID, false)
		if err != nil || current.ApprovalSource != tc.source || current.Status != store.JobRunning || current.ApprovedBy != "" ||
			tc.source == device.ApprovalTimeout && current.ApprovedAt.Before(*current.ApprovalExpiresAt) {
			t.Fatalf("dispatch current=%+v err=%v", current, err)
		}
		writeFlowFrame(t, agent, proto.KindJobResult, view.Job.ID, proto.ToolResult{Result: device.Result{Value: "ok"}})
		readFlowFrame(t, agent, proto.KindJobResultAck, view.Job.ID)
	}
}

type failedApprovalWrite struct {
	jobStore
	err error
}

func (db *failedApprovalWrite) ResolveJobApproval(ctx context.Context, id string, input store.JobApproval) (store.Job, bool, error) {
	if db.err != nil {
		err := db.err
		db.err = nil
		return store.Job{}, false, err
	}
	return db.jobStore.ResolveJobApproval(ctx, id, input)
}

func TestFailedHumanOrExpiryWriteCannotLaterAllow(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
		"read_file": {Mode: "auto", OnTimeout: "allow", AsyncHumanTimeoutSeconds: new(1)},
	}))
	// Recover the two interrupted reviews without starting periodic scans.
	first := submit(t, s, ctx, "read_file").Job
	second := submit(t, s, ctx, "read_file").Job
	testutil.NoError(t, s.Recover(ctx))
	defer s.Close()
	actor := store.Actor{UserID: first.OwnerUserID, SessionHash: "invalid", SessionEpoch: 1}
	if _, err := s.ResolveApprovalForActor(ctx, actor, first.ID, false, device.ApprovalHuman); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("invalid actor: %v", err)
	}
	failure := errors.New("approval storage unavailable")
	writes := &failedApprovalWrite{jobStore: db, err: failure}
	s.db = writes
	if err := s.ResolveApproval(ctx, first.OwnerUserID, first.ID, false, device.ApprovalHuman); !errors.Is(err, failure) {
		t.Fatalf("human decision error: %v", err)
	}
	pending, err := db.GetJob(ctx, second.ID, false)
	testutil.NoError(t, err)
	time.Sleep(time.Until(*pending.ApprovalExpiresAt))
	writes.err = failure
	if err := s.scan(ctx); !errors.Is(err, failure) {
		t.Fatalf("expiry error: %v", err)
	}
	testutil.NoError(t, s.scan(ctx))
	for _, id := range []string{first.ID, second.ID} {
		current, err := db.GetJob(ctx, id, false)
		if err != nil || current.Status != store.JobFailed || current.ApprovalSource != device.ApprovalNone ||
			current.ErrorCode != "internal_error" || len(transport.snapshot()) != 0 {
			t.Fatalf("failed approval remained eligible: %+v, %v", current, err)
		}
	}
}

func TestScanFailsOnlyAbandonedModelJobs(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
		"read_file": {Mode: "auto", OnTimeout: "allow"},
	}))
	entered := make(chan struct{})
	s.cfg.Review = func(ctx context.Context, _ store.ModelRequest) (store.ModelReview, error) {
		close(entered)
		<-ctx.Done()
		return store.ModelReview{}, ctx.Err()
	}
	failure := errors.New("lost create and confirmation replies")
	var lost string
	s.db = &hookStore{jobStore: db,
		createJob: func(ctx context.Context, job store.Job, opts store.JobCreateOptions) (store.Job, device.PolicyDecision, error) {
			created, decision, err := db.CreateJob(ctx, job, opts)
			if err == nil && opts.IdempotencyKey == "lost" && created.ReviewRequired {
				lost = created.ID
				return created, decision, failure
			}
			return created, decision, err
		},
		getJob: func(context.Context, string, bool) (store.Job, error) {
			return store.Job{}, failure
		}}
	testutil.NoError(t, s.Start(t.Context()))
	defer s.Close()
	active := submit(t, s, ctx, "read_file").Job
	testutil.Receive(t, entered, 5*time.Second, "active model request did not start")
	submitLost := func() (View, error) {
		return s.SubmitWithOptions(ctx, fixtureTarget(ctx), "read_file", json.RawMessage(`{"path":"lost.txt"}`), SubmitOptions{IdempotencyKey: "lost"})
	}
	if _, err := submitLost(); !errors.Is(err, failure) {
		t.Fatalf("unconfirmed create error=%v", err)
	}
	retry, err := submitLost()
	testutil.NoError(t, err)
	testutil.Require(t, retry.Job.ID == lost && !retry.Job.ReviewRequired, "retry took ownership of the review")
	rows, err := db.ActiveJobsWithPolicies(ctx)
	testutil.NoError(t, err)
	for _, row := range rows {
		testutil.NoError(t, s.scanJob(ctx, row.Job, row.Policy, row.Job.CreatedAt.Add(time.Minute)))
	}
	current, err := db.GetJob(ctx, active.ID, false)
	testutil.Requiref(t, err == nil && current.Status == store.JobPendingApproval, "active request lost: %s err=%v", current.Status, err)
	current, err = db.GetJob(ctx, lost, false)
	if err != nil || current.Status != store.JobFailed || current.ApprovalSource != device.ApprovalNone || current.ErrorCode != "internal_error" {
		t.Fatalf("unconfirmed job remained eligible: %+v, %v", current, err)
	}
}
