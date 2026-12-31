package jobs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func anotherUser(t *testing.T, db *store.Store) store.User {
	t.Helper()
	user, err := db.CreateUser(context.Background(), store.User{Username: "other", DisplayName: "Other", PasswordHash: "test"})
	testutil.NoError(t, err)
	return user
}

func TestUserJobsApprovalsAndRevocationAreIsolated(t *testing.T) {
	s, db, _, alice, _ := fixture(t)
	bob := anotherUser(t, db)
	bobCall := testGrantForUser(t, db, bob, "bob-grant")
	if _, err := db.CreateDeviceOwned(bobCall, "bob-pc", "private", bob.ID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"pc", "bob-pc"} {
		testutil.NoError(t, db.SetToolPolicies(context.Background(), id, map[string]string{"write_file": "ask"}))
	}
	aliceJob := submit(t, s, alice, "write_file")
	bobJob, err := s.Submit(bobCall, resolveTarget(t, db, bobCall, "bob-pc"), "write_file", json.RawMessage(`{"private":"bob"}`), 30, 0)
	testutil.NoError(t, err)
	if _, err := s.Submit(bobCall, resolveTarget(t, db, alice, "pc"), "read_file", json.RawMessage(`{}`), 30, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("other user's device must not be selectable: %v", err)
	}
	if _, err := s.UserGet(context.Background(), bob.ID, aliceJob.Job.ID, ProgressCursor{}, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-user get: %v", err)
	}
	if _, err := s.UserCancel(context.Background(), bob.ID, aliceJob.Job.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-user cancel: %v", err)
	}
	approvals := toolpolicy.NewApprovalHub(toolpolicy.NewHumanQueue(nil), s)
	if err := approvals.ResolveForUser(context.Background(), bob.ID, aliceJob.Job.ID, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-user approval: %v", err)
	}
	pending, err := approvals.ListForUser(context.Background(), bob.ID)
	if err != nil || len(pending) != 1 || pending[0].ID != bobJob.Job.ID || !strings.Contains(string(pending[0].Args), "bob") {
		t.Fatalf("bob approvals: %+v, %v", pending, err)
	}
	count, err := approvals.CountForUser(context.Background(), bob.ID)
	testutil.Requiref(t, err == nil && count == 1, "bob approval count: %d, %v", count, err)
	audit, err := s.ListPendingAudit(context.Background())
	if err != nil || len(audit) != 2 || len(audit[0].Args) != 0 || len(audit[1].Args) != 0 {
		t.Fatalf("audit exposed approval arguments: %+v, %v", audit, err)
	}
	aliceID := device.CallInfoFrom(alice).OwnerUserID
	testutil.NoError(t, db.RevokeUserTokens(context.Background(), aliceID))
	testutil.NoError(t, s.InvalidateUser(context.Background(), aliceID))
	aliceView, err := s.UserGet(context.Background(), aliceID, aliceJob.Job.ID, ProgressCursor{}, false)
	if err != nil || aliceView.Job.Status != store.JobDenied {
		t.Fatalf("alice's job was not invalidated: %+v, %v", aliceView.Job, err)
	}
	if err := approvals.ResolveForUser(context.Background(), aliceID, aliceJob.Job.ID, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked approval was not hidden: %v", err)
	}
	bobView, err := s.Get(bobCall, bobJob.Job.ID, 0, false)
	if err != nil || bobView.Job.Status != store.JobPendingApproval {
		t.Fatalf("bob's job was affected: %+v, %v", bobView.Job, err)
	}
	testutil.NoError(t, approvals.ResolveForUser(context.Background(), bob.ID, bobJob.Job.ID, true))
	bobView, err = s.Get(bobCall, bobJob.Job.ID, 0, false)
	if err != nil || bobView.Job.Status != store.JobQueued || bobView.Job.ApprovalSource != device.ApprovalHuman {
		t.Fatalf("human approval: %+v, %v", bobView.Job, err)
	}
}

func TestApprovalRejectsRevokedGrantBeforeInvalidation(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	job := submit(t, s, ctx, "write_file")
	revokeTestGrant(t, db, ctx)
	if err := s.ResolveApproval(context.Background(), job.Job.OwnerUserID, job.Job.ID, true, device.ApprovalHuman); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked grant approval was not hidden: %v", err)
	}
}

func TestReusedDeviceCannotInjectOldJobOutput(t *testing.T) {
	s, db, transport, alice, dsn := fixture(t)
	bob := anotherUser(t, db)
	oldTarget := resolveTarget(t, db, alice, "pc")
	job := submitAndDispatch(t, s, alice, "read_file")
	oldOwner, oldHash := transport.owner, transport.hash
	testutil.NoError(t, db.DeleteDeviceOwned(context.Background(), "pc", oldOwner))
	if _, err := db.CreateDeviceOwned(context.Background(), "pc", "replacement", bob.ID); err != nil {
		t.Fatal(err)
	}
	// Simulate the strongest ABA case: the replacement has the same device ID
	// and the same token hash, but belongs to another account.
	rawDB, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	if _, err := rawDB.Exec(`UPDATE devices SET token_hash = $1 WHERE id = 'pc'`, oldHash); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, rawDB.Close())
	transport.owner = bob.ID
	s.JobProgress("pc", bob.ID, 2, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "injected"})
	if events := s.streams.read(job.ID, 0).Events; len(events) != 0 {
		t.Fatalf("other owner injected progress: %+v", events)
	}
	if s.JobResult(context.Background(), "pc", bob.ID, oldHash, 2, job.ID, device.Result{Value: "injected"}, nil) ||
		s.JobResult(context.Background(), "pc", oldOwner, oldHash, 1, job.ID, device.Result{Value: "stale"}, nil) {
		t.Fatal("result from replaced device was accepted")
	}
	if _, err := s.Submit(alice, oldTarget, "read_file", json.RawMessage(`{}`), 30, 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("old owner retained access to reused device: %v", err)
	}
	testutil.NoError(t, s.InvalidateUser(context.Background(), oldOwner))
	for _, frame := range transport.snapshot() {
		testutil.Require(t, frame != "cancel:"+job.ID, "cancel for old owner was sent to replacement")
	}
	view, err := s.UserGet(context.Background(), oldOwner, job.ID, ProgressCursor{}, true)
	if err != nil || view.Job.Status != store.JobCancelled || len(view.Job.ResultJSON) != 0 {
		t.Fatalf("old job survived or accepted output: %+v, %v", view.Job, err)
	}
}

func TestJobResultRechecksUserEpochAtCommit(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	s, transport, ctx := fixtureWithDB(t, db)
	job := submitAndDispatch(t, s, ctx, "read_file")
	calls := 0
	s.db = &hookStore{jobStore: db, completeJob: func(ctx context.Context, id string, completion store.JobCompletion) (store.Job, bool, error) {
		calls++
		if err := db.RevokeUserTokens(ctx, job.OwnerUserID); err != nil {
			return store.Job{}, false, err
		}
		return db.CompleteJob(ctx, id, completion)
	}}
	if !s.JobResult(t.Context(), "pc", transport.owner, transport.hash, 1, job.ID, device.Result{Value: "must not persist"}, nil) {
		t.Fatal("revoked result was not acknowledged")
	}
	view, err := s.UserGet(t.Context(), job.OwnerUserID, job.ID, ProgressCursor{}, true)
	if err != nil || calls != 1 || view.Job.Status != store.JobCancelled || view.Job.ErrorCode != "revoked" || len(view.Job.ResultJSON) != 0 {
		t.Fatalf("stale result committed: %+v, completion calls=%d, err=%v", view.Job, calls, err)
	}
}

func TestCredentialsChangeDoesNotReturnOtherOwnersJobIDs(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	bob := anotherUser(t, db)
	job := submitAndDispatch(t, s, ctx, "read_file")
	ids, err := s.JobCredentialsChanged(context.Background(), "pc", bob.ID)
	testutil.Requiref(t, err == nil && len(ids) == 0, "returned another owner's job ID: %v, %v", ids, err)
	view, err := s.UserGet(context.Background(), job.OwnerUserID, job.ID, ProgressCursor{}, false)
	if err != nil || view.Job.Status != store.JobCancelled {
		t.Fatalf("stale job was not invalidated: %+v, %v", view.Job, err)
	}
}

func TestJobQuotasCannotBeExhaustedByAnotherUser(t *testing.T) {
	const args = `{"path":"file.txt"}`
	for _, tc := range []struct {
		name, policy string
		cfg          Config
	}{
		{name: "pending", policy: "ask", cfg: Config{MaxPendingPerUser: 2}},
		{name: "active", policy: "allow", cfg: Config{MaxActivePerUser: 2}},
		{name: "queued-argument-bytes", policy: "allow", cfg: Config{MaxQueuedArgumentBytesPerUser: 2 * int64(len(args))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, db, transport, alice, _ := fixture(t)
			s := NewService(db, transport, tc.cfg)
			bob := anotherUser(t, db)
			bobCall := testGrantForUser(t, db, bob, "bob-grant")
			if _, err := db.CreateDeviceOwned(bobCall, "bob-pc", "private", bob.ID); err != nil {
				t.Fatal(err)
			}
			testutil.NoError(t, db.SetToolPolicies(alice, "*", map[string]string{"write_file": tc.policy}))
			aliceTarget := resolveTarget(t, db, alice, "pc")
			bobTarget := resolveTarget(t, db, bobCall, "bob-pc")
			for range 2 {
				if _, err := s.Submit(alice, aliceTarget, "write_file", json.RawMessage(args), 30, 0); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Submit(alice, aliceTarget, "write_file", json.RawMessage(args), 30, 0); !errors.Is(err, store.ErrCapacity) {
				t.Fatalf("alice exceeded her %s quota: %v", tc.name, err)
			}
			if _, err := s.Submit(bobCall, bobTarget, "write_file", json.RawMessage(args), 30, 0); err != nil {
				t.Fatalf("alice's quota exhausted bob's capacity: %v", err)
			}
		})
	}
}

func TestSubmitUsesResolvedTarget(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	owner := device.CallInfoFrom(ctx).OwnerUserID
	if _, err := db.CreateDeviceOwned(ctx, "offline-pc", "other owned device", owner); err != nil {
		t.Fatal(err)
	}
	target := resolveTarget(t, db, ctx, "offline-pc")
	job, err := s.Submit(ctx, target, "read_file", json.RawMessage(`{}`), 30, 0)
	if err != nil || job.Job.DeviceID != target.DeviceID || job.Job.DeviceTokenHash != target.TokenHash || job.Job.Status != store.JobQueued {
		t.Fatalf("resolved route: %+v, %v", job.Job, err)
	}
}

func TestRecheckPoliciesStopsOnlyAffectedJobs(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"read_file": "allow"}))
	denied := submit(t, s, ctx, "read_file")
	unaffected := submit(t, s, ctx, "write_file")
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "deny"}))
	testutil.NoError(t, s.RecheckPolicies(ctx, "*", map[string]string{"read_file": "deny"}))
	for _, tc := range []struct {
		id   string
		want store.JobStatus
	}{{denied.Job.ID, store.JobDenied}, {unaffected.Job.ID, store.JobQueued}} {
		view, err := s.Get(ctx, tc.id, 0, false)
		if err != nil || view.Job.Status != tc.want {
			t.Fatalf("job %s: %+v, %v", tc.id, view.Job, err)
		}
	}
}

func TestRecheckPoliciesExpiresChangedApprovalsOnly(t *testing.T) {
	s, db, _, alice, _ := fixture(t)
	bob := anotherUser(t, db)
	bobCall := testGrantForUser(t, db, bob, "bob-grant")
	if _, err := db.CreateDeviceOwned(context.Background(), "bob-pc", "private", bob.ID); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, db.SetToolPolicies(context.Background(), "*", map[string]string{"write_file": "ask"}))
	testutil.NoError(t, db.SetToolPolicies(context.Background(), "bob-pc", map[string]string{"write_file": "ask"}))
	aliceJob := submit(t, s, alice, "write_file")
	bobJob, err := s.Submit(bobCall, resolveTarget(t, db, bobCall, "bob-pc"), "write_file", json.RawMessage(`{}`), 30, 0)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetToolPolicies(context.Background(), "*", map[string]string{"write_file": "allow"}))
	testutil.NoError(t, s.RecheckPolicies(context.Background(), "*", map[string]string{"write_file": "allow"}))
	for _, tc := range []struct {
		ctx  context.Context
		id   string
		want store.JobStatus
	}{{alice, aliceJob.Job.ID, store.JobDenied}, {bobCall, bobJob.Job.ID, store.JobPendingApproval}} {
		view, err := s.Get(tc.ctx, tc.id, 0, false)
		if err != nil || view.Job.Status != tc.want {
			t.Fatalf("job %s: %+v, %v", tc.id, view.Job, err)
		}
	}
}

func TestRecheckApprovalRereadsPolicyAtTransition(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "ask"}))
	job := submit(t, s, ctx, "write_file")
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "allow"}))
	changed := false
	s.db = &hookStore{jobStore: db, terminateUnauthorizedJob: func(ctx context.Context, id, owner, grant string, revision int64) (store.Job, bool, error) {
		if !changed {
			changed = true
			if err := db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "ask"}); err != nil {
				return store.Job{}, false, err
			}
		}
		return db.TerminateUnauthorizedJob(ctx, id, owner, grant, revision)
	}}
	testutil.NoError(t, s.RecheckPolicies(ctx, "*", map[string]string{"write_file": "allow"}))
	view, err := s.Get(ctx, job.Job.ID, 0, false)
	if err != nil || !changed || view.Job.Status != store.JobPendingApproval {
		t.Fatalf("new policy was not respected: %+v, changed=%v, err=%v", view.Job, changed, err)
	}
}
