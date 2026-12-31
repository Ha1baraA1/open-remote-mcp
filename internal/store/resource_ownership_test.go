package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func ownedUsers(t *testing.T, db *Store) (User, User) {
	t.Helper()
	ctx := context.Background()
	alice, err := db.BootstrapAdmin(ctx, User{Username: "alice", DisplayName: "Alice", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	bob, err := db.CreateUser(ctx, User{Username: "bob", DisplayName: "Bob"})
	testutil.NoError(t, err)
	return alice, bob
}

func ownedPAT(t *testing.T, db *Store, user User, ids ...string) (AccessToken, string, device.CallInfo) {
	t.Helper()
	scope := device.AllDevicesScope()
	if len(ids) > 0 {
		scope = device.SelectedDevicesScope(ids...)
	}
	token, raw, err := db.CreateAccessToken(t.Context(), CreateAccessTokenInput{Name: "test", OwnerUserID: user.ID,
		ExpectedUserEpoch: user.TokenEpoch, DeviceScope: scope})
	testutil.NoError(t, err)
	return token, raw, device.CallInfo{ClientID: PATClientPrefix + token.ID, GrantID: token.GrantID,
		OwnerUserID: user.ID, UserEpoch: token.UserEpoch, TokenEpoch: token.Epoch, AuthType: "pat",
		DeviceScope: token.DeviceScope}
}

func ownedJobInput(target device.ResolvedTarget, call device.CallInfo) Job {
	return Job{DeviceID: target.DeviceID, ToolName: "read_file", ArgsJSON: json.RawMessage(`{}`),
		GrantID: call.GrantID, ClientID: call.ClientID, OwnerUserID: call.OwnerUserID, AuthType: call.AuthType,
		UserEpoch: call.UserEpoch, TokenEpoch: call.TokenEpoch, DeviceTokenHash: target.TokenHash, TimeoutSeconds: 30}
}

func TestOwnedResourcePoliciesAndDispatch(t *testing.T) {
	db := postgresTestStore(t)
	ctx := context.Background()
	alice, bob := ownedUsers(t, db)
	if _, err := db.CreateDeviceOwned(ctx, "alice-pc", "Alice", alice.ID); err != nil {
		t.Fatal(err)
	}
	bobToken, err := db.CreateDeviceOwned(ctx, "bob-pc", "Bob", bob.ID)
	testutil.NoError(t, err)
	deviceRow, err := db.DeviceOwned(ctx, "alice-pc", alice.ID)
	testutil.Requiref(t, err == nil && deviceRow.OwnerUserID == alice.ID, "device owner: %+v, %v", deviceRow, err)
	if _, err := db.DeviceOwned(ctx, "alice-pc", bob.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user read: %v", err)
	}
	if err := db.DeleteDeviceOwned(ctx, "alice-pc", bob.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user delete: %v", err)
	}
	if _, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{Name: "bad", OwnerUserID: alice.ID,
		ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: device.SelectedDevicesScope("bob-pc")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user PAT: %v", err)
	}
	_, _, call := ownedPAT(t, db, alice, "alice-pc")
	aliceTarget := device.ResolvedTarget{DeviceID: "alice-pc", OwnerUserID: alice.ID, TokenHash: deviceRow.TokenHash}
	bobTarget := device.ResolvedTarget{DeviceID: "bob-pc", OwnerUserID: bob.ID, TokenHash: deviceTokenHash(bobToken)}
	if decision, err := db.EvaluateToolCall(ctx, bobTarget, "read_file", call); err != nil || decision.Mode != device.ModeDeny ||
		decision.Source != device.SourceAuthGate || decision.DenyReason != "device_changed" {
		t.Fatalf("cross-user policy: %+v, %v", decision, err)
	}
	if err := db.SetToolPoliciesOwned(ctx, "alice-pc", map[string]string{"read_file": "ask"}, bob.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user device policy: %v", err)
	}
	testutil.NoError(t, db.SetToolPoliciesOwned(ctx, "alice-pc", map[string]string{"read_file": "allow"}, alice.ID))
	input := ownedJobInput(aliceTarget, call)
	options := JobCreateOptions{QueueTTL: time.Minute, RetentionTTL: time.Hour,
		MaxPending: 4, MaxActive: 4, MaxArgsBytes: 1024, MaxQueuedArgumentBytes: 4096,
		MaxPendingPerUser: 4, MaxActivePerUser: 4, MaxQueuedArgumentBytesPerUser: 4096}
	job, decision, err := db.CreateJob(ctx, input, options)
	testutil.Requiref(t, err == nil && job.Status == JobQueued && decision.Mode == device.ModeAllow, "create queued job: %+v, %+v, %v", job, decision, err)
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "deny"}))
	if decision, err := db.EvaluateToolCall(ctx, aliceTarget, "read_file", call); err != nil || decision.Mode != device.ModeDeny ||
		decision.Source != device.SourceHubGlobal {
		t.Fatalf("global deny: %+v, %v", decision, err)
	}
	if err := db.SetToolPoliciesOwned(ctx, "alice-pc", map[string]string{"read_file": "ask"}, alice.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("weakened global deny: %v", err)
	}
	rows, err := db.ActiveJobsWithPolicies(ctx)
	if err != nil || len(rows) != 1 || rows[0].Job.ID != job.ID || rows[0].Policy.Mode != device.ModeDeny ||
		rows[0].Policy.Source != device.SourceHubGlobal {
		t.Fatalf("scheduler global deny: %+v, %v", rows, err)
	}
	if denied, err := db.StartJob(ctx, job.ID, job.DeviceID, 1); !errors.Is(err, ErrDenied) || denied.Status != JobDenied {
		t.Fatalf("dispatch after global deny: %+v, %v", denied, err)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "allow"}))
	job, decision, err = db.CreateJob(ctx, input, options)
	if err != nil || job.Status != JobQueued || decision.Mode != device.ModeAllow {
		t.Fatalf("enqueue before device reuse: %+v, %+v, %v", job, decision, err)
	}
	testutil.NoError(t, db.DeleteDeviceOwned(ctx, "alice-pc", alice.ID))
	if _, err := db.CreateDeviceOwned(ctx, "alice-pc", "New owner", bob.ID); err != nil {
		t.Fatal(err)
	}
	if decision, err := db.EvaluateToolCall(ctx, aliceTarget, "read_file", call); err != nil || decision.Mode != device.ModeDeny ||
		decision.Source != device.SourceAuthGate || decision.DenyReason != "device_changed" {
		t.Fatalf("device ID reuse: %+v, %v", decision, err)
	}
	if denied, err := db.StartJob(ctx, job.ID, job.DeviceID, 1); !errors.Is(err, ErrDenied) || denied.Status != JobDenied {
		t.Fatalf("dispatch after owner change: %+v, %v", denied, err)
	}
}

func TestOwnedPATQuotaAndEpochFences(t *testing.T) {
	db := postgresTestStore(t)
	ctx := context.Background()
	alice, bob := ownedUsers(t, db)
	if _, err := db.CreateDeviceOwned(ctx, "pc", "Alice", alice.ID); err != nil {
		t.Fatal(err)
	}
	token, raw, call := ownedPAT(t, db, alice, "pc")
	previous, _, previousCall := ownedPAT(t, db, bob)
	testutil.NoError(t, db.AuthenticateCall(ctx, call))
	if _, _, _, err := db.RotateAccessTokenOwned(ctx, token.ID, bob.ID, bob.TokenEpoch); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user rotate: %v", err)
	}
	if _, err := db.RevokeAccessTokenOwned(ctx, token.ID, bob.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user revoke: %v", err)
	}
	testutil.NoError(t, db.RevokeUserTokens(ctx, alice.ID))
	if _, err := db.AuthenticateAccessToken(ctx, HashPAT(raw)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked PAT: %v", err)
	}
	if err := db.AuthenticateCall(ctx, call); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked identity: %v", err)
	}
	if err := db.AuthenticateCall(ctx, previousCall); err != nil {
		t.Fatalf("other user's PAT after user revocation: %v", err)
	}
	if _, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{Name: "stale", OwnerUserID: alice.ID,
		ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: device.AllDevicesScope()}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale user epoch: %v", err)
	}
	alice.TokenEpoch++
	for i := 0; i < maxActiveAccessTokensPerUser; i++ {
		_, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{Name: fmt.Sprintf("pat-%d", i), OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: device.AllDevicesScope()})
		testutil.Requiref(t, err == nil, "PAT %d: %v", i, err)
	}
	if _, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{Name: "over-limit", OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: device.AllDevicesScope()}); !errors.Is(err, ErrLimit) {
		t.Fatalf("user quota: %v", err)
	}
	testutil.NoError(t, db.RevokeAll(ctx))
	if err := db.AuthenticateCall(ctx, previousCall); !errors.Is(err, ErrInvalid) {
		t.Fatalf("globally revoked identity: %v", err)
	}
	fresh, _, freshCall := ownedPAT(t, db, bob)
	if fresh.Epoch != previous.Epoch+1 {
		t.Fatalf("new PAT has epoch %d, want %d", fresh.Epoch, previous.Epoch+1)
	}
	if err := db.AuthenticateCall(ctx, freshCall); err != nil {
		t.Fatalf("new PAT after global revocation: %v", err)
	}
	freshCall.TokenEpoch = previous.Epoch
	if err := db.AuthenticateCall(ctx, freshCall); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale global epoch: %v", err)
	}
}

func TestOwnedPATCreationWaitsForRevocation(t *testing.T) {
	db := postgresTestStore(t)
	ctx := t.Context()
	alice, _ := ownedUsers(t, db)
	lock := holdJobGateLock(t, db)
	defer lock.Rollback()
	if _, err := revokeUserTokensTx(ctx, lock, alice.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	waitForLock := jobLockWaitProbe(t, db, lock)
	result := make(chan error, 1)
	go func() {
		_, _, err := db.CreateAccessToken(ctx, CreateAccessTokenInput{Name: "in-flight", OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: device.AllDevicesScope()})
		result <- err
	}()
	waitForLock()
	testutil.NoError(t, lock.Commit())
	if err := <-result; !errors.Is(err, ErrInvalid) {
		t.Fatalf("creation after concurrent revocation: %v", err)
	}
}

func TestOwnedPATConcurrentQuota(t *testing.T) {
	db := postgresTestStore(t)
	alice, _ := ownedUsers(t, db)
	const attempts = maxActiveAccessTokensPerUser + 8
	results := make(chan error, attempts)
	for i := 0; i < attempts; i++ {
		go func(i int) {
			_, _, err := db.CreateAccessToken(context.Background(), CreateAccessTokenInput{
				Name: fmt.Sprintf("pat-%d", i), OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch, DeviceScope: device.AllDevicesScope(),
			})
			results <- err
		}(i)
	}
	created := 0
	for i := 0; i < attempts; i++ {
		err := <-results
		if err == nil {
			created++
		} else if !errors.Is(err, ErrLimit) {
			t.Errorf("creation failed unexpectedly: %v", err)
		}
	}
	testutil.Requiref(t, created == maxActiveAccessTokensPerUser, "created %d tokens, want %d", created, maxActiveAccessTokensPerUser)
}

func TestOwnedJobsQuotaApprovalAndPolicyCAS(t *testing.T) {
	db := postgresTestStore(t)
	ctx := context.Background()
	alice, bob := ownedUsers(t, db)
	for _, item := range []struct {
		id   string
		user User
	}{{"alice-pc", alice}, {"bob-pc", bob}} {
		if _, err := db.CreateDeviceOwned(ctx, item.id, "test", item.user.ID); err != nil {
			t.Fatal(err)
		}
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "ask"}))
	makeJob := func(user User, id string) Job {
		t.Helper()
		_, _, call := ownedPAT(t, db, user, id)
		dev, err := db.DeviceOwned(ctx, id, user.ID)
		testutil.NoError(t, err)
		return ownedJobInput(device.ResolvedTarget{DeviceID: id, OwnerUserID: user.ID, TokenHash: dev.TokenHash}, call)
	}
	opt := JobCreateOptions{QueueTTL: time.Minute, RetentionTTL: time.Hour,
		MaxPending: 4, MaxActive: 4, MaxArgsBytes: 1024, MaxQueuedArgumentBytes: 4096,
		MaxPendingPerUser: 1, MaxActivePerUser: 1, MaxQueuedArgumentBytesPerUser: 1024}
	aliceInput, bobInput := makeJob(alice, "alice-pc"), makeJob(bob, "bob-pc")
	aliceJob, decision, err := db.CreateJob(ctx, aliceInput, opt)
	if err != nil || aliceJob.Status != JobPendingApproval || decision.Mode != device.ModeAsk {
		t.Fatalf("create Alice's pending job: %+v, %+v, %v", aliceJob, decision, err)
	}
	if _, _, err := db.CreateJob(ctx, aliceInput, opt); !errors.Is(err, ErrCapacity) {
		t.Fatalf("per-user job quota: %v", err)
	}
	bobJob, decision, err := db.CreateJob(ctx, bobInput, opt)
	if err != nil || bobJob.Status != JobPendingApproval || decision.Mode != device.ModeAsk {
		t.Fatalf("other user quota: %+v, %+v, %v", bobJob, decision, err)
	}
	if count, err := db.PendingJobCountOwned(ctx, alice.ID); err != nil || count != 1 {
		t.Fatalf("approval count %d: %v", count, err)
	}
	if previews, err := db.PendingJobPreviewsOwned(ctx, 128, bob.ID); err != nil || len(previews) != 1 || previews[0].ID != bobJob.ID {
		t.Fatalf("approval previews: %+v, %v", previews, err)
	}
	if list, err := db.ListJobs(ctx, JobFilter{OwnerUserID: alice.ID}); err != nil || len(list.Jobs) != 1 || list.Jobs[0].ID != aliceJob.ID {
		t.Fatalf("job list: %+v, %v", list, err)
	}
	approval := approvalForJob(aliceJob)
	approval.OwnerUserID = bob.ID
	if _, changed, err := db.ResolveJobApproval(ctx, aliceJob.ID, approval); err != nil || changed {
		t.Fatalf("cross-user approval: %v, %v", changed, err)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "deny"}))
	if denied, changed, err := db.ResolveJobApproval(ctx, aliceJob.ID, approvalForJob(aliceJob)); err != nil || !changed ||
		denied.Status != JobDenied || denied.ApprovalSource != device.ApprovalNone {
		t.Fatalf("approval after global deny: %v", err)
	}
	if _, changed, err := db.TerminateUnauthorizedJob(ctx, aliceJob.ID, alice.ID, aliceJob.GrantID, aliceJob.Revision); err != nil || changed {
		t.Fatalf("CAS ignored deny: %v, %v", changed, err)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "ask"}))
	aliceJob = mustCreateJob(t, db, aliceInput, opt)
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"read_file": "allow", "write_file": "deny"}))
	if obsolete, changed, err := db.TerminateUnauthorizedJob(ctx, aliceJob.ID, alice.ID, aliceJob.GrantID, aliceJob.Revision); err != nil || !changed ||
		obsolete.Status != JobDenied || obsolete.ErrorCode != "policy_changed" {
		t.Fatalf("policy CAS: %+v, %v, %v", obsolete, changed, err)
	}
	testutil.NoError(t, db.RevokeUserTokens(ctx, bob.ID))
	if denied, changed, err := db.ResolveJobApproval(ctx, bobJob.ID, approvalForJob(bobJob)); err != nil || !changed ||
		denied.Status != JobDenied || denied.ApprovalSource != device.ApprovalNone || denied.ErrorCode != "revoked" {
		t.Fatalf("approval after user revocation: %v", err)
	}
}

func TestGlobalPolicyRechecksAdminSession(t *testing.T) {
	db := postgresTestStore(t)
	ctx := context.Background()
	alice, bob := ownedUsers(t, db)
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, "alice-session", alice.ID, "password", alice.SessionEpoch, time.Hour))
	actor := Actor{UserID: alice.ID, SessionHash: "alice-session", SessionEpoch: alice.SessionEpoch}
	mustExec(t, db.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`, time.Now().Add(-time.Hour).UnixNano(), actor.SessionHash)
	if err := savePolicies(t, db, DeviceRef{ID: "*"}, actor, map[string]ToolRule{"read_file": {Mode: "ask"}}); err != nil {
		t.Fatalf("ordinary admin policy must not require reauth: %v", err)
	}
	testutil.NoError(t, db.SetUserPassword(ctx, bob.ID, "test-hash"))
	testutil.NoError(t, db.SetUserRole(ctx, bob.ID, "admin"))
	testutil.NoError(t, db.SetUserRole(ctx, alice.ID, "user"))
	if err := savePolicies(t, db, DeviceRef{ID: "*"}, actor, map[string]ToolRule{"read_file": {Mode: "deny"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("demoted admin changed policy: %v", err)
	}
	policies, err := db.ToolPolicies(ctx)
	want := ToolPolicy{DeviceID: "*", ToolName: "read_file", ToolRule: ToolRule{Mode: "ask"}}
	testutil.Requiref(t, err == nil && len(policies) == 1 && policies[0] == want, "policies after rejected change: %+v, %v", policies, err)
}
