package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCleanupExpiredToolCalls(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	owner := bootstrapTestAdmin(t, s)
	now := time.Now()
	call := ToolCall{
		ID: "call_expired", OwnerUserID: owner.ID, ToolName: "ping", AuthType: "oauth",
		GrantID: "grant", ClientID: "client", RequestID: "expired",
		CreatedAt: now.Add(-time.Hour), ExpiresAt: now,
	}
	testutil.NoError(t, s.InsertToolCall(ctx, call))
	call.ID, call.RequestID, call.ExpiresAt = "call_live", "live", now.Add(time.Hour)
	testutil.NoError(t, s.InsertToolCall(ctx, call))
	testutil.NoError(t, s.Cleanup(ctx))
	var id string
	var count int
	testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*), MIN(call_id) FROM tool_call_history`).Scan(&count, &id))
	testutil.Requiref(t, count == 1 && id == call.ID, "cleanup retained %d calls, first ID %q", count, id)
}

func TestCleanupExpiredSessionsInBatches(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	now := time.Now().UTC()
	alice := sessionTestUser(t, s, "alice")
	tx, err := s.db.BeginTx(ctx, nil)
	testutil.NoError(t, err)
	defer tx.Rollback()
	for i := 0; i < 2*expiredCleanupBatchSize+5; i++ {
		mustExec(t, tx, `INSERT INTO console_sessions
			(session_hash, user_id, auth_method, session_epoch, reauthenticated_at, created_at, last_seen_at, expires_at)
			VALUES ($1,$2,'password',1,$3,$3,$3,$3)`, fmt.Sprintf("expired-%04d", i), alice.ID, now.Add(-time.Hour).UnixNano())
	}
	for _, id := range []string{"active", "revoked"} {
		mustExec(t, tx, `INSERT INTO console_sessions
			(session_hash, user_id, auth_method, session_epoch, reauthenticated_at, created_at, last_seen_at, expires_at)
			VALUES ($1,$2,'password',1,$3,$3,$3,$4)`, id, alice.ID, now.UnixNano(), now.Add(time.Hour).UnixNano())
	}
	mustExec(t, tx, `UPDATE console_sessions SET revoked_at = $1 WHERE session_hash = 'revoked'`, now.UnixNano())
	testutil.NoError(t, tx.Commit())
	testutil.NoError(t, s.Cleanup(ctx))
	var id string
	if err := s.db.QueryRowContext(ctx, `SELECT session_hash FROM console_sessions`).Scan(&id); err != nil || id != "active" {
		t.Fatalf("cleanup retained %q, err=%v", id, err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM console_sessions`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("remaining sessions=%d err=%v", count, err)
	}
}

func TestCleanupKeepsCommittedBatchesOnError(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	now := time.Now().UTC()
	alice := sessionTestUser(t, s, "alice")
	tx, err := s.db.BeginTx(ctx, nil)
	testutil.NoError(t, err)
	defer tx.Rollback()
	for i := 0; i <= expiredCleanupBatchSize; i++ {
		id := fmt.Sprintf("expired-%04d", i)
		expires := now.Add(-time.Hour).Add(time.Duration(i) * time.Second).UnixNano()
		mustExec(t, tx, `INSERT INTO console_sessions
			(session_hash, user_id, auth_method, session_epoch, reauthenticated_at, created_at, last_seen_at, expires_at)
			VALUES ($1,$2,'password',1,$3,$3,$3,$3)`, id, alice.ID, expires)
	}
	testutil.NoError(t, tx.Commit())
	mustExec(t, s.db, `CREATE FUNCTION fail_session_delete() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF (SELECT COUNT(*) FROM console_sessions) = 1 THEN RAISE EXCEPTION 'injected cleanup failure'; END IF;
			RETURN NULL;
		END $$`)
	mustExec(t, s.db, `CREATE TRIGGER fail_session_delete BEFORE DELETE ON console_sessions FOR EACH STATEMENT EXECUTE FUNCTION fail_session_delete()`)
	testutil.Require(t, s.Cleanup(ctx) != nil, "cleanup succeeded despite injected failure")
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM console_sessions`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("completed batch was not committed: remaining=%d err=%v", count, err)
	}
	mustExec(t, s.db, `DROP TRIGGER fail_session_delete ON console_sessions`)
	testutil.NoError(t, s.Cleanup(ctx))
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM console_sessions`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("cleanup did not resume: remaining=%d err=%v", count, err)
	}
}

func TestExpiredCodeOnlyGrantCleanupPreservesAcceptedJobResult(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, s *Store, base Job) {
		ctx := t.Context()
		grant := jobTestGrant(t, s, base.OwnerUserID, "long-job", "")
		unreferenced := jobTestGrant(t, s, base.OwnerUserID, "unused", "")
		base.AuthType, base.GrantID, base.ClientID = "oauth", grant.GrantID, grant.ClientID
		base.UserEpoch, base.TokenEpoch = grant.UserEpoch, grant.Epoch
		base.TimeoutSeconds = 7200
		job := mustCreateJob(t, s, base, jobOptions())
		running, err := s.StartJob(ctx, job.ID, job.DeviceID, 1)
		if err != nil || running.Status != JobRunning {
			t.Fatalf("start job: %s, %v", running.Status, err)
		}
		// Age both Grants beyond the JWT retention tail during the running job.
		expired := time.Now().Add(-70 * time.Minute).UnixNano()
		mustExec(t, s.db, `UPDATE oauth_grants SET access_valid_until = $1, absolute_expires_at = $1`, expired)
		mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = 1`)
		if err := s.Register(ctx, cimdTestClient("new"), 1); !errors.Is(err, ErrLimit) {
			t.Fatalf("registration should protect the running job's client: %v", err)
		}
		testutil.NoError(t, s.Cleanup(ctx))
		if _, changed, err := s.RevokeOAuthGrantByID(ctx, unreferenced.GrantID, unreferenced.ClientID); err != nil || changed {
			t.Fatalf("unreferenced expired grant should be deleted, revoked = %t, err = %v", changed, err)
		}
		result := []byte(`{"content":"done"}`)
		completed, changed, err := s.CompleteJob(ctx, running.ID, completionForJob(running, JobSucceeded, result))
		if err != nil || !changed || completed.Status != JobSucceeded || !equalJobJSON(completed.ResultJSON, result) {
			t.Fatalf("complete running job: status = %s, reason = %s, payload = %s, err = %v", completed.Status, completed.ErrorCode, completed.ResultJSON, err)
		}
		testutil.NoError(t, s.Cleanup(ctx))
		if _, changed, err := s.RevokeOAuthGrantByID(ctx, grant.GrantID, grant.ClientID); err != nil || changed {
			t.Fatalf("expired grant of terminal job should be deleted, revoked = %t, err = %v", changed, err)
		}
	})
}

func TestRevokedGrantCleanupKeepsPendingJobRevoked(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	owner, err := s.BootstrapAdmin(ctx, User{Username: "admin", DisplayName: "Administrator", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	token, err := s.CreateDeviceOwned(ctx, "agent", "Agent", owner.ID)
	testutil.NoError(t, err)
	testutil.NoError(t, s.SetToolPolicies(ctx, "*", map[string]string{"read_file": "ask"}))
	client := Client{ID: "client", Name: "Workflow", AuthMethod: "none",
		RedirectURIs: []string{"https://example.com/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}}
	testutil.NoError(t, s.Register(ctx, client, 10))
	grant := jobTestGrant(t, s, owner.ID, "workflow", "workflow-refresh")
	unreferenced := jobTestGrant(t, s, owner.ID, "unreferenced", "unreferenced-refresh")
	pending, decision, err := s.CreateJob(ctx, Job{
		DeviceID: "agent", DeviceTokenHash: deviceTokenHash(token), ToolName: "read_file", GrantID: grant.GrantID, ClientID: grant.ClientID,
		OwnerUserID: grant.UserID, UserEpoch: grant.UserEpoch, TokenEpoch: grant.Epoch, AuthType: "oauth",
		TimeoutSeconds: 60, ArgsJSON: []byte(`{"path":"file"}`),
	}, JobCreateOptions{
		RetentionTTL: time.Hour, MaxPending: 1, MaxActive: 1,
		MaxArgsBytes: 1024, MaxQueuedArgumentBytes: 1024,
		MaxPendingPerUser: 1, MaxActivePerUser: 1, MaxQueuedArgumentBytesPerUser: 1024,
	})
	if err != nil || pending.Status != JobPendingApproval || decision.Mode != device.ModeAsk {
		t.Fatalf("create pending job: %+v, %+v, %v", pending, decision, err)
	}
	for _, g := range []Grant{grant, unreferenced} {
		if userID, revoked, err := s.RevokeOAuthGrantByID(ctx, g.GrantID, g.ClientID); err != nil || !revoked || userID != owner.ID {
			t.Fatalf("revoke grant %q: user=%q revoked=%v err=%v", g.GrantID, userID, revoked, err)
		}
	}
	expired := time.Now().Add(-maxAccessTokenTTL - time.Hour).UnixNano()
	mustExec(t, s.db, `UPDATE oauth_grants SET absolute_expires_at = $1`, expired)
	testutil.NoError(t, s.Cleanup(ctx))
	if err := authenticateTestGrant(ctx, s, grant); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked grant became usable during pending job approval: %v", err)
	}
	for _, table := range []string{"oauth_grants", "oauth_refresh_tokens"} {
		var count int
		var id string
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(grant_id), '') FROM `+table).Scan(&count, &id); err != nil ||
			count != 1 || id != grant.GrantID {
			t.Fatalf("%s retained %d rows with grant %q, want grant %q: %v", table, count, id, grant.GrantID, err)
		}
	}
	approval := approvalForJob(pending)
	if denied, changed, err := s.ResolveJobApproval(ctx, pending.ID, approval); err != nil || !changed ||
		denied.Status != JobDenied || denied.ApprovalSource != device.ApprovalNone || denied.ErrorCode != "revoked" {
		t.Fatalf("approve revoked job: changed=%v, err=%v", changed, err)
	}
	approval.Approve = false
	if _, changed, err := s.ResolveJobApproval(ctx, pending.ID, approval); err != nil || changed {
		t.Fatalf("revoked approval resolved twice: changed=%v, err=%v", changed, err)
	}
	testutil.NoError(t, s.Cleanup(ctx))
	for _, table := range []string{"oauth_grants", "oauth_refresh_tokens"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s retained %d rows after job finished: %v", table, count, err)
		}
	}
}

func TestPostgresCleanupLocking(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	db := s.db

	client := Client{ID: "cleanup-client", Name: "Cleanup", AuthMethod: "none",
		RedirectURIs: []string{"https://example.com/callback"}, GrantTypes: []string{"authorization_code"}}
	testutil.NoError(t, s.Register(ctx, client, 10))
	flow := Flow{ClientID: client.ID, RedirectURI: client.RedirectURIs[0], Challenge: "challenge",
		Resource: "https://mcp.example.com/mcp", BindingHash: "binding", Nonce: "nonce"}
	for _, id := range []string{"locked", "unlocked"} {
		flow.ID = id
		testutil.NoError(t, s.SaveFlow(ctx, flow))
	}
	mustExec(t, db, `UPDATE oauth_auth_flows SET expires_at = $1`, time.Now().Add(-time.Minute).UnixNano())
	lock := holdJobGateLock(t, s)
	defer lock.Rollback()
	if _, err := lock.ExecContext(ctx, `UPDATE oauth_auth_flows SET state = state WHERE id = 'locked'`); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	err := s.Cleanup(short)
	cancel()
	testutil.Requiref(t, err == nil, "expired cleanup waited for the authorization gate or a locked flow: %v", err)
	var count int
	var id string
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MIN(id), '') FROM oauth_auth_flows`).Scan(&count, &id); err != nil ||
		count != 1 || id != "locked" {
		t.Fatalf("unexpected retained flows: count=%d id=%q err=%v", count, id, err)
	}
	testutil.NoError(t, lock.Rollback())
	testutil.NoError(t, s.Cleanup(ctx))
	if err := db.QueryRowContext(ctx, `SELECT id FROM oauth_auth_flows`).Scan(&id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("previously locked flow was not cleaned: %v", err)
	}

	flow.ID = "unused-client-flow"
	testutil.NoError(t, s.SaveFlow(ctx, flow))
	mustExec(t, db, `UPDATE oauth_clients SET created_at = $1 WHERE client_id = $2`,
		time.Now().Add(-25*time.Hour).UnixNano(), client.ID)
	lock = holdJobGateLock(t, s)
	defer lock.Rollback()
	waitForLock := jobLockWaitProbe(t, s, lock)
	result := make(chan error, 1)
	go func() { result <- s.Cleanup(ctx) }()
	waitForLock()
	testutil.NoError(t, lock.Rollback())
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if _, err := s.FlowByID(ctx, flow.ID, flow.BindingHash); err != nil {
		t.Fatalf("cleanup interrupted a pending login: %v", err)
	}
	mustExec(t, db, `UPDATE oauth_auth_flows SET expires_at = 1 WHERE id = $1`, flow.ID)
	testutil.NoError(t, s.Cleanup(ctx))
	if _, err := s.Client(ctx, client.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unused client was not cleaned: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT id FROM oauth_auth_flows WHERE id = $1`, flow.ID).Scan(&id); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("unused client's flow was not cleaned: %v", err)
	}
}
