package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestActiveJobsExplainUsesPartialIndex(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	ctx := t.Context()
	refresh := "plan-refresh"
	grant := jobTestGrant(t, db, base.OwnerUserID, "active-plan", refresh)
	oauth := base
	oauth.AuthType, oauth.ClientID, oauth.GrantID = "oauth", grant.ClientID, grant.GrantID
	for range 3 {
		next := refresh + "-next"
		if _, err := db.RotateRefresh(ctx, refresh, next, grant.ClientID, grant.Resource, time.Minute); err != nil {
			t.Fatal(err)
		}
		refresh = next
	}
	const activeCount = 200
	for i := 0; i < activeCount; i++ {
		input := base
		if i%2 == 0 {
			input = oauth
		}
		if i%4 < 2 {
			input = testJob(input, JobPendingApproval)
		}
		mustCreateJob(t, db, input, jobOptions())
	}
	now := time.Now().UnixNano()
	mustExec(t, db.db, `INSERT INTO tool_jobs
		(job_id, owner_user_id, device_id, tool_name, args_json, args_bytes, status, auth_type,
		grant_id, client_id, token_epoch, user_epoch, request_id, timeout_seconds, created_at, finished_at, expires_at)
		SELECT 'job_retained_' || i, $1, $2, $3, '{}', 2, 'succeeded', $4,
			$5, $6, $7, $8, 'history', 1, $9, $9, $10 FROM generate_series(1, 5000) AS i`,
		base.OwnerUserID, base.DeviceID, base.ToolName, base.AuthType, base.GrantID, base.ClientID,
		base.TokenEpoch, base.UserEpoch, now, now+int64(time.Hour))
	mustExec(t, db.db, `ANALYZE tool_jobs`)

	rows, err := db.db.QueryContext(ctx, `EXPLAIN (ANALYZE, BUFFERS) `+activeJobPolicyQuery, now)
	testutil.NoError(t, err)
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		testutil.NoError(t, rows.Scan(&line))
		plan.WriteString(line + "\n")
	}
	testutil.NoError(t, rows.Err())
	if strings.Contains(plan.String(), "SubPlan") || !strings.Contains(plan.String(), "tool_jobs_active_idx") {
		t.Fatalf("unexpected active job plan:\n%s", plan.String())
	}
	active, err := db.ActiveJobsWithPolicies(ctx)
	if err != nil || len(active) != activeCount {
		t.Fatalf("active join returned %d jobs: %v", len(active), err)
	}
}

func TestCompleteJobSharedLockAllowsConcurrentResultsAndPause(t *testing.T) {
	db := postgresTestStore(t)
	db.db.SetMaxOpenConns(24)
	base := prepareJobTestStore(t, db)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	const writers = 16
	jobs := make([]Job, writers)
	for i := range jobs {
		queued := mustCreateJob(t, db, base, jobOptions())
		started, err := db.StartJob(ctx, queued.ID, queued.DeviceID, writers)
		testutil.NoError(t, err)
		jobs[i] = started
	}

	lock, err := db.db.BeginTx(ctx, nil)
	testutil.NoError(t, err)
	defer lock.Rollback()
	if _, err := lock.ExecContext(ctx, `SELECT job_id FROM tool_jobs WHERE status = 'running' ORDER BY job_id FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	var blocker int
	testutil.NoError(t, lock.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker))
	payload := json.RawMessage(`{"output":"` + strings.Repeat("x", 2<<20) + `"}`)
	type result struct {
		status  JobStatus
		changed bool
		err     error
	}
	results := make(chan result, writers)
	for _, job := range jobs {
		go func() {
			finished, changed, err := db.CompleteJob(ctx, job.ID, completionForJob(job, JobSucceeded, payload))
			results <- result{finished.Status, changed, err}
		}()
	}
	waitForPostgresJobs(t, ctx, db, writers, `SELECT COUNT(*) FROM pg_stat_activity
		WHERE $1 = ANY(pg_blocking_pids(pid))`, blocker)

	paused := make(chan error, 1)
	go func() { paused <- db.SetPaused(ctx, true) }()
	waitForPostgresJobs(t, ctx, db, 1, `SELECT COUNT(*) FROM pg_locks
		WHERE locktype = 'advisory' AND classid = ($1::bigint & 4294967295)::oid
		AND objid = $2 AND mode = 'ExclusiveLock' AND NOT granted`, int64(db.lockNamespace), int32(lockAuthzGate))
	testutil.NoError(t, lock.Commit())
	for i := 0; i < writers; i++ {
		select {
		case got := <-results:
			if got.err != nil || !got.changed || got.status != JobSucceeded {
				t.Fatalf("completion status=%s changed=%v err=%v", got.status, got.changed, got.err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err := <-paused; err != nil {
		t.Fatal(err)
	}
	var saved int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_jobs
		WHERE status = 'succeeded' AND result_bytes = $1 AND result_json IS NOT NULL
		AND args_json = '{}' AND args_preview_json IS NULL`, len(payload)).Scan(&saved); err != nil || saved != writers {
		t.Fatalf("committed results=%d err=%v", saved, err)
	}
}

func TestPostgresJobHotPathsUnderConcurrentRevocation(t *testing.T) {
	db := postgresTestStore(t)
	db.db.SetMaxOpenConns(24)
	base := prepareJobTestStore(t, db)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	other, err := db.CreateUser(ctx, User{Username: "other", DisplayName: "Other", PasswordHash: "test"})
	testutil.NoError(t, err)
	if _, err := db.CreateDeviceOwned(ctx, "device-b", "Test device", other.ID); err != nil {
		t.Fatal(err)
	}
	dev, err := db.Device(ctx, "device-b")
	testutil.NoError(t, err)
	token := jobTestToken(t, db, other.ID, other.TokenEpoch)
	concurrent := base
	concurrent.DeviceID, concurrent.DeviceTokenHash, concurrent.OwnerUserID = dev.ID, dev.TokenHash, other.ID
	concurrent.GrantID, concurrent.ClientID, concurrent.UserEpoch = token.GrantID, PATClientPrefix+token.ID, token.UserEpoch
	concurrent.TokenEpoch = token.Epoch

	const writers, attempts = 16, 20
	jobs := make([]Job, writers)
	for i := range jobs {
		input := base
		if i >= writers/2 {
			input = concurrent
		}
		queued := mustCreateJob(t, db, input, jobOptions())
		jobs[i], err = db.StartJob(ctx, queued.ID, queued.DeviceID, writers)
		testutil.NoError(t, err)
	}
	payload := json.RawMessage(`{"output":"` + strings.Repeat("x", (2<<20)-len(`{"output":""}`)) + `"}`)
	start, revoked := make(chan struct{}), make(chan struct{})
	var work sync.WaitGroup
	work.Go(func() {
		<-start
		for i := range attempts {
			err := db.RevokeUserTokens(ctx, base.OwnerUserID)
			if i == 0 {
				close(revoked)
			}
			if err != nil {
				t.Errorf("revoke job owner: %v", err)
				return
			}
		}
	})
	work.Go(func() {
		<-start
		for i := range attempts {
			if err := db.SetPaused(ctx, i%2 == 0); err != nil {
				t.Errorf("toggle pause: %v", err)
				return
			}
		}
	})
	work.Go(func() {
		<-start
		for range attempts {
			queued, _, err := db.CreateJob(ctx, concurrent, jobOptions())
			if errors.Is(err, ErrPaused) {
				continue
			}
			if err != nil {
				t.Errorf("concurrent admission: %v", err)
				return
			}
			if _, err := db.StartJob(ctx, queued.ID, queued.DeviceID, writers+attempts); err != nil && !errors.Is(err, ErrPaused) {
				t.Errorf("concurrent claim: %v", err)
				return
			}
		}
	})
	for i, job := range jobs {
		work.Go(func() {
			<-start
			mustCancel := i < writers/2
			if mustCancel {
				<-revoked
			}
			finished, changed, err := db.CompleteJob(ctx, job.ID, completionForJob(job, JobSucceeded, payload))
			if err != nil || !changed || !finished.Status.Terminal() {
				t.Errorf("concurrent completion status=%s changed=%v error=%v", finished.Status, changed, err)
				return
			}
			if mustCancel && (finished.Status != JobCancelled || finished.ErrorCode != "revoked" || finished.ResultBytes != 0) {
				t.Errorf("revoked completion status=%s code=%s bytes=%d", finished.Status, finished.ErrorCode, finished.ResultBytes)
			}
		})
	}
	close(start)
	work.Wait()
	var leaked int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_jobs WHERE owner_user_id = $1 AND result_json IS NOT NULL`,
		base.OwnerUserID).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("revoked job results stored=%d error=%v", leaked, err)
	}
}

func waitForPostgresJobs(t *testing.T, ctx context.Context, db *Store, want int, query string, args ...any) {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var count int
		if err := db.db.QueryRowContext(ctx, query, args...).Scan(&count); err != nil {
			t.Fatalf("waiting for %d PostgreSQL operations, observed %d: %v", want, count, err)
		}
		if count == want {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %d PostgreSQL operations, observed %d: %v", want, count, ctx.Err())
		case <-tick.C:
		}
	}
}

func TestJobResultRechecksUserEpochAtCommit(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		queued := mustCreateJob(t, db, base, jobOptions())
		started, err := db.StartJob(ctx, queued.ID, queued.DeviceID, 1)
		testutil.NoError(t, err)
		tx := holdJobGateLock(t, db)
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `UPDATE users SET token_epoch = token_epoch + 1 WHERE user_id = $1`, base.OwnerUserID); err != nil {
			t.Fatal(err)
		}
		wait := jobLockWaitProbe(t, db, tx)
		type result struct {
			job     Job
			changed bool
			err     error
		}
		returned := make(chan result, 1)
		go func() {
			finished, changed, err := db.CompleteJob(ctx, started.ID, completionForJob(started, JobSucceeded, json.RawMessage(`{"output":"late result"}`)))
			returned <- result{finished, changed, err}
		}()
		wait()
		testutil.NoError(t, tx.Commit())
		got := <-returned
		if got.err != nil || !got.changed || got.job.Status != JobCancelled || got.job.ErrorCode != "revoked" ||
			len(got.job.ResultJSON) != 0 || got.job.ResultBytes != 0 {
			t.Fatalf("revoked result status=%s code=%s changed=%v err=%v", got.job.Status, got.job.ErrorCode, got.changed, got.err)
		}
		var args string
		var preview, storedResult sql.NullString
		if err := db.db.QueryRowContext(ctx, `SELECT args_json, args_preview_json, result_json FROM tool_jobs WHERE job_id = $1`, started.ID).
			Scan(&args, &preview, &storedResult); err != nil || args != "{}" || preview.Valid || storedResult.Valid {
			t.Fatalf("revoked job retained a result or arguments: preview=%v result=%v err=%v", preview.Valid, storedResult.Valid, err)
		}
	})
}

func TestCreateJobAndVerifySecretsDoNotDeadlock(t *testing.T) {
	db := postgresTestStore(t)
	base := prepareJobTestStore(t, db)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if _, err := db.CreateDeviceOwned(ctx, "pc", "Configuration test", base.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	seedSecretConfigVersion(t, db, 1, secretConfigPlain, secretHashPlain)
	seedSecretConfigState(t, db)
	seedSecretOIDCProvider(t, db, oidcSecretPlain, nil)
	old := configTestRing(t, 1)
	next := configTestRing(t, 2, 1)
	seedSecretApprovalUpstream(t, db, base.OwnerUserID, old)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(ctx, old))

	rowLock, err := db.db.BeginTx(ctx, nil)
	testutil.NoError(t, err)
	defer rowLock.Rollback()
	if _, err := rowLock.ExecContext(ctx, `SELECT device_id FROM device_config_state WHERE device_id = 'pc' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	wait := jobLockWaitProbe(t, db, rowLock)
	upgraded := make(chan error, 1)
	go func() { upgraded <- db.VerifyAndUpgradeSecrets(ctx, next) }()
	wait()

	const writers = 12
	admitted := make(chan error, writers)
	for i := 0; i < writers; i++ {
		go func() {
			_, _, err := db.CreateJob(ctx, base, jobOptions())
			admitted <- err
		}()
	}
	for i := 0; i < writers; i++ {
		select {
		case err := <-admitted:
			testutil.NoError(t, err)
		case <-ctx.Done():
			t.Fatalf("job admission blocked by secret upgrade: %v", ctx.Err())
		}
	}
	testutil.NoError(t, rowLock.Commit())
	if err := <-upgraded; err != nil {
		t.Fatal(err)
	}
	assertSecretFixturesOpen(t, readSecretFixtures(t, db), next)
}
