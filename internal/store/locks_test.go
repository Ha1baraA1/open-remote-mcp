package store

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPostgresWriteWaitsForGateWithRepeatableReadDefault(t *testing.T) {
	parsed, err := url.Parse(postgresTestDSN(t))
	testutil.NoError(t, err)
	query := parsed.Query()
	query.Set("default_transaction_isolation", "repeatable read")
	parsed.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s, err := Open(ctx, parsed.String())
	testutil.NoError(t, err)
	defer s.Close()
	var isolation string
	if err := s.db.QueryRowContext(ctx, `SHOW default_transaction_isolation`).Scan(&isolation); err != nil || isolation != "repeatable read" {
		t.Fatalf("fixture isolation = %q, err = %v", isolation, err)
	}
	base := prepareJobTestStore(t, s)
	job := mustCreateJob(t, s, base, jobOptions())
	blocker := holdJobGateLock(t, s)
	defer blocker.Rollback()
	if _, err := blocker.ExecContext(ctx, `UPDATE system_state SET value = '1' WHERE key = 'paused'`); err != nil {
		t.Fatal(err)
	}
	waitForLock := jobLockWaitProbe(t, s, blocker)
	result := make(chan error, 1)
	go func() { _, err := s.StartJob(ctx, job.ID, job.DeviceID, 1); result <- err }()
	waitForLock()
	testutil.NoError(t, blocker.Commit())
	if err := <-result; !errors.Is(err, ErrDenied) {
		t.Fatalf("dispatch after pause committed: %v, want ErrDenied", err)
	}
}

func TestPostgresCheckActorWithoutWriteLocks(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	actor := Actor{
		UserID: admin.ID, SessionHash: "locked-session", SessionEpoch: admin.SessionEpoch,
		Admin: true, RequireReauth: true,
	}
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	blocker, err := s.db.BeginTx(ctx, nil)
	testutil.NoError(t, err)
	defer blocker.Rollback()
	testutil.NoError(t, acquireAdvisory(ctx, blocker, s.lockNamespace, int32(lockAuthzGate), modeExclusive))
	if _, err := blocker.ExecContext(ctx, `SELECT session_hash FROM console_sessions
		WHERE session_hash = $1 FOR UPDATE`, actor.SessionHash); err != nil {
		t.Fatal(err)
	}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := s.CheckActor(checkCtx, actor); err != nil {
		t.Fatalf("CheckActor while the authorization gate and session row are locked: %v", err)
	}
}

func TestPostgresReadOnlySnapshot(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	testutil.NoError(t, s.view(ctx, func(q readTx) error {
		var readOnly, isolation string
		if err := q.QueryRowContext(ctx, `SELECT current_setting('transaction_read_only'),
			current_setting('transaction_isolation')`).Scan(&readOnly, &isolation); err != nil {
			return err
		}
		if readOnly != "on" || isolation != "repeatable read" {
			t.Fatalf("view transaction: read_only=%q isolation=%q", readOnly, isolation)
		}
		return nil
	}))
}
