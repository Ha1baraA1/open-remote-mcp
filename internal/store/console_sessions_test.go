package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func sessionTestUser(t *testing.T, s *Store, username string) User {
	t.Helper()
	u, err := s.CreateUser(t.Context(), User{Username: username, DisplayName: username, PasswordHash: "hash"})
	testutil.NoError(t, err)
	return u
}

func TestConsoleSessionsLifecycleAndCleanup(t *testing.T) {
	ctx := context.Background()
	s := postgresTestStore(t)
	alice := sessionTestUser(t, s, "alice")
	bob, err := s.CreateUser(ctx, User{DisplayName: "Bob"})
	testutil.NoError(t, err)

	if err := s.CreateConsoleSessionForEpoch(ctx, "hash-1", alice.ID, "oidc", alice.SessionEpoch, 10*time.Minute); err != nil {
		t.Fatalf("CreateConsoleSession: %v", err)
	}
	sess, err := s.VerifyConsoleSession(ctx, "hash-1", 5*time.Minute)
	testutil.Requiref(t, err == nil, "VerifyConsoleSession: %v", err)
	if sess.Session.UserID != alice.ID || sess.Session.AuthMethod != "oidc" || !sess.Session.ReauthenticatedAt.IsZero() {
		t.Fatalf("unexpected session: %+v", sess)
	}

	// Within 1 minute, last_seen_at should not be updated (throttled).
	initialLastSeen := sess.Session.LastSeenAt
	sess2, err := s.verifyConsoleSessionAt(ctx, "hash-1", 5*time.Minute, initialLastSeen.Add(30*time.Second))
	testutil.Requiref(t, err == nil, "verify within throttle window: %v", err)
	if !sess2.Session.LastSeenAt.Equal(initialLastSeen) {
		t.Fatalf("expected throttled last_seen_at unchanged, got %v vs %v", sess2.Session.LastSeenAt, initialLastSeen)
	}

	// Beyond 1 minute (and within idle timeout), last_seen_at should advance.
	tTouch := initialLastSeen.Add(2 * time.Minute)
	sess3, err := s.verifyConsoleSessionAt(ctx, "hash-1", 5*time.Minute, tTouch)
	testutil.Requiref(t, err == nil, "verify past throttle window: %v", err)
	if !sess3.Session.LastSeenAt.Equal(tTouch) {
		t.Fatalf("expected updated last_seen_at %v, got %v", tTouch, sess3.Session.LastSeenAt)
	}

	// Idle timeout exceeded.
	if _, err := s.verifyConsoleSessionAt(ctx, "hash-1", 5*time.Minute, tTouch.Add(5*time.Minute)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on idle timeout, got %v", err)
	}

	// Absolute expiry exceeded.
	if _, err := s.verifyConsoleSessionAt(ctx, "hash-1", 30*time.Minute, sess.Session.ExpiresAt); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on absolute expiry, got %v", err)
	}

	// Revoke invalidates immediately.
	if err := s.RevokeConsoleSession(ctx, "hash-1"); err != nil {
		t.Fatalf("RevokeConsoleSession: %v", err)
	}
	if _, err := s.VerifyConsoleSession(ctx, "hash-1", 5*time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid after revoke, got %v", err)
	}

	// Cleanup removes revoked and expired sessions while preserving active ones.
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "hash-active", bob.ID, "oidc", bob.SessionEpoch, time.Hour))
	if err := s.Cleanup(ctx); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	var revokedCount int
	testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM console_sessions WHERE session_hash = 'hash-1'`).Scan(&revokedCount))
	testutil.Requiref(t, revokedCount == 0, "expected revoked session to be cleaned up, found %d", revokedCount)
	active, err := s.VerifyConsoleSession(ctx, "hash-active", 5*time.Minute)
	testutil.Requiref(t, err == nil && !active.HasPassword && active.User == bob, "active OIDC session after cleanup: %+v, %v", active, err)
}

func TestConsoleSessionAtMinimumIdleTimeout(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	user := sessionTestUser(t, s, "alice")
	const sessionHash = "active-session"
	const idle = time.Minute
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, sessionHash, user.ID, "password", user.SessionEpoch, time.Hour))
	initial, err := s.VerifyConsoleSession(ctx, sessionHash, idle)
	testutil.NoError(t, err)

	// Even an early request must count when the next request is close to
	// the idle limit. All gaps between requests are under one minute.
	originalSeen := initial.Session.LastSeenAt
	for _, elapsed := range []time.Duration{10 * time.Second, 65 * time.Second, 124 * time.Second} {
		at := originalSeen.Add(elapsed)
		verified, err := s.verifyConsoleSessionAt(ctx, sessionHash, idle, at)
		testutil.Requiref(t, err == nil, "active request %v after session creation: %v", elapsed, err)
		if !verified.Session.ExpiresAt.Equal(initial.Session.ExpiresAt) {
			t.Fatalf("activity moved the absolute expiry to %v", verified.Session.ExpiresAt)
		}
	}
	if _, err := s.verifyConsoleSessionAt(ctx, sessionHash, idle, originalSeen.Add(184*time.Second)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("verification after a full minute of inactivity: got %v, want ErrInvalid", err)
	}
}

func TestConsoleSessionTouchChecksCurrentState(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	testutil.NoError(t, s.SetConsoleSessionIdleTimeout(time.Minute))
	alice := sessionTestUser(t, s, "alice")
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "hash-touch", alice.ID, "password", alice.SessionEpoch, time.Hour))
	verified, err := s.VerifyConsoleSession(ctx, "hash-touch", 10*time.Minute)
	testutil.NoError(t, err)
	session := verified.Session
	newer := session.LastSeenAt.Add(3 * time.Minute)
	older := session.LastSeenAt.Add(2 * time.Minute)
	touched, err := s.verifyConsoleSessionAt(ctx, session.SessionHash, 10*time.Minute, newer)
	if err != nil || !touched.Session.LastSeenAt.Equal(newer) {
		t.Fatalf("verification did not use the caller's idle timeout: %v, %v", touched.Session.LastSeenAt, err)
	}
	lastSeen, err := s.touchConsoleSession(ctx, session.SessionHash, 10*time.Minute, older)
	testutil.Requiref(t, err == nil && lastSeen.Equal(newer), "older in-flight touch rewound last_seen_at: got %v, %v", lastSeen, err)
	testutil.NoError(t, s.RevokeConsoleSession(ctx, session.SessionHash))
	// Model a request that read the valid session before revocation and
	// only reaches its conditional touch after the revocation committed.
	if _, err := s.touchConsoleSession(ctx, session.SessionHash, 10*time.Minute, newer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("touch accepted a revoked session: %v", err)
	}
	mustExec(t, s.db, `DELETE FROM console_sessions WHERE session_hash = $1`, session.SessionHash)
	if _, err := s.touchConsoleSession(ctx, session.SessionHash, 10*time.Minute, newer); !errors.Is(err, ErrInvalid) {
		t.Fatalf("touch accepted a removed session: %v", err)
	}
}

func TestConsoleSessionTouchWriteFailureRechecksSession(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	alice := sessionTestUser(t, s, "alice")
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "hash-touch-failure", alice.ID, "password", alice.SessionEpoch, time.Hour))
	initial, err := s.VerifyConsoleSession(ctx, "hash-touch-failure", 10*time.Minute)
	testutil.NoError(t, err)
	session := initial.Session
	mustExec(t, s.db, `CREATE FUNCTION fail_session_touch_fn() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'injected touch failure'; END $$`)
	createTrigger := `CREATE TRIGGER fail_session_touch BEFORE UPDATE OF last_seen_at ON console_sessions
			FOR EACH ROW EXECUTE FUNCTION fail_session_touch_fn()`
	dropTrigger := `DROP TRIGGER fail_session_touch ON console_sessions`
	mustExec(t, s.db, createTrigger)
	if _, err := s.verifyConsoleSessionAt(ctx, session.SessionHash, 10*time.Minute, session.LastSeenAt.Add(30*time.Second)); err != nil {
		t.Fatalf("throttled verification unexpectedly wrote: %v", err)
	}
	touchAt := session.LastSeenAt.Add(2 * time.Minute)
	verified, err := s.verifyConsoleSessionAt(ctx, session.SessionHash, 10*time.Minute, touchAt)
	if err != nil || !verified.Session.LastSeenAt.Equal(session.LastSeenAt) {
		t.Fatalf("write failure should recheck without extending idle timeout: session=%+v err=%v", verified, err)
	}
	if _, err := s.verifyConsoleSessionAt(ctx, session.SessionHash, 10*time.Minute, session.LastSeenAt.Add(10*time.Minute)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("failed touches must not extend idle timeout: %v", err)
	}
	mustExec(t, s.db, dropTrigger)
	recovered, err := s.verifyConsoleSessionAt(ctx, session.SessionHash, 10*time.Minute, touchAt)
	if err != nil || !recovered.Session.LastSeenAt.Equal(touchAt) {
		t.Fatalf("verification did not recover after transient write failure: session=%+v err=%v", recovered, err)
	}
}

func TestConsoleSessionTouchFailureRejectsInvalidRecheck(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	alice := sessionTestUser(t, s, "alice")
	for _, reason := range []string{"revoked", "expired", "idle"} {
		t.Run(reason, func(t *testing.T) {
			testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, reason, alice.ID, "password", alice.SessionEpoch, time.Hour))
			initial, err := s.VerifyConsoleSession(ctx, reason, 10*time.Minute)
			testutil.NoError(t, err)
			now := initial.Session.LastSeenAt.Add(2 * time.Minute)
			_, err = s.verifyConsoleSessionAtWithTouch(ctx, reason, 10*time.Minute, now,
				func(ctx context.Context, hash string, _ time.Duration, _ time.Time) (time.Time, error) {
					var updateErr error
					switch reason {
					case "revoked":
						updateErr = s.RevokeConsoleSession(ctx, hash)
					case "expired":
						_, updateErr = s.db.ExecContext(ctx, `UPDATE console_sessions SET expires_at = $1 WHERE session_hash = $2`, now.UnixNano(), hash)
					case "idle":
						_, updateErr = s.db.ExecContext(ctx, `UPDATE console_sessions SET last_seen_at = $1 WHERE session_hash = $2`, now.Add(-10*time.Minute).UnixNano(), hash)
					}
					testutil.NoError(t, updateErr)
					return time.Time{}, errors.New("injected write failure")
				})
			testutil.Requiref(t, errors.Is(err, ErrInvalid), "%s session passed recheck: %v", reason, err)
		})
	}
}

func TestConsoleSessionTouchFailureDoesNotBypassCancellationOrReadError(t *testing.T) {
	for _, reason := range []string{"canceled", "read_failure"} {
		t.Run(reason, func(t *testing.T) {
			s := postgresTestStore(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			alice := sessionTestUser(t, s, "alice")
			testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, reason, alice.ID, "password", alice.SessionEpoch, time.Hour))
			initial, err := s.VerifyConsoleSession(ctx, reason, 10*time.Minute)
			testutil.NoError(t, err)
			_, err = s.verifyConsoleSessionAtWithTouch(ctx, reason, 10*time.Minute, initial.Session.LastSeenAt.Add(2*time.Minute),
				func(context.Context, string, time.Duration, time.Time) (time.Time, error) {
					if reason == "canceled" {
						cancel()
					} else if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					return time.Time{}, errors.New("injected write failure")
				})
			if reason == "canceled" && !errors.Is(err, context.Canceled) || reason == "read_failure" && err == nil {
				t.Fatalf("%s was accepted: %v", reason, err)
			}
		})
	}
}
