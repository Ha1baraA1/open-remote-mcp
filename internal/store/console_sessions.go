package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	ConsoleReauthTTL            = 10 * time.Minute
	consoleSessionTouchInterval = time.Minute
)

// ConsoleSession represents an active server-side Console browser session.
type ConsoleSession struct {
	SessionHash       string
	UserID            string
	AuthMethod        string
	SessionEpoch      int64
	ReauthenticatedAt time.Time
	CreatedAt         time.Time
	LastSeenAt        time.Time
	ExpiresAt         time.Time
}

// VerifiedSession holds the session and its account from the same snapshot.
type VerifiedSession struct {
	Session     ConsoleSession
	User        User // PasswordHash is omitted.
	HasPassword bool
}

// CreateConsoleSessionForEpoch persists a session only if its account epoch is current.
func (s *Store) CreateConsoleSessionForEpoch(ctx context.Context, sessionHash, userID, authMethod string, epoch int64, ttl time.Duration) error {
	if sessionHash == "" || userID == "" || (authMethod != "oidc" && authMethod != "password") || epoch < 1 || ttl <= 0 {
		return ErrInvalid
	}
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		nowNS := now.UnixNano()
		expNS := now.Add(ttl).UnixNano()
		var authNS int64
		if authMethod == "password" {
			authNS = nowNS
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO console_sessions (session_hash, user_id, auth_method, session_epoch, reauthenticated_at, created_at, last_seen_at, expires_at)
			SELECT $1, user_id, $3, session_epoch, $4, $5, $5, $6 FROM users
			WHERE user_id = $2 AND status = 'active' AND session_epoch = $7`,
			sessionHash, userID, authMethod, authNS, nowNS, expNS, epoch)
		return changedOne(res, err)
	})
}

// VerifyConsoleSession checks that the session exists, is not revoked, has not
// passed its absolute expiry, and has not exceeded idleTimeout. Touches are
// throttled to one minute when the idle window permits it. A failed touch
// requires a fresh validation and leaves the stored idle deadline unchanged.
func (s *Store) VerifyConsoleSession(ctx context.Context, sessionHash string, idleTimeout time.Duration) (VerifiedSession, error) {
	return s.verifyConsoleSessionAt(ctx, sessionHash, idleTimeout, time.Now().UTC())
}

// ReadConsoleSession verifies the session without extending its idle deadline.
func (s *Store) ReadConsoleSession(ctx context.Context, sessionHash string, idleTimeout time.Duration) (VerifiedSession, error) {
	return s.readConsoleSessionAt(ctx, sessionHash, idleTimeout, time.Now().UTC())
}

func (s *Store) verifyConsoleSessionAt(ctx context.Context, sessionHash string, idleTimeout time.Duration, now time.Time) (VerifiedSession, error) {
	return s.verifyConsoleSessionAtWithTouch(ctx, sessionHash, idleTimeout, now, s.touchConsoleSession)
}

func (s *Store) verifyConsoleSessionAtWithTouch(ctx context.Context, sessionHash string, idleTimeout time.Duration, now time.Time, touch func(context.Context, string, time.Duration, time.Time) (time.Time, error)) (VerifiedSession, error) {
	verified, err := s.readConsoleSessionAt(ctx, sessionHash, idleTimeout, now)
	if err != nil {
		return VerifiedSession{}, err
	}
	touchInterval := consoleSessionTouchInterval
	if idleTimeout > 0 && idleTimeout <= touchInterval {
		// A skipped request may be followed by another request near the idle
		// limit, so every activity must count when the idle window is this short.
		touchInterval = 0
	}
	if now.Sub(verified.Session.LastSeenAt) <= touchInterval {
		return verified, nil
	}
	lastSeen, err := touch(ctx, sessionHash, idleTimeout, now)
	if err == nil {
		verified.Session.LastSeenAt = lastSeen
		return verified, nil
	}
	if ctx.Err() != nil {
		return VerifiedSession{}, ctx.Err()
	}
	if errors.Is(err, ErrInvalid) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return VerifiedSession{}, err
	}
	// A failed write cannot extend the idle timeout. A fresh read after the
	// failed transaction may still authenticate the stored, unrevoked session;
	// a failed or invalid recheck must remain a closed authentication failure.
	verified, checkErr := s.readConsoleSessionAt(ctx, sessionHash, idleTimeout, now)
	if checkErr != nil {
		return VerifiedSession{}, errors.Join(err, checkErr)
	}
	return verified, nil
}

func (s *Store) readConsoleSessionAt(ctx context.Context, sessionHash string, idleTimeout time.Duration, now time.Time) (VerifiedSession, error) {
	if sessionHash == "" {
		return VerifiedSession{}, ErrInvalid
	}
	var (
		verified          VerifiedSession
		reauthenticatedNS int64
		createdNS         int64
		lastSeenNS        int64
		expiresNS         int64
		revokedNS         sql.NullInt64
		username          sql.NullString
		proxyUsername     sql.NullString
		userCreatedNS     int64
		userUpdatedNS     int64
		userDisabledNS    sql.NullInt64
	)
	session, user := &verified.Session, &verified.User
	err := s.db.QueryRowContext(ctx,
		`SELECT s.user_id, s.auth_method, s.session_epoch, s.reauthenticated_at, s.created_at, s.last_seen_at, s.expires_at, s.revoked_at,
			u.username, u.display_name, (COALESCE(u.password_hash, '') <> ''), u.role, u.status, u.token_epoch, u.proxy_username,
			u.created_at, u.updated_at, u.disabled_at
		FROM console_sessions s JOIN users u ON u.user_id = s.user_id
		WHERE s.session_hash = $1 AND u.status = 'active' AND u.session_epoch = s.session_epoch`,
		sessionHash,
	).Scan(&session.UserID, &session.AuthMethod, &session.SessionEpoch, &reauthenticatedNS, &createdNS, &lastSeenNS, &expiresNS, &revokedNS,
		&username, &user.DisplayName, &verified.HasPassword, &user.Role, &user.Status, &user.TokenEpoch, &proxyUsername,
		&userCreatedNS, &userUpdatedNS, &userDisabledNS)
	if err != nil {
		return VerifiedSession{}, onNoRows(err, ErrInvalid)
	}
	if revokedNS.Valid || now.UnixNano() >= expiresNS {
		return VerifiedSession{}, ErrInvalid
	}
	lastSeen := time.Unix(0, lastSeenNS).UTC()
	if idleTimeout > 0 && now.Sub(lastSeen) >= idleTimeout {
		return VerifiedSession{}, ErrInvalid
	}
	session.SessionHash = sessionHash
	if reauthenticatedNS != 0 {
		session.ReauthenticatedAt = time.Unix(0, reauthenticatedNS).UTC()
	}
	session.CreatedAt = time.Unix(0, createdNS).UTC()
	session.LastSeenAt = lastSeen
	session.ExpiresAt = time.Unix(0, expiresNS).UTC()
	user.ID, user.SessionEpoch = session.UserID, session.SessionEpoch
	user.Username, user.ProxyUsername = username.String, proxyUsername.String
	user.CreatedAt, user.UpdatedAt = time.Unix(0, userCreatedNS).UTC(), time.Unix(0, userUpdatedNS).UTC()
	user.DisabledAt = optionalTime(userDisabledNS)
	return verified, nil
}

func (s *Store) touchConsoleSession(ctx context.Context, sessionHash string, idleTimeout time.Duration, now time.Time) (time.Time, error) {
	var lastSeenNS int64
	err := s.update(ctx, txPlan{}, func(tx *sql.Tx, _ time.Time) error {
		idleCutoff := int64(0)
		if idleTimeout > 0 {
			idleCutoff = now.Add(-idleTimeout).UnixNano()
		}
		// The conditional update is the authentication point when a touch is
		// needed. A concurrent revoke/delete must prevent success, and a later
		// touch must never be overwritten by an earlier request's timestamp.
		err := tx.QueryRowContext(ctx, `UPDATE console_sessions
			SET last_seen_at = CASE WHEN last_seen_at < $1 THEN $1 ELSE last_seen_at END
			WHERE session_hash = $2 AND revoked_at IS NULL AND expires_at > $1 AND (CAST($3 AS BIGINT) = 0 OR last_seen_at > $3)
			AND EXISTS (SELECT 1 FROM users u WHERE u.user_id = console_sessions.user_id AND u.status = 'active' AND u.session_epoch = console_sessions.session_epoch)
			RETURNING last_seen_at`, now.UnixNano(), sessionHash, idleCutoff).Scan(&lastSeenNS)
		return onNoRows(err, ErrInvalid)
	})
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, lastSeenNS).UTC(), nil
}

// ReauthenticateConsoleSessionForEpoch ties password verification to the
// same account epoch used by the session and returns the committed timestamp.
func (s *Store) ReauthenticateConsoleSessionForEpoch(ctx context.Context, sessionHash, userID string, epoch int64) (time.Time, error) {
	if sessionHash == "" || userID == "" || epoch < 1 {
		return time.Time{}, ErrInvalid
	}
	var reauthenticatedAt time.Time
	err := s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		idleCutoff := int64(0)
		if idle := s.consoleIdleTimeout(); idle > 0 {
			idleCutoff = now.Add(-idle).UnixNano()
		}
		res, err := tx.ExecContext(ctx, `UPDATE console_sessions SET reauthenticated_at = $1
			WHERE session_hash = $2 AND user_id = $3 AND session_epoch = $4 AND revoked_at IS NULL AND expires_at > $1 AND (CAST($5 AS BIGINT) = 0 OR last_seen_at > $5)
			AND EXISTS (SELECT 1 FROM users u WHERE u.user_id = console_sessions.user_id AND u.status = 'active' AND u.session_epoch = console_sessions.session_epoch)`,
			now.UnixNano(), sessionHash, userID, epoch, idleCutoff)
		if err := changedOne(res, err); err != nil {
			return err
		}
		reauthenticatedAt = now
		return nil
	})
	if err != nil {
		return time.Time{}, err
	}
	return reauthenticatedAt, nil
}

// RevokeConsoleSession marks a Console session as revoked.
func (s *Store) RevokeConsoleSession(ctx context.Context, sessionHash string) error {
	if sessionHash == "" {
		return nil
	}
	return s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE console_sessions SET revoked_at = $1 WHERE session_hash = $2 AND revoked_at IS NULL`,
			now.UnixNano(), sessionHash,
		)
		return err
	})
}
