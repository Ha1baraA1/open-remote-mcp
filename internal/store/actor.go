package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type Actor struct {
	UserID               string
	SessionHash          string
	ProxyUsername        string
	SessionEpoch         int64
	Admin                bool
	RequireReauth        bool
	ProxyReauthConfirmed bool
}

var (
	ErrForbidden      = errors.New("store: operation forbidden")
	ErrReauthRequired = errors.New("store: recent reauthentication required")
)

func (s *Store) CheckActor(ctx context.Context, actor Actor) error {
	return s.view(ctx, func(q readTx) error {
		return s.verifyActorTx(ctx, q, actor, time.Now().UTC(), false)
	})
}

// updateAs checks the Console session under the same locks as the mutation.
// Non-Console callers pass nil and still acquire the full lock plan.
func (s *Store) updateAs(ctx context.Context, plan txPlan, actor *Actor, fn func(*sql.Tx, time.Time) error) error {
	return s.update(ctx, plan, func(tx *sql.Tx, now time.Time) error {
		if actor != nil {
			if err := s.verifyActorTx(ctx, tx, *actor, now, true); err != nil {
				return err
			}
		}
		return fn(tx, now)
	})
}

func (s *Store) verifyActorTx(ctx context.Context, q rowQueryer, actor Actor, now time.Time, forUpdate bool) error {
	if actor.UserID == "" || actor.SessionEpoch < 1 {
		return ErrInvalid
	}
	var role string
	var reauthenticatedAt int64
	var err error
	if s.proxyLoginEnabled() {
		normalized, normalizeErr := normalizeProxyUsername(actor.ProxyUsername)
		if normalizeErr != nil || normalized == "" || actor.SessionHash != "" {
			return ErrInvalid
		}
		err = q.QueryRowContext(ctx, `SELECT role FROM users WHERE user_id = $1
			AND status = 'active' AND session_epoch = $2 AND proxy_username_normalized = $3`,
			actor.UserID, actor.SessionEpoch, normalized).Scan(&role)
	} else {
		if actor.SessionHash == "" || actor.ProxyUsername != "" {
			return ErrInvalid
		}
		var idleCutoff int64
		if idle := s.consoleIdleTimeout(); idle > 0 {
			idleCutoff = now.Add(-idle).UnixNano()
		}
		query := `SELECT u.role, s.reauthenticated_at FROM users u
			JOIN console_sessions s ON s.user_id = u.user_id
			WHERE u.user_id = $1 AND u.status = 'active' AND u.session_epoch = $2
			AND s.session_hash = $3 AND s.session_epoch = u.session_epoch
			AND s.revoked_at IS NULL AND s.expires_at > $4
			AND (CAST($5 AS BIGINT) = 0 OR s.last_seen_at > $5)`
		if forUpdate {
			query += ` FOR UPDATE OF s`
		}
		err = q.QueryRowContext(ctx, query, actor.UserID, actor.SessionEpoch, actor.SessionHash, now.UnixNano(), idleCutoff).
			Scan(&role, &reauthenticatedAt)
	}
	if err != nil {
		return onNoRows(err, ErrInvalid)
	}
	if actor.Admin && role != "admin" {
		return ErrForbidden
	}
	if actor.RequireReauth {
		recent := actor.ProxyReauthConfirmed
		if actor.SessionHash != "" {
			recent = reauthenticatedAt > now.Add(-ConsoleReauthTTL).UnixNano() && reauthenticatedAt <= now.UnixNano()
		}
		if !recent {
			return ErrReauthRequired
		}
	}
	return nil
}
