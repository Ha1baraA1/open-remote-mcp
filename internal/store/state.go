package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

func stateValue(ctx context.Context, q rowQueryer, key string) (string, error) {
	var value string
	err := q.QueryRowContext(ctx, `SELECT value FROM system_state WHERE key = $1`, key).Scan(&value)
	return value, err
}

func setStateFlag(ctx context.Context, tx *sql.Tx, key string, enabled bool, now time.Time) error {
	value := "0"
	if enabled {
		value = "1"
	}
	return changedOne(tx.ExecContext(ctx, `UPDATE system_state SET value = $1, updated_at = $2 WHERE key = $3`, value, now.UnixNano(), key))
}

func (s *Store) SelfRegistrationEnabled(ctx context.Context) (bool, error) {
	return s.stateFlag(ctx, "allow_self_registration")
}

func (s *Store) SetSelfRegistrationEnabled(ctx context.Context, enabled bool) error {
	return s.setSelfRegistrationEnabled(ctx, enabled, nil)
}

func (s *Store) SetSelfRegistrationEnabledForActor(ctx context.Context, enabled bool, actor Actor) error {
	actor.Admin, actor.RequireReauth = true, true
	return s.setSelfRegistrationEnabled(ctx, enabled, &actor)
}

func (s *Store) setSelfRegistrationEnabled(ctx context.Context, enabled bool, actor *Actor) error {
	return s.updateAs(ctx, authzShared, actor, func(tx *sql.Tx, now time.Time) error {
		return setStateFlag(ctx, tx, "allow_self_registration", enabled, now)
	})
}

func (s *Store) Epoch(ctx context.Context) (int64, error) {
	return epochTx(ctx, s.db)
}

func (s *Store) AgentReleaseURL(ctx context.Context) (string, error) {
	value, err := stateValue(ctx, s.db, "agent_release_url")
	return value, onNoRows(err, nil)
}

func (s *Store) SetAgentReleaseURL(ctx context.Context, value string) error {
	return s.setAgentReleaseURL(ctx, value, nil)
}

func (s *Store) SetAgentReleaseURLForActor(ctx context.Context, value string, actor Actor) error {
	actor.Admin, actor.RequireReauth = true, true
	return s.setAgentReleaseURL(ctx, value, &actor)
}

func (s *Store) setAgentReleaseURL(ctx context.Context, value string, actor *Actor) error {
	return s.updateAs(ctx, authzShared, actor, func(tx *sql.Tx, now time.Time) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO system_state (key, value, updated_at) VALUES ('agent_release_url', $1, $2)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, value, now.UnixNano())
		return err
	})
}

func (s *Store) RevokeAll(ctx context.Context) error {
	_, err := s.RevokeAllWithImpact(ctx)
	return err
}

func (s *Store) RevokeAllWithImpact(ctx context.Context) (TokenRevocation, error) {
	return s.revokeAll(ctx, nil)
}

func (s *Store) RevokeAllForActor(ctx context.Context, actor Actor) (TokenRevocation, error) {
	actor.Admin, actor.RequireReauth = true, true
	return s.revokeAll(ctx, &actor)
}

func (s *Store) revokeAll(ctx context.Context, actor *Actor) (TokenRevocation, error) {
	var impact TokenRevocation
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if _, err := tx.ExecContext(ctx, `UPDATE oauth_grants SET revoked_at = $1 WHERE revoked_at IS NULL`, now.UnixNano()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE access_tokens SET revoked_at = $1 WHERE revoked_at IS NULL`, now.UnixNano()); err != nil {
			return err
		}
		// Pending flows and codes cannot be allowed to mint a new family after
		// an emergency revocation based on an earlier authorization.
		for _, q := range []string{`DELETE FROM oauth_auth_flows`, `DELETE FROM oauth_auth_codes`} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		epoch, err := bumpEpoch(ctx, tx, now)
		if err != nil {
			return err
		}
		impact, err = tokenRevocationTx(ctx, tx, "", epoch)
		return err
	})
	if err != nil {
		return TokenRevocation{}, err
	}
	return impact, nil
}

func (s *Store) Paused(ctx context.Context) (bool, error) {
	return s.stateFlag(ctx, "paused")
}

func (s *Store) stateFlag(ctx context.Context, key string) (bool, error) {
	value, err := stateValue(ctx, s.db, key)
	if err != nil {
		return false, err
	}
	return parsePaused(value)
}

func parsePaused(value string) (bool, error) {
	switch value {
	case "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, errors.New("invalid paused state")
	}
}

func (s *Store) SetPaused(ctx context.Context, paused bool) error {
	_, err := s.setPaused(ctx, paused, nil, nil)
	return err
}

func (s *Store) SetPausedForActor(ctx context.Context, paused bool, actor Actor) error {
	_, err := s.SetPausedForActorWithJobs(ctx, paused, actor, nil)
	return err
}

// SetPausedWithJobs snapshots active jobs at the pause commit.
// afterPause runs after a successful pause and before a concurrent resume.
func (s *Store) SetPausedWithJobs(ctx context.Context, paused bool, afterPause func()) ([]Job, error) {
	return s.setPaused(ctx, paused, nil, afterPause)
}

func (s *Store) SetPausedForActorWithJobs(ctx context.Context, paused bool, actor Actor, afterPause func()) ([]Job, error) {
	actor.Admin = true
	return s.setPaused(ctx, paused, &actor, afterPause)
}

// SetPausedObserver installs a local observer called only after a pause change
// commits. It must return promptly and must not reenter the pause write methods.
func (s *Store) SetPausedObserver(fn func(bool)) {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	s.onPaused = fn
}

func (s *Store) setPaused(ctx context.Context, paused bool, actor *Actor, afterPause func()) ([]Job, error) {
	// Keep the local observer in commit order across Console and Admin callers.
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	var jobs []Job
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if err := setStateFlag(ctx, tx, "paused", paused, now); err != nil {
			return err
		}
		var err error
		if paused {
			jobs, err = listJobSummaries(ctx, tx, JobFilter{}, true)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if paused && afterPause != nil {
		afterPause()
	}
	if s.onPaused != nil {
		s.onPaused(paused)
	}
	return jobs, nil
}

// Cleanup retains OAuth grant records through the longest possible access-token
// tail and until every referencing job is terminal.
func (s *Store) Cleanup(ctx context.Context) error {
	if err := s.cleanupExpired(ctx, time.Now().UTC()); err != nil {
		return err
	}

	var unused bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM oauth_clients
		WHERE is_static = FALSE AND first_authorized_at IS NULL AND created_at <= $1)`,
		time.Now().UTC().Add(-unusedClientTTL).UnixNano()).Scan(&unused); err != nil {
		return err
	}
	if !unused {
		return nil
	}
	// Removing unused clients and their pending flows must serialize with
	// authorization, which may otherwise create a flow for a removed client.
	return s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		return cleanupUnusedClientsTx(ctx, tx, now)
	})
}

const expiredCleanupBatchSize = 256

type expiredCleanupQuery struct {
	table, key, predicate string
	retention             time.Duration
	withoutCutoff         bool
}

func (s *Store) expiredCleanupQueries() []expiredCleanupQuery {
	// A persisted job may outlast the OAuth token. Its execution gate still
	// needs the grant record to distinguish natural expiry from revocation.
	const grantCleanup = `absolute_expires_at <= $1 AND NOT EXISTS (
		SELECT 1 FROM tool_jobs WHERE grant_id = oauth_grants.grant_id AND auth_type = 'oauth'
		AND status IN (` + activeJobStatuses + `))`
	const patNoActiveJobs = ` AND NOT EXISTS (SELECT 1 FROM tool_jobs WHERE grant_id = access_tokens.grant_id AND auth_type = 'pat'
		AND status IN (` + activeJobStatuses + `))`
	return []expiredCleanupQuery{
		{table: "tool_call_history", key: "call_id", predicate: `expires_at <= $1`},
		{table: "tool_approvals", key: "id", predicate: `resolved_at <= $1`, retention: s.RetentionTTL()},
		{table: "oauth_auth_flows", key: "id", predicate: `expires_at <= $1`},
		{table: "oauth_auth_codes", key: "code_hash", predicate: `expires_at <= $1`},
		{table: "oidc_auth_flows", key: "flow_id", predicate: `expires_at <= $1`},
		{table: "password_reset_tokens", key: "token_hash", predicate: `expires_at <= $1`},
		{table: "oauth_grants", key: "grant_id", predicate: grantCleanup, retention: maxAccessTokenTTL},
		{table: "console_sessions", key: "session_hash", predicate: `expires_at <= $1`},
		{table: "console_sessions", key: "session_hash", predicate: `revoked_at IS NOT NULL`, withoutCutoff: true},
		{table: "access_tokens", key: "token_id", predicate: `revoked_at <= $1` + patNoActiveJobs, retention: patCleanupRetention},
		{table: "access_tokens", key: "token_id", predicate: `expires_at <= $1` + patNoActiveJobs, retention: patCleanupRetention},
	}
}

func (s *Store) cleanupExpired(ctx context.Context, now time.Time) error {
	for _, item := range s.expiredCleanupQueries() {
		query := `DELETE FROM ` + item.table + ` WHERE ` + item.key + ` IN (SELECT ` + item.key +
			` FROM ` + item.table + ` WHERE ` + item.predicate + ` LIMIT ` + strconv.Itoa(expiredCleanupBatchSize)
		// Skip locked rows to avoid reversing authorization lock order. Later cleanup revisits them.
		query += ` FOR UPDATE SKIP LOCKED)`
		var args []any
		if !item.withoutCutoff {
			args = append(args, now.Add(-item.retention).UnixNano())
		}
		for {
			var deleted int64
			err := s.update(ctx, txPlan{}, func(tx *sql.Tx, _ time.Time) error {
				var err error
				deleted, err = rowsAffected(tx.ExecContext(ctx, query, args...))
				return err
			})
			if err != nil {
				return err
			}
			if deleted < expiredCleanupBatchSize {
				break
			}
		}
	}
	return nil
}
