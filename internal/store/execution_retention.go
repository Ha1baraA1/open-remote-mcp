package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// ExecutionRetention configures the shared retention window for synchronous calls,
// asynchronous jobs, and resolved approval history, plus the completed async job cap.
type ExecutionRetention struct {
	RetentionDays   int `json:"retentionDays"`
	MaxRetainedJobs int `json:"maxRetainedJobs"`
}

func (r ExecutionRetention) valid() bool {
	return r.RetentionDays >= 1 && r.RetentionDays <= limits.JobMaxRetentionDays &&
		r.MaxRetainedJobs >= 1 && r.MaxRetainedJobs <= limits.JobMaxRetained
}

func (r ExecutionRetention) ttl() time.Duration {
	return time.Duration(r.RetentionDays) * 24 * time.Hour
}

func (r ExecutionRetention) revision() string {
	raw, _ := json.Marshal(r)
	digest := sha256.Sum256(raw)
	return "rret_" + base64.RawURLEncoding.EncodeToString(digest[:])
}

// RetentionTTL returns the active execution and approval retention window.
func (s *Store) RetentionTTL() time.Duration {
	return time.Duration(s.activeRetentionNS.Load())
}

// MaxRetainedJobs returns the active completed async job retention limit.
func (s *Store) MaxRetainedJobs() int {
	return int(s.activeMaxRetainedJobs.Load())
}

func (s *Store) fallbackExecutionRetention() ExecutionRetention {
	days := int(s.defaultRetentionDays.Load())
	if days < 1 {
		days = limits.JobDefaultRetentionDays
	}
	maxJobs := int(s.defaultMaxRetainedJobs.Load())
	if maxJobs < 1 {
		maxJobs = limits.JobDefaultMaxRetained
	}
	return ExecutionRetention{RetentionDays: days, MaxRetainedJobs: maxJobs}
}

func (s *Store) decodeExecutionRetention(raw sql.NullString) (ExecutionRetention, error) {
	if !raw.Valid {
		return s.fallbackExecutionRetention(), nil
	}
	var cfg ExecutionRetention
	if err := strictjson.DecodeBytes([]byte(raw.String), &cfg, strictjson.Options{RequireExactFieldNames: true}); err != nil || !cfg.valid() {
		return ExecutionRetention{}, errors.New("invalid stored execution retention")
	}
	return cfg, nil
}

func (s *Store) executionRetention(ctx context.Context, q rowQueryer) (ExecutionRetention, error) {
	var raw sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT (SELECT value FROM system_state WHERE key = 'execution_retention')`).Scan(&raw); err != nil {
		return ExecutionRetention{}, err
	}
	return s.decodeExecutionRetention(raw)
}

// InitializeExecutionRetention sets the deployment defaults from static configuration
// and loads any persisted instance override from system_state.
func (s *Store) InitializeExecutionRetention(ctx context.Context, fallback ExecutionRetention) error {
	if !fallback.valid() {
		return ErrInvalid
	}
	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	s.defaultRetentionDays.Store(int64(fallback.RetentionDays))
	s.defaultMaxRetainedJobs.Store(int64(fallback.MaxRetainedJobs))
	active, err := s.executionRetention(ctx, s.db)
	if err != nil {
		return err
	}
	s.activeRetentionNS.Store(int64(active.ttl()))
	s.activeMaxRetainedJobs.Store(int64(active.MaxRetainedJobs))
	return nil
}

// ExecutionRetention returns the current instance retention policy and its CAS revision.
func (s *Store) ExecutionRetention(ctx context.Context) (ExecutionRetention, string, error) {
	cfg, err := s.executionRetention(ctx, s.db)
	if err != nil {
		return ExecutionRetention{}, "", err
	}
	return cfg, cfg.revision(), nil
}

// SetExecutionRetentionForActor persists an updated instance retention policy under
// administrator reauthentication, re-anchors retained rows' expiration timestamps,
// and updates the live atomic values in commit order.
func (s *Store) SetExecutionRetentionForActor(ctx context.Context, expected string, cfg ExecutionRetention, actor Actor) error {
	if !cfg.valid() || expected == "" {
		return ErrInvalid
	}
	actor.Admin, actor.RequireReauth = true, true
	newTTL := cfg.ttl()
	newTTLNS := int64(newTTL)

	s.retentionMu.Lock()
	defer s.retentionMu.Unlock()
	err := s.updateAs(ctx, authzExclusive, &actor, func(tx *sql.Tx, now time.Time) error {
		current, err := s.executionRetention(ctx, tx)
		if err != nil {
			return err
		}
		if current.revision() != expected {
			return ErrConflict
		}
		raw, _ := json.Marshal(cfg)
		nowNS := now.UnixNano()
		if _, err := tx.ExecContext(ctx, `INSERT INTO system_state (key, value, updated_at) VALUES ('execution_retention', $1, $2)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, string(raw), nowNS); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tool_call_history SET expires_at = created_at + $1 WHERE expires_at > $2`, newTTLNS, nowNS); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tool_jobs SET expires_at = finished_at + $1
			WHERE status IN (`+terminalJobStatuses+`) AND finished_at IS NOT NULL AND expires_at > $2`, newTTLNS, nowNS); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tool_jobs SET expires_at = created_at + $1
			WHERE status IN (`+activeJobStatuses+`)`, newTTLNS); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.activeRetentionNS.Store(newTTLNS)
	s.activeMaxRetainedJobs.Store(int64(cfg.MaxRetainedJobs))
	return nil
}
