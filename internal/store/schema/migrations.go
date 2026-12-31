// Package schema initializes the Hub database on PostgreSQL.
package schema

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"time"
)

//go:embed 002_execution_target_summary.sql
var executionTargetSummarySQL string

//go:embed 003_sync_call_result.sql
var syncCallResultSQL string

var migrations = [...]string{"initial", "execution_target_summary", "sync_call_result"}

// ErrIncompatible indicates a database that cannot be opened by this baseline.
var ErrIncompatible = errors.New("initialize a clean Hub database")

// Initialize runs inside the caller's transaction under the migration lock.
func Initialize(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY, migration TEXT NOT NULL, applied_at BIGINT NOT NULL
	)`); err != nil {
		return err
	}
	version, err := appliedVersion(ctx, tx)
	if err != nil {
		return err
	}
	if version == 0 {
		if err := rejectUnversionedSchema(ctx, tx); err != nil {
			return err
		}
		if err := initializeBaseline(ctx, tx, now); err != nil {
			return err
		}
	}
	if version < 2 {
		if _, err = tx.ExecContext(ctx, executionTargetSummarySQL); err != nil {
			return err
		}
	}
	if version < 3 {
		_, err = tx.ExecContext(ctx, syncCallResultSQL)
	}
	return err
}

func appliedVersion(ctx context.Context, tx *sql.Tx) (int, error) {
	rows, err := tx.QueryContext(ctx, `SELECT * FROM schema_migrations ORDER BY 1`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	if !slices.Equal(columns, []string{"version", "migration", "applied_at"}) {
		return 0, fmt.Errorf("unsupported Hub schema_migrations layout: %w", ErrIncompatible)
	}
	applied := 0
	for rows.Next() {
		var version int
		var migration string
		var appliedAt int64
		if err := rows.Scan(&version, &migration, &appliedAt); err != nil {
			return 0, err
		}
		if applied == len(migrations) || version != applied+1 || migration != migrations[applied] {
			return 0, fmt.Errorf("unsupported Hub schema_migrations marker: %w", ErrIncompatible)
		}
		applied++
	}
	return applied, rows.Err()
}

func rejectUnversionedSchema(ctx context.Context, tx *sql.Tx) error {
	const hubTables = `('users', 'oidc_providers', 'user_oidc_identities', 'oidc_auth_flows', 'password_reset_tokens',
		'devices', 'device_output_redaction', 'user_contexts', 'device_contexts', 'device_review_rules', 'access_tokens', 'tool_call_history', 'tool_jobs', 'job_submission_keys', 'console_sessions', 'oauth_auth_flows', 'oauth_auth_codes',
		'oauth_refresh_tokens', 'oauth_grants', 'oauth_clients', 'oauth_cimd_metadata', 'tool_policies', 'system_state', 'device_config_versions', 'device_config_state',
		'approval_upstream', 'approval_rule_set', 'tool_approvals')`
	query := `SELECT c.relname FROM pg_catalog.pg_class AS c
		JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
		WHERE n.nspname = pg_catalog.current_schema() AND c.relkind IN ('r', 'p', 'f', 'v', 'm')
		AND c.relname IN ` + hubTables + ` ORDER BY c.relname LIMIT 1`
	var name string
	err := tx.QueryRowContext(ctx, query).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unversioned Hub table %s already exists: %w", name, ErrIncompatible)
}
