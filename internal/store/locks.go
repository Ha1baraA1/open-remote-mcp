package store

import (
	"context"
	"database/sql"
	"fmt"
	"hash/fnv"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type lockID int32

const (
	lockAuthzGate     lockID = 1
	lockMigration     lockID = 3
	lockJobCapacity   lockID = 4
	lockConfigSecrets lockID = 5
	lockOIDCFlowCap   lockID = 6
	lockTokenCap      lockID = 7
	lockClientCap     lockID = 8
)

const jobDeviceStartLockNamespace int32 = 1711104213

// Hub leases use the single bigint key space, distinct from the two-key locks.
const hubLeaseNamespace int64 = 0x48554201

type lockMode uint8

const (
	modeShared lockMode = iota
	modeExclusive
)

type lockReq struct {
	id   lockID
	mode lockMode
}

type txPlan struct {
	Locks          []lockReq
	DeviceStartKey string
}

var (
	authzShared    = txPlan{Locks: []lockReq{{lockAuthzGate, modeShared}}}
	authzExclusive = txPlan{Locks: []lockReq{{lockAuthzGate, modeExclusive}}}
)

func advisoryKey(value string) int32 {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(value))
	return int32(hash.Sum32())
}

func acquireAdvisory(ctx context.Context, tx *sql.Tx, namespace, key int32, mode lockMode) error {
	query := `SELECT pg_advisory_xact_lock($1, $2)`
	if mode == modeShared {
		query = `SELECT pg_advisory_xact_lock_shared($1, $2)`
	}
	_, err := tx.ExecContext(ctx, query, namespace, key)
	return err
}

func acquireHubLeaseLock(ctx context.Context, conn *sql.Conn) (int64, error) {
	// Use the effective store schema even when the search path has extra entries.
	// The lease queries use the simple protocol so the idle transaction does
	// not retain the PostgreSQL snapshot used by a prepared statement.
	var schemaOID int64
	var primary, held bool
	err := conn.QueryRowContext(ctx, `SELECT relnamespace::bigint, NOT pg_catalog.pg_is_in_recovery(),
		CASE WHEN NOT pg_catalog.pg_is_in_recovery() THEN
			pg_catalog.pg_try_advisory_xact_lock(($1::bigint << 32) | relnamespace::bigint)
			ELSE false END
		FROM pg_catalog.pg_class WHERE oid = pg_catalog.to_regclass('schema_migrations')`, pgx.QueryExecModeSimpleProtocol, hubLeaseNamespace).
		Scan(&schemaOID, &primary, &held)
	if err != nil {
		return 0, err
	}
	if !primary {
		return 0, errHubLeaseRequiresPrimary
	}
	if !held {
		return 0, ErrHubLeaseHeld
	}
	return schemaOID, nil
}

func hubLeaseLockHeld(ctx context.Context, conn *sql.Conn, schemaOID int64) (bool, error) {
	var held bool
	err := conn.QueryRowContext(ctx, `SELECT NOT pg_catalog.pg_is_in_recovery() AND EXISTS (
		SELECT 1 FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid()
		AND classid = $1::oid AND objid = $2::oid AND objsubid = 1 AND granted AND mode = 'ExclusiveLock'
	)`, pgx.QueryExecModeSimpleProtocol, hubLeaseNamespace, schemaOID).Scan(&held)
	return held, err
}

// update takes all declared advisory locks before any domain SQL can run.
func (s *Store) update(ctx context.Context, plan txPlan, fn func(*sql.Tx, time.Time) error) error {
	locks := slices.Clone(plan.Locks)
	slices.SortFunc(locks, func(a, b lockReq) int { return int(a.id) - int(b.id) })
	for i, lock := range locks {
		switch lock.id {
		case lockAuthzGate, lockMigration, lockJobCapacity, lockConfigSecrets, lockOIDCFlowCap, lockTokenCap, lockClientCap:
		default:
			return fmt.Errorf("store: unknown transaction lock %d", lock.id)
		}
		if lock.mode > modeExclusive || (i > 0 && locks[i-1].id == lock.id) {
			return fmt.Errorf("store: invalid transaction lock plan for lock %d", lock.id)
		}
	}
	// Domain statements must see changes committed while the gate was held.
	opts := &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, lock := range locks {
		if err := acquireAdvisory(ctx, tx, s.lockNamespace, int32(lock.id), lock.mode); err != nil {
			return err
		}
	}
	if plan.DeviceStartKey != "" {
		if err := acquireAdvisory(ctx, tx, jobDeviceStartLockNamespace, advisoryKey(plan.DeviceStartKey), modeExclusive); err != nil {
			return err
		}
	}
	if err := fn(tx, time.Now().UTC()); err != nil {
		return err
	}
	return tx.Commit()
}

type rowQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type readTx interface {
	rowQueryer
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) view(ctx context.Context, fn func(readTx) error) error {
	opts := &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}
