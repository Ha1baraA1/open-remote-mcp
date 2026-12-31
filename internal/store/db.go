// Package store persists Hub authorization state and coordinates its atomic transitions.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/schema"

	_ "github.com/jackc/pgx/v5/stdlib"
)

var (
	ErrInvalid      = errors.New("invalid or expired authorization data")
	ErrUnauthorized = errors.New("unauthorized call")
	ErrLimit        = errors.New("client limit reached")
	// ErrIncompatibleSchema indicates a database that cannot be opened by this baseline.
	ErrIncompatibleSchema = schema.ErrIncompatible
)

type scanner interface {
	Scan(...any) error
}

// appendRows preserves the caller's choice of nil or empty slice for an empty result.
func appendRows[T any](ctx context.Context, q readTx, dst []T, scan func(scanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		value, err := scan(rows)
		if err != nil {
			return nil, err
		}
		dst = append(dst, value)
	}
	return dst, rows.Err()
}

func readSnapshot[T any](ctx context.Context, s *Store, read func(readTx) (T, error)) (T, error) {
	var value T
	err := s.view(ctx, func(tx readTx) error {
		var err error
		value, err = read(tx)
		return err
	})
	if err != nil {
		var zero T
		return zero, err
	}
	return value, nil
}

// A slice of strings is always representable by encoding/json.
func stringListJSON(values []string) string {
	b, _ := json.Marshal(values)
	return string(b)
}

// jsonParam binds optional objects as SQL NULL and propagates encoding errors
// through ExecContext. Array columns always store an array, even for nil slices.
type jsonParam struct{ value any }

func (p jsonParam) Value() (driver.Value, error) {
	raw, err := json.Marshal(p.value)
	if err != nil || string(raw) == "null" {
		return nil, err
	}
	return string(raw), nil
}

func jsonArray[T any](values []T) jsonParam {
	if values == nil {
		values = []T{}
	}
	return jsonParam{values}
}

func optionalTime(value sql.NullInt64) *time.Time {
	if !value.Valid {
		return nil
	}
	return new(time.Unix(0, value.Int64).UTC())
}

// Store persists Hub state in PostgreSQL.
type Store struct {
	db                     *sql.DB
	approvalTTLSeconds     int
	retentionMu            sync.Mutex
	defaultRetentionDays   atomic.Int64
	defaultMaxRetainedJobs atomic.Int64
	activeRetentionNS      atomic.Int64
	activeMaxRetainedJobs  atomic.Int64
	lockNamespace          int32
	proxyLogin         atomic.Bool
	consoleIdleNS      atomic.Int64
	secretRing         atomic.Pointer[secretbox.Keyring]
	pauseMu            sync.Mutex
	onPaused           func(bool)
	outputRedactionMu  sync.Mutex
	outputRedaction    atomic.Pointer[outputRedactions]
	redactionHMACKey   [32]byte
	contextMu          sync.Mutex
	contexts           atomic.Pointer[contextSnapshot]
}

// SetConsoleAuthMode configures which login methods can preserve an account.
func (s *Store) SetConsoleAuthMode(mode string) error {
	switch mode {
	case "builtin":
		s.proxyLogin.Store(false)
	case "proxy_header":
		s.proxyLogin.Store(true)
	default:
		return ErrInvalid
	}
	return nil
}

func (s *Store) proxyLoginEnabled() bool { return s.proxyLogin.Load() }

func (s *Store) SetConsoleSessionIdleTimeout(idle time.Duration) error {
	if idle < 0 {
		return ErrInvalid
	}
	s.consoleIdleNS.Store(int64(idle))
	return nil
}

func (s *Store) consoleIdleTimeout() time.Duration { return time.Duration(s.consoleIdleNS.Load()) }

// Open connects to PostgreSQL and applies the schema before returning.
func Open(ctx context.Context, dsn string) (*Store, error) {
	if dsn == "" {
		return nil, errors.New("store DSN is empty")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	db.SetMaxOpenConns(16)
	db.SetMaxIdleConns(8)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
	s := &Store{db: db, approvalTTLSeconds: limits.JobDefaultApprovalTTLSeconds}
	s.defaultRetentionDays.Store(limits.JobDefaultRetentionDays)
	s.defaultMaxRetainedJobs.Store(limits.JobDefaultMaxRetained)
	s.activeRetentionNS.Store(int64(limits.JobDefaultRetentionDays * 24 * time.Hour))
	s.activeMaxRetainedJobs.Store(limits.JobDefaultMaxRetained)
	if _, err := rand.Read(s.redactionHMACKey[:]); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize store HMAC material: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect store: %w", err)
	}
	var schemaName sql.NullString
	err = db.QueryRowContext(ctx, `SELECT pg_catalog.current_schema()`).Scan(&schemaName)
	if err != nil || !schemaName.Valid || schemaName.String == "" {
		_ = db.Close()
		if err == nil {
			err = ErrIncompatibleSchema
		}
		return nil, fmt.Errorf("resolve store schema: %w", err)
	}
	s.lockNamespace = advisoryKey(schemaName.String)
	if err := s.update(ctx, txPlan{Locks: []lockReq{{lockMigration, modeExclusive}}}, func(tx *sql.Tx, now time.Time) error {
		return schema.Initialize(ctx, tx, now)
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize store: %w", err)
	}
	if err := s.loadOutputRedaction(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.loadContexts(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// SQLStats exposes connection pool statistics without exposing the pool.
func (s *Store) SQLStats() sql.DBStats { return s.db.Stats() }

func epochTx(ctx context.Context, tx rowQueryer) (int64, error) {
	value, err := stateValue(ctx, tx, "token_epoch")
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(value, 10, 64)
}

func bumpEpoch(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	epoch, err := epochTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	if epoch == int64(^uint64(0)>>1) {
		return 0, errors.New("token epoch exhausted")
	}
	_, err = tx.ExecContext(ctx, `UPDATE system_state SET value = $1, updated_at = $2 WHERE key = 'token_epoch'`, strconv.FormatInt(epoch+1, 10), now.UnixNano())
	return epoch + 1, err
}

func onNoRows(err, missing error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return missing
	}
	return err
}

func rowsAffected(res sql.Result, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func placeholderTuple(start, count int) string {
	placeholders := make([]string, count)
	for i := range placeholders {
		placeholders[i] = "$" + strconv.Itoa(start+i)
	}
	return "(" + strings.Join(placeholders, ", ") + ")"
}

func changedOne(res sql.Result, err error) error {
	n, err := rowsAffected(res, err)
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrInvalid
	}
	return nil
}
