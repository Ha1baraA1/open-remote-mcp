package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"time"
)

var (
	ErrHubLeaseHeld            = errors.New("another Hub holds the PostgreSQL lease")
	ErrHubLeaseLost            = errors.New("PostgreSQL connection no longer holds the Hub lease")
	errHubLeaseRequiresPrimary = errors.New("the Hub lease requires the PostgreSQL primary")
)

// HubLease owns a dedicated connection with a read-only READ COMMITTED
// transaction. The lock is scoped to the store schema in its database.
type HubLease struct {
	conn      *sql.Conn
	schemaOID int64
}

// AcquireHubLease fails immediately if another connection already holds the
// lease. The acquisition context bounds startup. Its cancellation after
// acquisition does not end the lease before shutdown has drained work.
func (s *Store) AcquireHubLease(ctx context.Context) (*HubLease, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	lease := &HubLease{conn: conn}
	if _, err = conn.ExecContext(ctx, `BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY`); err == nil {
		lease.schemaOID, err = acquireHubLeaseLock(ctx, conn)
	}
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = lease.Close(cleanup)
		return nil, err
	}
	return lease, nil
}

// Check confirms ownership without acquiring a new lock. A successful check
// does not fence work from a subsequent database failure.
func (l *HubLease) Check(ctx context.Context) error {
	held, err := hubLeaseLockHeld(ctx, l.conn, l.schemaOID)
	if err != nil {
		return err
	}
	if !held {
		return ErrHubLeaseLost
	}
	return nil
}

// Close releases the transaction and must follow the last Check. If rollback
// cannot be confirmed, discard the connection instead of pooling it.
func (l *HubLease) Close(ctx context.Context) error {
	_, err := l.conn.ExecContext(ctx, `ROLLBACK`)
	if err != nil {
		_ = l.conn.Raw(func(any) error { return driver.ErrBadConn })
	}
	_ = l.conn.Close()
	if errors.Is(err, sql.ErrConnDone) {
		return nil
	}
	return err
}
