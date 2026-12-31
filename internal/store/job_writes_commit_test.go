package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

var errJobCommitReply = errors.New("injected job commit reply loss")

type jobCommitConnector struct {
	driver driver.Driver
	dsn    string
	fault  atomic.Int32
}

func (c *jobCommitConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &jobCommitConn{Conn: conn, connector: c}, nil
}

func (c *jobCommitConnector) Driver() driver.Driver { return c.driver }

type jobCommitConn struct {
	driver.Conn
	connector *jobCommitConnector
}

func (c *jobCommitConn) Begin() (driver.Tx, error) {
	tx, err := c.Conn.Begin()
	if err != nil {
		return nil, err
	}
	return &jobCommitTx{Tx: tx, connector: c.connector}, nil
}

func (c *jobCommitConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &jobCommitTx{Tx: tx, connector: c.connector}, nil
}

type jobCommitTx struct {
	driver.Tx
	connector *jobCommitConnector
}

func (tx *jobCommitTx) Commit() error {
	switch tx.connector.fault.Swap(0) {
	case 1:
		if err := tx.Tx.Commit(); err != nil {
			return err
		}
		return errJobCommitReply
	case 2:
		if err := tx.Tx.Rollback(); err != nil {
			return err
		}
		return errJobCommitReply
	default:
		return tx.Tx.Commit()
	}
}

func TestJobWritesReturnCandidatesOnlyForUncertainCommit(t *testing.T) {
	ctx := t.Context()
	dsn := postgresTestDSN(t)
	db, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer db.Close()
	base := prepareJobTestStore(t, db)
	original := db.db
	connector := &jobCommitConnector{driver: original.Driver(), dsn: dsn}
	db.db = sql.OpenDB(connector)
	db.db.SetMaxOpenConns(1)
	db.db.SetMaxIdleConns(1)
	testutil.NoError(t, original.Close())

	connector.fault.Store(1)
	created, _, err := db.CreateJob(ctx, base, jobOptions())
	testutil.Requiref(t, errors.Is(err, errJobCommitReply) && created.ID != "", "create candidate=%+v err=%v", created, err)
	persisted, err := db.GetJob(ctx, created.ID, false)
	testutil.Requiref(t, err == nil && persisted.ID == created.ID && persisted.Status == created.Status, "committed candidate=%+v err=%v", persisted, err)

	connector.fault.Store(2)
	rolledBack, changed, err := db.TerminateJob(ctx, created.ID, terminationForJob(created, JobCancelled, "cancelled"))
	if !errors.Is(err, errJobCommitReply) || changed || rolledBack.ID != created.ID || rolledBack.Status != JobCancelled {
		t.Fatalf("rollback candidate=%+v changed=%t err=%v", rolledBack, changed, err)
	}
	persisted, err = db.GetJob(ctx, created.ID, false)
	if err != nil || persisted.Status != created.Status || persisted.Revision != created.Revision {
		t.Fatalf("rollback persisted=%+v err=%v", persisted, err)
	}

	connector.fault.Store(1)
	terminated, changed, err := db.TerminateJob(ctx, created.ID, terminationForJob(created, JobCancelled, "cancelled"))
	if !errors.Is(err, errJobCommitReply) || changed || terminated.ID != created.ID || terminated.Status != JobCancelled {
		t.Fatalf("commit candidate=%+v changed=%t err=%v", terminated, changed, err)
	}
	persisted, err = db.GetJob(ctx, created.ID, false)
	if err != nil || persisted.Status != JobCancelled || persisted.Revision != created.Revision+1 ||
		persisted.FinishedAt == nil || !persisted.FinishedAt.Equal(*terminated.FinishedAt) {
		t.Fatalf("committed termination=%+v err=%v", persisted, err)
	}

	queued := mustCreateJob(t, db, base, jobOptions())
	started, err := db.StartJob(ctx, queued.ID, queued.DeviceID, 1)
	testutil.NoError(t, err)
	completion := completionForJob(started, JobSucceeded, json.RawMessage(`{"value":"done"}`))
	connector.fault.Store(2)
	rolledBack, changed, err = db.CompleteJob(ctx, started.ID, completion)
	if !errors.Is(err, errJobCommitReply) || changed || rolledBack.ID != started.ID || rolledBack.Status != JobSucceeded {
		t.Fatalf("rollback completion candidate=%+v changed=%t err=%v", rolledBack, changed, err)
	}
	persisted, err = db.GetJob(ctx, started.ID, false)
	if err != nil || persisted.Status != JobRunning || persisted.Revision != started.Revision {
		t.Fatalf("completion rollback persisted=%+v err=%v", persisted, err)
	}
	connector.fault.Store(1)
	finished, changed, err := db.CompleteJob(ctx, started.ID, completion)
	if !errors.Is(err, errJobCommitReply) || changed || finished.ID != started.ID || finished.Status != JobSucceeded {
		t.Fatalf("commit completion candidate=%+v changed=%t err=%v", finished, changed, err)
	}
	persisted, err = db.GetJob(ctx, started.ID, false)
	if err != nil || persisted.Status != JobSucceeded || persisted.Revision != started.Revision+1 ||
		persisted.FinishedAt == nil || !persisted.FinishedAt.Equal(*finished.FinishedAt) {
		t.Fatalf("committed completion=%+v err=%v", persisted, err)
	}
}
