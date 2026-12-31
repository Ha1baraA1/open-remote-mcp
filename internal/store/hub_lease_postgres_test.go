package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPostgresHubLeaseUsesEffectiveSchema(t *testing.T) {
	parsed, err := url.Parse(postgresTestDSN(t))
	testutil.NoError(t, err)
	query := parsed.Query()
	appName := "rmcp_hub_lease_test_" + strings.ToLower(rand.Text()[:12])
	query.Set("application_name", appName)
	parsed.RawQuery = query.Encode()
	open := func(dsn string) *Store {
		db, err := Open(t.Context(), dsn)
		testutil.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	first := open(parsed.String())
	acquire := func(db *Store) *HubLease {
		ctx, cancel := context.WithCancel(t.Context())
		lease, err := db.AcquireHubLease(ctx)
		cancel()
		testutil.NoError(t, err)
		t.Cleanup(func() { _ = lease.Close(context.Background()) })
		if err := lease.Check(t.Context()); err != nil {
			t.Fatalf("canceling acquisition released an active lease: %v", err)
		}
		return lease
	}
	lease := acquire(first)

	// A server-side read-only lease must not hold an xmin or write XID while idle.
	probe, err := sql.Open("pgx", parsed.String())
	testutil.NoError(t, err)
	defer probe.Close()
	var xid, xmin sql.NullString
	err = probe.QueryRowContext(t.Context(), `SELECT a.backend_xid::text, a.backend_xmin::text
		FROM pg_catalog.pg_locks AS l JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid
		WHERE l.locktype = 'advisory' AND l.mode = 'ExclusiveLock' AND l.granted AND a.application_name = $1`, appName).Scan(&xid, &xmin)
	if err != nil || xid.Valid || xmin.Valid {
		t.Fatalf("idle lease holds a transaction ID or snapshot: xid = %v, xmin = %v, error = %v", xid, xmin, err)
	}

	query.Del("application_name")
	query.Set("search_path", query.Get("search_path")+",public")
	parsed.RawQuery = query.Encode()
	second := open(parsed.String())
	if other, err := second.AcquireHubLease(t.Context()); !errors.Is(err, ErrHubLeaseHeld) {
		if other != nil {
			_ = other.Close(t.Context())
		}
		t.Fatalf("same schema lease = %v, want %v", err, ErrHubLeaseHeld)
	}
	acquire(open(postgresTestDSN(t)))
	testutil.NoError(t, lease.Close(t.Context()))
	acquire(second)
}
