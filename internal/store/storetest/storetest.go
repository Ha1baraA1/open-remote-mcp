// Package storetest provides isolated databases for tests that use the Hub store.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/jackc/pgx/v5"
)

// Open creates a PostgreSQL store in an isolated schema.
func Open(t testing.TB) *store.Store {
	t.Helper()
	db, err := store.Open(t.Context(), PostgresDSN(t))
	if err != nil {
		t.Fatal(store.SanitizeDBError("open test store", err))
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(store.SanitizeDBError("close test store", err))
		}
	})
	return db
}

// PostgresDSN creates a private schema and drops it after the test.
// Tests that require PostgreSQL are skipped when TEST_JOB_POSTGRES_DSN is unset.
func PostgresDSN(t testing.TB) string {
	t.Helper()
	dsn := os.Getenv("TEST_JOB_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_JOB_POSTGRES_DSN to run PostgreSQL tests")
	}
	parsed, err := url.Parse(dsn)
	if err != nil || (parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") {
		t.Fatal("TEST_JOB_POSTGRES_DSN must be a PostgreSQL URL")
	}
	admin, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(store.SanitizeDBError("connect to test PostgreSQL", err))
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := admin.Close(ctx); err != nil {
			t.Error(store.SanitizeDBError("close test PostgreSQL connection", err))
		}
	})

	var id [8]byte
	rand.Read(id[:])
	schema := "rmcp_test_" + hex.EncodeToString(id[:])
	identifier := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(t.Context(), "CREATE SCHEMA "+identifier); err != nil {
		t.Fatal(store.SanitizeDBError("create test PostgreSQL schema", err))
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+identifier+" CASCADE"); err != nil {
			t.Error(store.SanitizeDBError("drop test PostgreSQL schema", err))
		}
	})

	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
