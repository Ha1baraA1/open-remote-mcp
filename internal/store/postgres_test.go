package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

// TEST_JOB_POSTGRES_DSN must be a URL whose user can create schemas.
// Each test gets its own randomly named schema, which is dropped at cleanup.
func postgresTestDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_JOB_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set TEST_JOB_POSTGRES_DSN to run PostgreSQL store tests")
	}
	parsed, err := url.Parse(dsn)
	testutil.Requiref(t, err == nil && parsed.Scheme != "", "TEST_JOB_POSTGRES_DSN must be a URL: %v", err)
	admin, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	schema := "rmcp_job_test_" + hex.EncodeToString(random[:])
	if _, err := admin.ExecContext(context.Background(), `CREATE SCHEMA `+schema); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), `DROP SCHEMA `+schema+` CASCADE`); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
		if err := admin.Close(); err != nil {
			t.Errorf("close PostgreSQL admin connection: %v", err)
		}
	})
	query := parsed.Query()
	query.Set("search_path", schema)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

func postgresTestStore(t *testing.T) *Store {
	t.Helper()
	return openTestStore(t, postgresTestDSN(t))
}
