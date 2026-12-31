package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSanitizeDBError(t *testing.T) {
	const password = "DO-NOT-LOG-database-password"
	const dsn = "postgres://account:" + password + "@db.example.invalid/private"
	const fallback = "database connection or schema error; verify REMOTE_MCP_DATABASE_URL"
	testutil.NoError(t, SanitizeDBError("startup", nil))
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"authentication", &pgconn.PgError{Code: "28P01", Message: password, Detail: dsn}, "postgres auth_failed (sqlstate=28P01)"},
		{"database", &pgconn.PgError{Code: "3D000", Message: password}, "postgres database_not_found (sqlstate=3D000)"},
		{"permission", &pgconn.PgError{Code: "42501", Message: password}, "postgres permission_denied (sqlstate=42501)"},
		{"starting", &pgconn.PgError{Code: "57P03", Message: password}, "postgres server_starting (sqlstate=57P03)"},
		{"capacity", &pgconn.PgError{Code: "53300", Message: password}, "postgres too_many_connections (sqlstate=53300)"},
		{"general_sqlstate", &pgconn.PgError{Code: "22023", Message: password}, "postgres sql_error (sqlstate=22023)"},
		{"table_sqlstate", &pgconn.PgError{Code: "42P01", TableName: "user_contexts", Message: password}, "postgres sql_error (sqlstate=42P01, table=user_contexts)"},
		{"malformed_sqlstate", &pgconn.PgError{Code: dsn}, fallback},
		{"dns", &net.DNSError{Err: password, Name: dsn}, "database dns_lookup_failed"},
		{"refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "database dial_refused"},
		{"dial_timeout", &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, "database dial_timeout"},
		{"deadline", context.DeadlineExceeded, "database timeout"},
		{"tls", tls.RecordHeaderError{Msg: dsn}, "database tls_handshake_failed"},
		{"kid", &secretbox.UnknownKeyError{KID: "AAAAAAAA"}, "secretbox: unknown key ID AAAAAAAA"},
		{"invalid_kid", &secretbox.UnknownKeyError{KID: dsn}, fallback},
		{"fallback", errors.New(dsn), fallback},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := SanitizeDBError("startup", fmt.Errorf("failed to connect to %s: %w", dsn, tc.err))
			testutil.Require(t, !strings.Contains(err.Error(), password) && !strings.Contains(err.Error(), dsn), "sanitized diagnosis exposed a database credential")
			if want := "startup: " + tc.want; err.Error() != want {
				t.Fatalf("diagnosis = %q, want %q", err, want)
			}
		})
	}
	for _, sentinel := range []error{ErrIncompatibleSchema, ErrConfigEncryptionKeyRequired, ErrConfigEncryption} {
		err := SanitizeDBError("startup", fmt.Errorf("%s: %w", dsn, sentinel))
		if !errors.Is(err, sentinel) || err.Error() != "startup: "+sentinel.Error() {
			t.Fatalf("sanitized diagnosis did not preserve the safe sentinel %q", sentinel)
		}
	}
}
