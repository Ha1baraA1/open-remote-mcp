package store

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/jackc/pgx/v5/pgconn"
)

// databaseSecretDiagnostics is produced by the column registry using only
// table names, counts and validated key identifiers.
type databaseSecretDiagnostics struct{ error }

func (e *databaseSecretDiagnostics) Unwrap() error { return e.error }

// SanitizeDBError identifies the failure class without exposing driver messages,
// connection details or data involved in a failed SQL statement.
func SanitizeDBError(stage string, err error) error {
	if err == nil {
		return nil
	}
	var secretDiagnostics *databaseSecretDiagnostics
	if errors.As(err, &secretDiagnostics) {
		return fmt.Errorf("%s: %w", stage, secretDiagnostics)
	}
	var unknown *secretbox.UnknownKeyError
	if errors.As(err, &unknown) && len(unknown.KID) == 8 {
		if id, decodeErr := base64.RawURLEncoding.Strict().DecodeString(unknown.KID); decodeErr == nil && len(id) == 6 {
			return fmt.Errorf("%s: %w", stage, unknown)
		}
	}
	for _, safe := range []error{ErrIncompatibleSchema, ErrConfigEncryptionKeyRequired, ErrConfigEncryption, ErrHubLeaseHeld, ErrHubLeaseLost, errHubLeaseRequiresPrimary} {
		if errors.Is(err, safe) {
			return fmt.Errorf("%s: %w", stage, safe)
		}
	}
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) && validSQLState(pgError.Code) {
		extra := ""
		if validPGIdentifier(pgError.TableName) {
			extra += ", table=" + pgError.TableName
		}
		if validPGIdentifier(pgError.ConstraintName) {
			extra += ", constraint=" + pgError.ConstraintName
		}
		return fmt.Errorf("%s: postgres %s (sqlstate=%s%s)", stage, pgErrorClass(pgError.Code), pgError.Code, extra)
	}
	if class := databaseNetworkClass(err); class != "" {
		return fmt.Errorf("%s: database %s", stage, class)
	}
	return fmt.Errorf("%s: database connection or schema error; verify REMOTE_MCP_DATABASE_URL", stage)
}

func validSQLState(state string) bool {
	if len(state) != 5 {
		return false
	}
	for _, char := range state {
		if (char < '0' || char > '9') && (char < 'A' || char > 'Z') {
			return false
		}
	}
	return true
}

func validPGIdentifier(name string) bool {
	if name == "" || len(name) > 63 {
		return false
	}
	for _, char := range name {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func pgErrorClass(code string) string {
	switch code {
	case "28P01", "28000":
		return "auth_failed"
	case "3D000":
		return "database_not_found"
	case "42501":
		return "permission_denied"
	case "57P03":
		return "server_starting"
	case "53300":
		return "too_many_connections"
	default:
		return "sql_error"
	}
}

func databaseNetworkClass(err error) string {
	var dns *net.DNSError
	var op *net.OpError
	var cert *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	switch {
	case errors.As(err, &dns):
		return "dns_lookup_failed"
	case errors.As(err, &cert), errors.As(err, &record), errors.As(err, &authority),
		errors.As(err, &hostname), errors.As(err, &invalid):
		return "tls_handshake_failed"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "dial_refused"
	case errors.As(err, &op):
		if op.Timeout() {
			return "dial_timeout"
		}
		return "network_error"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	default:
		return ""
	}
}
