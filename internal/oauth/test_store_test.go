package oauth

import (
	"bytes"
	"database/sql"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
)

const testRedirectHost = "oauth-redirect.googleusercontent.com"

func testOAuthConfig(t *testing.T) Config {
	t.Helper()
	ring, err := NewKeyring(bytes.Repeat([]byte{3}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		BaseURL:              "https://mcp.example.com",
		AllowedRedirectHosts: []string{testRedirectHost},
		Keyring:              ring,
		PasswordLimiter:      authlimit.NewPasswordLimiter(),
	}
}

func openOAuthTestStoreWithSQL(t *testing.T) (*store.Store, *sql.DB) {
	t.Helper()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(store.SanitizeDBError("open test store", err))
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(store.SanitizeDBError("close test store", err))
		}
	})
	fixture, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(store.SanitizeDBError("open fixture connection", err))
	}
	t.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			t.Error(store.SanitizeDBError("close fixture connection", err))
		}
	})
	return db, fixture
}
