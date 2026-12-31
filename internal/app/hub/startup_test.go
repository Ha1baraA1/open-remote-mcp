//go:build linux && !android

package hub

import (
	"bytes"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestStartupFailureDoesNotOpenListeners(t *testing.T) {
	for _, tc := range []struct {
		name string
		seed func(*testing.T, *store.Store)
		want func(error) bool
	}{
		{
			name: "encrypted state needs its key",
			seed: seedProtectedProvider,
			want: func(err error) bool { return errors.Is(err, store.ErrConfigEncryptionKeyRequired) },
		},
		{
			name: "job recovery cannot read policies",
			seed: func(t *testing.T, _ *store.Store) {
				raw, err := sql.Open("pgx", os.Getenv("REMOTE_MCP_DATABASE_URL"))
				testutil.NoError(t, err)
				defer raw.Close()
				if _, err := raw.ExecContext(t.Context(), "DROP TABLE tool_policies"); err != nil {
					t.Fatal(err)
				}
			},
			want: func(err error) bool { return err != nil && strings.Contains(err.Error(), "initial job recovery") },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _ := postgresHubLeaseFixture(t)
			db := openTestStore(t, cfg)
			tc.seed(t, db)
			testutil.NoError(t, db.Close())
			var bindCalls int
			failIfBound := func(network, address string) (net.Listener, error) {
				bindCalls++
				return nil, errors.New("the listener opened before startup completed")
			}
			err := run(t.Context(), cfg, testHubAssets, slog.New(slog.DiscardHandler), nil, failIfBound)
			testutil.Requiref(t, tc.want(err) && bindCalls == 0, "startup error = %v, listener calls = %d", err, bindCalls)
		})
	}
}

func seedProtectedProvider(t *testing.T, db *store.Store) {
	t.Helper()
	ring, err := secretbox.NewKeyring(bytes.Repeat([]byte{42}, 32))
	testutil.NoError(t, err)
	const id = "protected"
	secret, err := ring.Seal("oidc-provider", "oidc_providers:"+id, "client_secret", []byte("fixture"))
	testutil.NoError(t, err)
	_, err = db.SaveOIDCProvider(t.Context(), store.OIDCProvider{
		ID: id, DisplayName: "Test", Issuer: "https://identity.example", ClientID: "test",
		ClientSecretEncrypted: secret, GroupsClaim: "groups", UsernameClaim: "preferred_username",
	}, 0, nil, store.SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
}

func TestBootstrapAdminFromEnvFailClosedAndIdempotent(t *testing.T) {
	clearBootstrapEnv := func(t *testing.T) {
		t.Helper()
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			if strings.HasPrefix(name, bootstrapEnvPrefix) {
				t.Setenv(name, "")
				testutil.NoError(t, os.Unsetenv(name))
			}
		}
	}

	for _, tc := range []struct {
		name string
		mode string
		env  map[string]string
		want string
	}{
		{
			name: "builtin missing password fails closed",
			mode: "builtin",
			env:  map[string]string{bootstrapAdminUserEnv: "admin"},
			want: bootstrapAdminPasswordEnv,
		},
		{
			name: "builtin weak password fails closed",
			mode: "builtin",
			env:  map[string]string{bootstrapAdminUserEnv: "admin", bootstrapAdminPasswordEnv: "short"},
			want: "bootstrap admin from environment",
		},
		{
			name: "builtin rejects proxy username",
			mode: "builtin",
			env:  map[string]string{bootstrapProxyUserEnv: "alice"},
			want: "proxy_header",
		},
		{
			name: "unknown bootstrap variable fails closed",
			mode: "builtin",
			env:  map[string]string{"REMOTE_MCP_BOOTSTRAP_TYPO": "admin"},
			want: "unknown bootstrap variable",
		},
		{
			name: "proxy mode missing proxy user fails closed",
			mode: "proxy_header",
			env:  map[string]string{bootstrapDisplayNameEnv: "Admin"},
			want: bootstrapProxyUserEnv,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _ := postgresHubLeaseFixture(t)
			cfg.ConsoleAuth.Mode = tc.mode
			db := openTestStore(t, cfg)
			clearBootstrapEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := bootstrapAdminFromEnv(t.Context(), db, tc.mode)
			testutil.Requiref(t, err != nil && strings.Contains(err.Error(), tc.want),
				"bootstrapAdminFromEnv error = %v, want %q", err, tc.want)
			has, checkErr := db.HasUsers(t.Context())
			testutil.Requiref(t, checkErr == nil && !has, "failed bootstrap created a user: has=%v err=%v", has, checkErr)
		})
	}

	t.Run("known empty bootstrap variables allow interactive setup", func(t *testing.T) {
		cfg, _, _ := postgresHubLeaseFixture(t)
		cfg.ConsoleAuth.Mode = "builtin"
		db := openTestStore(t, cfg)
		clearBootstrapEnv(t)
		t.Setenv(bootstrapAdminUserEnv, "")
		t.Setenv(bootstrapAdminPasswordEnv, "")
		testutil.NoError(t, bootstrapAdminFromEnv(t.Context(), db, "builtin"))
		has, err := db.HasUsers(t.Context())
		testutil.Requiref(t, err == nil && !has, "empty bootstrap env created user: has=%v err=%v", has, err)
	})

	t.Run("builtin idempotent creation and fast-path skip", func(t *testing.T) {
		cfg, _, _ := postgresHubLeaseFixture(t)
		cfg.ConsoleAuth.Mode = "builtin"
		db := openTestStore(t, cfg)
		clearBootstrapEnv(t)
		t.Setenv(bootstrapAdminUserEnv, "admin")
		t.Setenv(bootstrapAdminPasswordEnv, "correct-horse-battery-staple")
		t.Setenv(bootstrapDisplayNameEnv, "System Admin")
		testutil.NoError(t, bootstrapAdminFromEnv(t.Context(), db, "builtin"))
		has, err := db.HasUsers(t.Context())
		testutil.Requiref(t, err == nil && has, "expected initialized user: has=%v err=%v", has, err)

		// Once users exist, subsequent startups short-circuit without re-hashing or failing.
		t.Setenv(bootstrapAdminPasswordEnv, "")
		testutil.NoError(t, bootstrapAdminFromEnv(t.Context(), db, "builtin"))
	})
}
