package store

import (
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOIDCProviderEmailFilterPreservesAdminLogin(t *testing.T) {
	for _, tc := range []struct {
		name, email, allowed string
		keepPassword         bool
		wantErr              error
	}{
		{name: "excludes verified email", email: "admin@example.test", allowed: "other@example.test", wantErr: ErrInvalid},
		{name: "requires an absent verified email", allowed: "admin@example.test", wantErr: ErrInvalid},
		{name: "admits verified email ignoring case", email: "Admin@example.test", allowed: "admin@example.test"},
		{name: "password remains available", email: "admin@example.test", allowed: "other@example.test", keepPassword: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			s := postgresTestStore(t)
			actor := oidcAdminWithPassword(t, s)
			provider := bindAdminOIDC(t, s, actor, "one", tc.email)
			if !tc.keepPassword {
				actor = useAdminOIDCLogin(t, s, actor.UserID, provider, tc.email)
			}

			originalVersion := provider.ConfigVersion
			provider.AllowedEmails = []string{tc.allowed}
			_, err := s.SaveOIDCProvider(ctx, provider, originalVersion, &actor, SaveOIDCProviderOptions{})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("save admission: got %v, want %v", err, tc.wantErr)
			}
			stored, err := s.OIDCProvider(ctx, provider.ID)
			testutil.NoError(t, err)
			if tc.wantErr != nil {
				if stored.ConfigVersion != originalVersion || len(stored.AllowedEmails) != 0 {
					t.Fatalf("rejected admission changed provider: version %d, emails %v", stored.ConfigVersion, stored.AllowedEmails)
				}
				return
			}
			if stored.ConfigVersion <= originalVersion || len(stored.AllowedEmails) != 1 || stored.AllowedEmails[0] != tc.allowed {
				t.Fatalf("admission was not saved: version %d, emails %v", stored.ConfigVersion, stored.AllowedEmails)
			}
			if tc.keepPassword {
				if _, err := s.SetUserPasswordForActor(ctx, "", actor); !errors.Is(err, ErrInvalid) {
					t.Fatalf("removed the password while OIDC no longer admitted the admin: %v", err)
				}
			}
		})
	}
}

func TestOIDCProviderConcurrentEmailChangesKeepOneAdminLogin(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	actor := oidcAdminWithPassword(t, s)
	const email = "admin@example.test"
	one := bindAdminOIDC(t, s, actor, "one", email)
	two := bindAdminOIDC(t, s, actor, "two", email)
	actor = useAdminOIDCLogin(t, s, actor.UserID, one, email)
	providers := []OIDCProvider{one, two}
	requireOneWinner(t, len(providers), ErrInvalid, func(i int) error {
		provider := providers[i]
		provider.AllowedEmails = []string{"other@example.test"}
		_, err := s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, &actor, SaveOIDCProviderOptions{})
		return err
	})
}

func oidcAdminWithPassword(t *testing.T, s *Store) Actor {
	t.Helper()
	ctx := t.Context()
	admin, err := s.BootstrapAdmin(ctx, User{Username: "admin", DisplayName: "Admin", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	actor := Actor{UserID: admin.ID, SessionHash: "password-session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	return actor
}

func bindAdminOIDC(t *testing.T, s *Store, actor Actor, name, verifiedEmail string) OIDCProvider {
	t.Helper()
	provider := oidcTestProvider(t, s, name)
	_, err := s.ResolveOIDC(t.Context(), OIDCResolve{Purpose: "bind", ProviderID: provider.ID, ProviderVersion: provider.ConfigVersion,
		Issuer: provider.Issuer, Subject: "admin-subject", Email: verifiedEmail, UserID: actor.UserID, SessionHash: actor.SessionHash, SessionEpoch: actor.SessionEpoch})
	testutil.NoError(t, err)
	return provider
}

func useAdminOIDCLogin(t *testing.T, s *Store, userID string, provider OIDCProvider, verifiedEmail string) Actor {
	t.Helper()
	ctx := t.Context()
	testutil.NoError(t, s.SetUserPassword(ctx, userID, ""))
	const sessionHash = "oidc-session"
	login, err := s.ResolveOIDC(ctx, OIDCResolve{Purpose: "login", ProviderID: provider.ID, ProviderVersion: provider.ConfigVersion,
		Issuer: provider.Issuer, Subject: "admin-subject", Email: verifiedEmail, NewSessionHash: sessionHash, SessionTTL: time.Hour, AuthenticatedAt: time.Now()})
	testutil.NoError(t, err)
	return Actor{UserID: login.UserID, SessionHash: sessionHash, SessionEpoch: login.SessionEpoch}
}
