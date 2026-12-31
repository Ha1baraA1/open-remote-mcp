package store

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOIDCGroupNarrowingRequiresVerifiedIndependentLogin(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	const email = "admin@example.test"
	actor := oidcAdminWithPassword(t, s)
	primary := bindAdminOIDC(t, s, actor, "primary", email)
	alternate := bindAdminOIDC(t, s, actor, "alternate", email)
	actor = useAdminOIDCLogin(t, s, actor.UserID, primary, email)
	primary.AllowedGroups = []string{"operators"}
	requireRejected := func() {
		t.Helper()
		if _, err := s.SaveOIDCProvider(ctx, primary, primary.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("group restriction without an independently verified Console login: %v", err)
		}
		saved, err := s.OIDCProvider(ctx, primary.ID)
		if err != nil || saved.ConfigVersion != primary.ConfigVersion || len(saved.AllowedGroups) != 0 {
			t.Fatalf("rejected group restriction changed the provider: %+v, %v", saved, err)
		}
	}
	requireRejected()
	if _, err := s.ResolveOIDC(ctx, OIDCResolve{Purpose: "oauth", ProviderID: alternate.ID, ProviderVersion: alternate.ConfigVersion,
		Issuer: alternate.Issuer, Subject: "admin-subject", Email: email}); err != nil {
		t.Fatal(err)
	}
	requireRejected()
	verifyAdminConsoleOIDC(t, s, alternate)
	alternate.ClientID = "updated-client"
	var err error
	alternate, err = s.SaveOIDCProvider(ctx, alternate, alternate.ConfigVersion, &actor, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	requireRejected()
	verifyAdminConsoleOIDC(t, s, alternate)
	alternate.DisplayName = "Cosmetic edit"
	if _, err := s.SaveOIDCProvider(ctx, alternate, alternate.ConfigVersion, &actor, SaveOIDCProviderOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveOIDCProvider(ctx, primary, primary.ConfigVersion, &actor, SaveOIDCProviderOptions{}); err != nil {
		t.Fatalf("verified alternate Console login should permit the restriction: %v", err)
	}
}

func TestOIDCGroupNarrowingAllowsPasswordButProtectsItsRemoval(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	actor := oidcAdminWithPassword(t, s)
	provider := bindAdminOIDC(t, s, actor, "primary", "admin@example.test")
	provider.AllowedGroups = []string{"operators"}
	if _, err := s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid password verifier counted as available: %v", err)
	}
	password, err := config.HashPasswordWithIterations("test-password-32", config.MinPasswordIterations)
	testutil.NoError(t, err)
	testutil.NoError(t, s.SetUserPassword(ctx, actor.UserID, password))
	admin, err := s.UserByID(ctx, actor.UserID)
	testutil.NoError(t, err)
	actor.SessionHash, actor.SessionEpoch = "verified-password", admin.SessionEpoch
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	provider, err = s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, &actor, SaveOIDCProviderOptions{})
	testutil.Requiref(t, err == nil, "usable local password should permit the restriction: %v", err)
	if err := s.SetUserPassword(ctx, actor.UserID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unverified restricted OIDC counted as a fallback for password removal: %v", err)
	}
	verifyAdminConsoleOIDC(t, s, provider)
	if err := s.SetUserPassword(ctx, actor.UserID, ""); err != nil {
		t.Fatalf("verified OIDC did not count as a fallback: %v", err)
	}
	provider.AllowedGroups = []string{"new-group", "operators"}
	provider, err = s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.Requiref(t, err == nil, "widening the same claim should remain available: %v", err)
	provider.AllowedGroups = []string{"new-group"}
	if _, err := s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, nil, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("removing an admitted group without a fallback: %v", err)
	}
	provider.AllowedGroups = []string{"new-group", "operators"}
	provider.GroupsClaim = "realm.groups"
	if _, err := s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, nil, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("changing the claim path without a fallback: %v", err)
	}
}

func TestConcurrentOIDCGroupRestrictionsPreserveVerifiedLogin(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	const email = "admin@example.test"
	actor := oidcAdminWithPassword(t, s)
	one := bindAdminOIDC(t, s, actor, "one", email)
	two := bindAdminOIDC(t, s, actor, "two", email)
	actor = useAdminOIDCLogin(t, s, actor.UserID, one, email)
	verifyAdminConsoleOIDC(t, s, two)
	providers := []OIDCProvider{one, two}
	requireOneWinner(t, len(providers), ErrOIDCAdminFallbackRequired, func(i int) error {
		provider := providers[i]
		provider.AllowedGroups = []string{"operators"}
		_, err := s.SaveOIDCProvider(ctx, provider, provider.ConfigVersion, &actor, SaveOIDCProviderOptions{})
		return err
	})
}

func verifyAdminConsoleOIDC(t *testing.T, s *Store, provider OIDCProvider) {
	t.Helper()
	_, err := s.ResolveOIDC(t.Context(), OIDCResolve{Purpose: "login", ProviderID: provider.ID, ProviderVersion: provider.ConfigVersion,
		Issuer: provider.Issuer, Subject: "admin-subject", Email: "admin@example.test",
		NewSessionHash: fmt.Sprintf("console-%s-%d", provider.ID, provider.ConfigVersion), SessionTTL: time.Hour})
	testutil.NoError(t, err)
}
