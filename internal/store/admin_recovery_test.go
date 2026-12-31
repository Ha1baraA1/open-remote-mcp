package store

import (
	"errors"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRecoverAdminPasswordRequiresAnActiveAdminAndBuiltinMode(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	creator := oidcAdminWithPassword(t, s)
	target, err := s.CreateUser(ctx, User{DisplayName: "OIDC account"})
	testutil.NoError(t, err)
	password, err := config.HashPasswordWithIterations("recovery-test-password", config.MinPasswordIterations)
	testutil.NoError(t, err)
	if err := s.RecoverAdminPassword(ctx, target.ID, "recovery-admin", password); !errors.Is(err, ErrInvalid) {
		t.Fatalf("recovery changed an ordinary user: %v", err)
	}
	testutil.NoError(t, s.SetUserRole(ctx, target.ID, "admin"))
	testutil.NoError(t, s.SetUserStatus(ctx, target.ID, "disabled"))
	if err := s.RecoverAdminPassword(ctx, target.ID, "recovery-admin", password); !errors.Is(err, ErrInvalid) {
		t.Fatalf("recovery changed a disabled administrator: %v", err)
	}
	testutil.NoError(t, s.SetUserStatus(ctx, target.ID, "active"))
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	if err := s.RecoverAdminPassword(ctx, target.ID, "recovery-admin", password); !errors.Is(err, ErrInvalid) {
		t.Fatalf("recovery changed credentials in proxy mode: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("builtin"))
	for _, name := range []string{"", "admin"} {
		if err := s.RecoverAdminPassword(ctx, target.ID, name, password); !errors.Is(err, ErrInvalid) {
			t.Fatalf("recovery accepted missing or occupied username %q: %v", name, err)
		}
	}
	testutil.NoError(t, s.RecoverAdminPassword(ctx, target.ID, "recovery-admin", password))
	saved, err := s.UserByUsername(ctx, "recovery-admin")
	if err != nil || saved.ID != target.ID || saved.Role != "admin" || saved.PasswordHash != password {
		t.Fatalf("recovery did not set credentials on the original administrator: %v", err)
	}
	if _, err := s.VerifyConsoleSession(ctx, creator.SessionHash, 0); err != nil {
		t.Fatalf("recovery revoked another user's session: %v", err)
	}
}
