package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func bootstrapTestAdmin(t *testing.T, s *Store) User {
	t.Helper()
	u, err := s.BootstrapAdmin(t.Context(), User{Username: "Admin", DisplayName: "Administrator", PasswordHash: "password-hash", ProxyUsername: "Admin@Example"})
	testutil.NoError(t, err)
	return u
}

func TestAccountLifecycleAndIndependentEpochs(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	encoded, err := json.Marshal(admin)
	if err != nil || strings.Contains(string(encoded), "password-hash") || strings.Contains(string(encoded), "PasswordHash") {
		t.Fatalf("password hash exposed in JSON: %s, %v", encoded, err)
	}
	testutil.Requiref(t, strings.HasPrefix(admin.ID, "usr_") && admin.SessionEpoch == 1 && admin.TokenEpoch == 1, "bad admin: %+v", admin)
	if _, err := s.BootstrapAdmin(ctx, User{Username: "second", DisplayName: "Second", PasswordHash: "hash"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second bootstrap: %v", err)
	}
	if u, err := s.UserByUsername(ctx, "ADMIN"); err != nil || u.ID != admin.ID {
		t.Fatalf("username lookup = %+v, %v", u, err)
	}
	if u, err := s.UserByProxyUsername(ctx, "admin@example"); err != nil || u.ID != admin.ID {
		t.Fatalf("proxy lookup = %+v, %v", u, err)
	}
	if err := s.SetUserRole(ctx, admin.ID, "user"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("demoted sole admin: %v", err)
	}
	if err := s.SetUserStatus(ctx, admin.ID, "disabled"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled sole admin: %v", err)
	}
	if err := s.SetUserPassword(ctx, admin.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("builtin accepted proxy as login: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	if err := s.SetUserPassword(ctx, admin.ID, ""); err != nil {
		t.Fatalf("proxy login was not preserved: %v", err)
	}
	if err := s.SetUserProxyUsername(ctx, admin.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("removed sole proxy login: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("builtin"))
	testutil.NoError(t, s.SetUserPassword(ctx, admin.ID, "new-hash"))
	admin, err = s.UserByID(ctx, admin.ID)
	testutil.Requiref(t, err == nil && admin.SessionEpoch == 3 && admin.TokenEpoch == 1, "password epochs: %+v, %v", admin, err)
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "session", admin.ID, "password", admin.SessionEpoch, time.Hour))
	mustExec(t, s.db, `INSERT INTO access_tokens (token_id, token_hash, grant_id, name, owner_user_id, device_scope, token_epoch, user_epoch, created_at) VALUES ('pat','hash','grant','PAT',$1,'{"mode":"all","devices":{}}',0,1,$2)`, admin.ID, time.Now().UnixNano())
	testutil.NoError(t, s.SetUserPassword(ctx, admin.ID, "newer-hash"))
	if _, err := s.VerifyConsoleSession(ctx, "session", time.Hour); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old session accepted: %v", err)
	}
	var patRevoked sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT revoked_at FROM access_tokens WHERE token_id = 'pat'`).Scan(&patRevoked); err != nil || patRevoked.Valid {
		t.Fatalf("password revoked PAT: %v, %v", patRevoked, err)
	}
	testutil.NoError(t, s.RevokeUserTokens(ctx, admin.ID))
	if err := s.db.QueryRowContext(ctx, `SELECT revoked_at FROM access_tokens WHERE token_id = 'pat'`).Scan(&patRevoked); err != nil || !patRevoked.Valid {
		t.Fatalf("PAT still valid: %v, %v", patRevoked, err)
	}
	updated, err := s.UserByID(ctx, admin.ID)
	testutil.Requiref(t, err == nil && updated.SessionEpoch == 4 && updated.TokenEpoch == 2, "epochs after revoke: %+v, %v", updated, err)
}

func TestActivationResetAndRegistration(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	if _, err := s.RegisterUser(ctx, User{Username: "first", DisplayName: "First", PasswordHash: "hash"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("registered with switch off: %v", err)
	}
	testutil.NoError(t, s.SetSelfRegistrationEnabled(ctx, true))
	oidcUser, err := s.CreateUser(ctx, User{DisplayName: "OIDC User"})
	testutil.NoError(t, err)
	if err := s.IssuePasswordResetToken(ctx, "oidc-reset", oidcUser.ID, "reset", admin.ID, 20*time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reset issued without a username: %v", err)
	}
	if u, err := s.RegisterUser(ctx, User{Username: "first", DisplayName: "First", PasswordHash: "hash", Role: "admin"}); err != nil || u.Role != "user" {
		t.Fatalf("registration = %+v, %v", u, err)
	}
	if _, err := s.CreateUserWithActivation(ctx, User{Username: "orphan", DisplayName: "Orphan"}, "bad", "missing-admin", 20*time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid actor: %v", err)
	}
	u, err := s.CreateUserWithActivation(ctx, User{Username: "new-user", DisplayName: "New User"}, "first-token", admin.ID, 20*time.Minute)
	testutil.NoError(t, err)
	if _, err := s.CreateUserWithActivation(ctx, User{Username: "orphan", DisplayName: "Orphan"}, "first-token", admin.ID, 20*time.Minute); err == nil {
		t.Fatal("duplicate activation token issued")
	}
	if _, err := s.UserByUsername(ctx, "orphan"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("orphan account retained: %v", err)
	}
	testutil.NoError(t, s.IssuePasswordResetToken(ctx, "second-token", u.ID, "reset", admin.ID, 20*time.Minute))
	if _, err := s.ValidatePasswordResetToken(ctx, "first-token"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("older token valid: %v", err)
	}
	if token, err := s.ValidatePasswordResetToken(ctx, "second-token"); err != nil || token.UserID != u.ID {
		t.Fatalf("token = %+v, %v", token, err)
	}
	testutil.NoError(t, s.ConsumePasswordResetToken(ctx, "second-token", "set-hash"))
	if err := s.ConsumePasswordResetToken(ctx, "second-token", "other-hash"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("token reused: %v", err)
	}
	got, err := s.UserByID(ctx, u.ID)
	testutil.Requiref(t, err == nil && got.PasswordHash == "set-hash" && got.SessionEpoch == 2 && got.TokenEpoch == 1, "reset state = %+v, %v", got, err)
	testutil.NoError(t, s.IssuePasswordResetToken(ctx, "third-token", u.ID, "reset", admin.ID, 20*time.Minute))
	testutil.NoError(t, s.SetUserStatus(ctx, u.ID, "disabled"))
	testutil.NoError(t, s.SetUserStatus(ctx, u.ID, "active"))
	if err := s.ConsumePasswordResetToken(ctx, "third-token", "old-hash"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled token revived: %v", err)
	}
}

func TestConcurrentBootstrapHasSingleWinner(t *testing.T) {
	ctx := context.Background()
	dsn := postgresTestDSN(t)
	stores := []*Store{openTestStore(t, dsn), openTestStore(t, dsn)}
	requireOneWinner(t, len(stores), ErrInvalid, func(i int) error {
		_, err := stores[i].BootstrapAdmin(ctx, User{Username: "admin", DisplayName: "Admin", PasswordHash: "hash"})
		return err
	})
}

func TestBootstrapRequiresLoginForConfiguredMode(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	if _, err := s.BootstrapAdmin(ctx, User{DisplayName: "Proxy", ProxyUsername: "proxy"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("builtin bootstrap without password accepted: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	if _, err := s.BootstrapAdmin(ctx, User{Username: "admin", DisplayName: "Admin", PasswordHash: "hash"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("proxy bootstrap without mapping accepted: %v", err)
	}
	if _, err := s.BootstrapAdmin(ctx, User{DisplayName: "Proxy", ProxyUsername: "proxy"}); err != nil {
		t.Fatalf("proxy bootstrap rejected: %v", err)
	}
}

func TestConsoleSessionEpochAndReauthentication(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "old", u.ID, "password", u.SessionEpoch, time.Hour))
	verified, err := s.VerifyConsoleSession(ctx, "old", time.Hour)
	wantUser := u
	wantUser.PasswordHash = ""
	if err != nil || !verified.HasPassword || verified.User != wantUser {
		t.Fatalf("unexpected verified user metadata: %+v, %v", verified.User, err)
	}
	reauthenticatedAt, err := s.ReauthenticateConsoleSessionForEpoch(ctx, "old", u.ID, u.SessionEpoch)
	testutil.NoError(t, err)
	verified, err = s.VerifyConsoleSession(ctx, "old", time.Hour)
	if err != nil || reauthenticatedAt.IsZero() || !verified.Session.ReauthenticatedAt.Equal(reauthenticatedAt) {
		t.Fatalf("committed reauthentication timestamp %v differs from persisted %v: %v", reauthenticatedAt, verified.Session.ReauthenticatedAt, err)
	}
	testutil.NoError(t, s.RevokeUserSessions(ctx, u.ID))
	if err := s.CreateConsoleSessionForEpoch(ctx, "stale", u.ID, "password", u.SessionEpoch, time.Hour); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale login accepted: %v", err)
	}
	if reauthenticatedAt, err := s.ReauthenticateConsoleSessionForEpoch(ctx, "old", u.ID, u.SessionEpoch); !errors.Is(err, ErrInvalid) || !reauthenticatedAt.IsZero() {
		t.Fatalf("stale reauth accepted: %v, %v", reauthenticatedAt, err)
	}
	if _, err := s.VerifyConsoleSession(ctx, "old", time.Hour); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked session accepted: %v", err)
	}
}

func TestUsersByIDsReturnsAccountMetadata(t *testing.T) {
	s := postgresTestStore(t)
	admin := bootstrapTestAdmin(t, s)
	disabled, err := s.CreateUser(t.Context(), User{DisplayName: "Disabled", Status: "disabled"})
	testutil.NoError(t, err)
	// Put a known ID in each batch and leave duplicate and missing IDs in the input.
	ids := make([]string, 501)
	ids[0], ids[1], ids[500] = admin.ID, admin.ID, disabled.ID
	users, err := s.UsersByIDs(t.Context(), ids)
	if err != nil || len(users) != 2 {
		t.Fatalf("UsersByIDs returned %d accounts, %v", len(users), err)
	}
	admin.PasswordHash = ""
	testutil.Require(t, users[admin.ID] == admin, "admin metadata did not match")
	got := users[disabled.ID]
	if got.DisabledAt == nil || !got.DisabledAt.Equal(*disabled.DisabledAt) || got.DisplayName != disabled.DisplayName || got.Status != "disabled" {
		t.Fatal("disabled account metadata did not match")
	}
}

func TestConcurrentPasswordResetOnlyConsumesOnce(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.IssuePasswordResetToken(ctx, "once", admin.ID, "reset", admin.ID, 20*time.Minute))
	hashes := []string{"hash-a", "hash-b"}
	winner := requireOneWinner(t, len(hashes), ErrInvalid, func(i int) error {
		return s.ConsumePasswordResetToken(ctx, "once", hashes[i])
	})
	u, err := s.UserByID(ctx, admin.ID)
	testutil.Requiref(t, err == nil && u.SessionEpoch == 2 && u.TokenEpoch == 1 && u.PasswordHash == hashes[winner], "user after reset %+v: %v", u, err)
}

func TestCleanupExpiredAccountFlows(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	now := time.Now().UnixNano()
	mustExec(t, s.db, `INSERT INTO oidc_providers (provider_id,display_name,issuer,client_id,client_secret_env,created_at,updated_at) VALUES ('provider','Provider','https://example.test','client','REMOTE_MCP_OIDC_SECRET_TEST',$1,$1)`, now)
	for _, tc := range []struct {
		id      string
		expires int64
	}{{"expired", now - 1}, {"active", now + int64(time.Hour)}} {
		mustExec(t, s.db, `INSERT INTO oidc_auth_flows (flow_id,purpose,provider_id,browser_binding_hash,state,nonce,pkce_verifier,provider_version,created_at,expires_at) VALUES ($1,'login','provider','binding',$1,'nonce','verifier',1,$2,$3)`, tc.id, now, tc.expires)
		mustExec(t, s.db, `INSERT INTO password_reset_tokens (token_hash,user_id,purpose,created_by,created_at,expires_at) VALUES ($1,$2,'reset',$2,$3,$4)`, tc.id, u.ID, now, tc.expires)
	}
	testutil.NoError(t, s.Cleanup(ctx))
	for _, table := range []string{"oidc_auth_flows", "password_reset_tokens"} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("%s remaining %d: %v", table, count, err)
		}
	}
}

func TestAdminActorIsRecheckedInsideMutation(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "admin-session", admin.ID, "password", admin.SessionEpoch, time.Hour))
	actor := Actor{UserID: admin.ID, SessionHash: "admin-session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, s.SetSelfRegistrationEnabledForActor(ctx, true, actor))
	old := time.Now().Add(-11 * time.Minute).UnixNano()
	mustExec(t, s.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = 'admin-session'`, old)
	if err := s.SetPausedForActor(ctx, true, actor); err != nil {
		t.Fatalf("pause unnecessarily required reauth: %v", err)
	}
	if _, err := s.RevokeAllForActor(ctx, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("stale reauth accepted: %v", err)
	}
	if _, err := s.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, admin.SessionEpoch); err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateUser(ctx, User{Username: "other-admin", DisplayName: "Other", PasswordHash: "hash", Role: "admin"})
	testutil.NoError(t, err)
	testutil.NoError(t, s.SetUserRole(ctx, admin.ID, "user"))
	if err := s.SetUserRoleForActor(ctx, other.ID, "user", actor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("demoted actor accepted: %v", err)
	}
	testutil.NoError(t, s.SetUserRole(ctx, admin.ID, "admin"))
	testutil.NoError(t, s.RevokeConsoleSession(ctx, actor.SessionHash))
	if err := s.SetSelfRegistrationEnabledForActor(ctx, false, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked actor accepted: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	proxyActor := Actor{UserID: admin.ID, SessionEpoch: admin.SessionEpoch, ProxyUsername: "admin@example"}
	if err := s.SetPausedForActor(ctx, false, proxyActor); err != nil {
		t.Fatalf("mapped proxy rejected: %v", err)
	}
	testutil.NoError(t, s.SetUserProxyUsername(ctx, admin.ID, "new@example"))
	if err := s.SetPausedForActor(ctx, true, proxyActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale proxy mapping accepted: %v", err)
	}
}

func TestPersonalActorRevocationAndMappingAreRechecked(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "personal", u.ID, "password", u.SessionEpoch, time.Hour))
	actor := Actor{UserID: u.ID, SessionHash: "personal", SessionEpoch: u.SessionEpoch}
	testutil.NoError(t, s.RevokeConsoleSession(ctx, "personal"))
	if _, err := s.SetUserPasswordForActor(ctx, "new-hash", actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("password changed by revoked session: %v", err)
	}
	if _, err := s.RevokeUserTokensForActor(ctx, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tokens revoked by revoked session: %v", err)
	}
	current, err := s.UserByID(ctx, u.ID)
	testutil.Requiref(t, err == nil && current.TokenEpoch == 1 && current.PasswordHash == "password-hash", "unauthorized mutation: %+v, %v", current, err)
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	proxyActor := Actor{UserID: u.ID, ProxyUsername: u.ProxyUsername, SessionEpoch: u.SessionEpoch, ProxyReauthConfirmed: true}
	testutil.NoError(t, s.SetUserProxyUsername(ctx, u.ID, "replacement@example"))
	if _, err := s.RevokeUserSessionsForActor(ctx, proxyActor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old proxy mapping accepted: %v", err)
	}
}

func TestActorAndReauthRejectIdleSession(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	u := bootstrapTestAdmin(t, s)
	testutil.NoError(t, s.SetConsoleSessionIdleTimeout(time.Minute))
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, "idle", u.ID, "password", u.SessionEpoch, time.Hour))
	mustExec(t, s.db, `UPDATE console_sessions SET last_seen_at = $1 WHERE session_hash = 'idle'`, time.Now().Add(-2*time.Minute).UnixNano())
	actor := Actor{UserID: u.ID, SessionHash: "idle", SessionEpoch: u.SessionEpoch}
	if _, err := s.ReauthenticateConsoleSessionForEpoch(ctx, "idle", u.ID, u.SessionEpoch); !errors.Is(err, ErrInvalid) {
		t.Fatalf("idle session reauthenticated: %v", err)
	}
	if _, err := s.RevokeUserTokensForActor(ctx, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("idle session mutated tokens: %v", err)
	}
}
