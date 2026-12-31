package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func oidcTestUser(t *testing.T, s *Store, id, role, password string) {
	t.Helper()
	now := time.Now().UTC().UnixNano()
	username := ""
	if password != "" {
		username = id
	}
	mustExec(t, s.db, `INSERT INTO users
		(user_id,display_name,password_hash,role,status,session_epoch,token_epoch,created_at,updated_at,username,username_normalized)
		VALUES ($1,$1,$2,$3,'active',1,1,$4,$4,$5,$5)`, id, nullableString(password), role, now, nullableString(username))
}

func oidcTestProvider(t *testing.T, s *Store, id string) OIDCProvider {
	t.Helper()
	p := OIDCProvider{ID: id, DisplayName: id, Issuer: "https://" + id + ".example", ClientID: "client",
		ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_EXAMPLE", Scopes: []string{"openid"}, GroupsClaim: "groups",
		UsernameClaim: "preferred_username", Enabled: true, EnabledForConsole: true, EnabledForOAuth: true}
	saved, err := s.SaveOIDCProvider(t.Context(), p, 0, nil, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	return saved
}

func oidcTestVersion(version int64) func(OIDCProvider) bool {
	return func(provider OIDCProvider) bool { return provider.ConfigVersion == version }
}

func oidcTestSession(t *testing.T, s *Store, userID, hash string) {
	t.Helper()
	now := time.Now().UTC()
	mustExec(t, s.db, `INSERT INTO console_sessions
		(session_hash,user_id,auth_method,session_epoch,reauthenticated_at,created_at,last_seen_at,expires_at)
		VALUES ($1,$2,'password',1,$3,$3,$3,$4)`, hash, userID, now.UnixNano(), now.Add(time.Hour).UnixNano())
}

func TestOIDCProviderProtectsLastAdminAndBindings(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	oidcTestUser(t, s, "usr_admin", "admin", "")
	oidcTestSession(t, s, "usr_admin", "admin-session")
	actor := Actor{UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1}
	p := oidcTestProvider(t, s, "one")
	_, err := s.ResolveOIDC(ctx, OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion,
		Issuer: p.Issuer, Subject: "subject", UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1})
	testutil.NoError(t, err)
	p.Enabled = false
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled last login method: %v", err)
	}
	p.Enabled = true
	p.Issuer = "https://other.example"
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{ConfirmSecretEnvReuse: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("changed last admin's issuer: %v", err)
	}
	p.Issuer = "https://one.example"
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor); !errors.Is(err, ErrOIDCProviderInUse) {
		t.Fatalf("deleted bound provider: %v", err)
	}
	if err := s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unlinked last login method: %v", err)
	}
	mustExec(t, s.db, `UPDATE users SET username='admin', username_normalized='admin', password_hash='hash' WHERE user_id='usr_admin'`)
	p.Enabled = false
	next, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{})
	testutil.Requiref(t, err == nil && next.ConfigVersion == p.ConfigVersion+1, "disable after adding password: %+v %v", next, err)
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update succeeded: %v", err)
	}
	encoded, err := json.Marshal(next)
	testutil.Requiref(t, err == nil && !strings.Contains(string(encoded), "REMOTE_MCP_OIDC_SECRET"), "secret reference leaked: %s %v", encoded, err)
	testutil.NoError(t, s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor))
	testutil.NoError(t, s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(next.ConfigVersion), &actor))
}

func TestOIDCProviderConcurrentUpdates(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	oidcTestUser(t, s, "usr_admin", "admin", "hash")
	oidcTestSession(t, s, "usr_admin", "admin-session")
	actor := Actor{UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1}
	original := oidcTestProvider(t, s, "one")
	names := []string{"first", "second"}
	results := make([]OIDCProvider, len(names))
	index := requireOneWinner(t, len(names), ErrConflict, func(i int) error {
		p := original
		p.DisplayName = names[i]
		var err error
		results[i], err = s.SaveOIDCProvider(ctx, p, original.ConfigVersion, &actor, SaveOIDCProviderOptions{})
		return err
	})
	winner := results[index]
	stored, err := s.OIDCProvider(ctx, original.ID)
	if err != nil || stored.DisplayName != winner.DisplayName || stored.ConfigVersion != winner.ConfigVersion || stored.ConfigVersion <= original.ConfigVersion {
		t.Fatalf("unexpected saved provider: %+v, %v", stored, err)
	}

	missing := original
	missing.ID = "missing"
	if _, err := s.SaveOIDCProvider(ctx, missing, original.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing provider update: %v", err)
	}
	if _, err := s.SaveOIDCProvider(ctx, original, 0, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate provider creation: %v", err)
	}
}

func TestOIDCIssuerOrigin(t *testing.T) {
	const issuerOrigin = "https://issuer.example:443"
	const idnaOrigin = "https://xn--bcher-kva.example:443"
	const ipv4Origin = "https://192.0.2.1:443"
	for _, tc := range []struct {
		name   string
		issuer string
		want   string
	}{
		{"implicit HTTPS port", "https://issuer.example/tenant", issuerOrigin},
		{"explicit HTTPS port", "https://issuer.example:443/issuer", issuerOrigin},
		{"single ASCII root dot", "https://ISSUER.example./tenant", issuerOrigin},
		{"implicit HTTP port", "http://issuer.example/tenant", "http://issuer.example:80"},
		{"explicit HTTP port", "http://issuer.example:80/tenant", "http://issuer.example:80"},
		{"IDNA host", "https://xn--bcher-kva.example/tenant", idnaOrigin},
		{"Unicode host and root dot", "https://BÜCHER。example｡/tenant", idnaOrigin},
		{"IPv4", "https://192.0.2.1/tenant", ipv4Origin},
		{"IPv4-mapped IPv6", "https://[::ffff:192.0.2.1]/tenant", ipv4Origin},
		{"different host", "https://other.example/tenant", "https://other.example:443"},
		{"different port", "https://issuer.example:8443/tenant", "https://issuer.example:8443"},
		{"different scheme", "http://issuer.example:443/tenant", "http://issuer.example:443"},
		{"multiple ASCII root dots", "https://issuer.example../tenant", ""},
		{"mixed root dots", "https://issuer.example。./tenant", ""},
		{"multiple Unicode root dots", "https://bücher.example．｡/tenant", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := OIDCIssuerOrigin(tc.issuer)
			if tc.want == "" {
				if got != "" || !errors.Is(err, ErrInvalid) {
					t.Fatalf("OIDCIssuerOrigin(%q) = %q, %v, want ErrInvalid", tc.issuer, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("OIDCIssuerOrigin(%q) = %q, %v, want %q", tc.issuer, got, err, tc.want)
			}
		})
	}
}

func TestOIDCProviderSecretReuseAfterIssuerChange(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	p := oidcTestProvider(t, s, "one")
	ring, err := secretbox.NewKeyring(bytes.Repeat([]byte{1}, 32))
	testutil.NoError(t, err)
	seal := func(secret string) string {
		t.Helper()
		encoded, err := ring.Seal("oidc-provider", "oidc_providers:"+p.ID, "client_secret", []byte(secret))
		testutil.NoError(t, err)
		return encoded
	}
	p.ClientSecretEncrypted, p.ClientSecretEnv = seal("initial"), ""
	p.Issuer = "https://ONE.example.:0443/first"
	p, err = s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	p.Issuer = "https://one.example/second"
	p, err = s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.Requiref(t, err == nil, "equivalent origin rejected: %v", err)
	for _, issuer := range []string{"https://two.example", "https://one.example:8443", "http://one.example"} {
		updated := p
		updated.Issuer = issuer
		opts := SaveOIDCProviderOptions{ConfirmSecretEnvReuse: true}
		if _, err := s.SaveOIDCProvider(ctx, updated, p.ConfigVersion, nil, opts); !errors.Is(err, ErrInvalid) {
			t.Errorf("old encrypted secret accepted for origin %s: %v", issuer, err)
		}
	}
	p.Issuer, p.ClientSecretEncrypted = "https://two.example", seal("replacement")
	p, err = s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.Requiref(t, err == nil, "replacement secret rejected: %v", err)
	p.ClientSecretEncrypted, p.ClientSecretEnv = "", "REMOTE_MCP_OIDC_SECRET_TEST"
	p, err = s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	p.Issuer = "https://three.example"
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("env secret reused without confirmation: %v", err)
	}
	opts := SaveOIDCProviderOptions{ConfirmSecretEnvReuse: true}
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, opts); err != nil {
		t.Fatalf("confirmed env secret reuse rejected: %v", err)
	}
}

func TestOIDCProviderUpdateConflictRollsBack(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	original := oidcTestProvider(t, s, "one")
	// Move the stored version after the transaction's read and before its
	// conditional UPDATE, exercising the zero-rows path deterministically.
	mustExec(t, s.db, `CREATE FUNCTION bump_provider() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN UPDATE oidc_providers SET config_version = config_version + 100 WHERE provider_id = 'one'; RETURN NULL; END $$`)
	mustExec(t, s.db, `CREATE TRIGGER force_oidc_provider_race AFTER UPDATE OF value ON system_state
		FOR EACH ROW WHEN (NEW.key = 'oidc_provider_version') EXECUTE FUNCTION bump_provider()`)
	changed := original
	changed.DisplayName = "changed"
	if _, err := s.SaveOIDCProvider(ctx, changed, original.ConfigVersion, nil, SaveOIDCProviderOptions{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("conditional update should conflict: %v", err)
	}
	stored, err := s.OIDCProvider(ctx, original.ID)
	if err != nil || stored.DisplayName != original.DisplayName || stored.ConfigVersion != original.ConfigVersion {
		t.Fatalf("conflicted update did not roll back: %+v, %v", stored, err)
	}
	mustExec(t, s.db, `DROP TRIGGER force_oidc_provider_race ON system_state`)
	saved, err := s.SaveOIDCProvider(ctx, changed, original.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.Requiref(t, err == nil && saved.ConfigVersion == original.ConfigVersion+1, "retry after rollback: %+v, %v", saved, err)
}

func TestOIDCSignupAndIdentityGuard(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	p := oidcTestProvider(t, s, "one")
	p.AllowSignup = true
	p, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	r := OIDCResolve{Purpose: "login", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer, Subject: "subject"}
	if _, err := s.ResolveOIDC(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("signup allowed while global switch off: %v", err)
	}
	mustExec(t, s.db, `UPDATE system_state SET value='1' WHERE key='allow_self_registration'`)
	r.Purpose = "oauth"
	if _, err := s.ResolveOIDC(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("OAuth allowed implicit signup: %v", err)
	}
	r.Purpose = "login"
	created, err := s.ResolveOIDC(ctx, r)
	testutil.Requiref(t, err == nil && created.Created && strings.HasPrefix(created.UserID, "usr_"), "signup: %+v %v", created, err)
	r.Purpose = "oauth"
	got, err := s.ResolveOIDC(ctx, r)
	testutil.Requiref(t, err == nil && !got.Created && got.UserID == created.UserID && got.TokenEpoch == 1, "linked OAuth login: %+v %v", got, err)
	oidcTestUser(t, s, "usr_other", "user", "hash")
	oidcTestSession(t, s, "usr_other", "other-session")
	bind := r
	bind.Purpose, bind.UserID, bind.SessionHash, bind.SessionEpoch = "bind", "usr_other", "other-session", 1
	if _, err := s.ResolveOIDC(ctx, bind); !errors.Is(err, ErrInvalid) {
		t.Fatalf("identity bound to another user: %v", err)
	}
	p.DisplayName = "changed"
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveOIDC(ctx, r); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale provider revision accepted: %v", err)
	}
}

func TestOIDCSignupNormalizesUserDisplayName(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	p := oidcTestProvider(t, s, "one")
	p.AllowSignup = true
	p, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	testutil.NoError(t, s.SetSelfRegistrationEnabled(ctx, true))
	for _, tt := range []struct{ subject, displayName, want string }{
		{"blank", " \t\n", "OIDC user"},
		{"padded", "  Alice  ", "Alice"},
		{"ascii", strings.Repeat("a", 300), strings.Repeat("a", 256)},
		{"unicode", strings.Repeat("中", 86), strings.Repeat("中", 85)},
		{"trailing-space", strings.Repeat("x", 255) + "  y", strings.Repeat("x", 255)},
	} {
		t.Run(tt.subject, func(t *testing.T) {
			result, err := s.ResolveOIDC(ctx, OIDCResolve{Purpose: "login", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer, Subject: tt.subject, DisplayName: tt.displayName})
			testutil.Requiref(t, err == nil && result.Created, "signup: %+v, %v", result, err)
			user, err := s.UserByID(ctx, result.UserID)
			if err != nil || user.DisplayName != tt.want || len(user.DisplayName) > 256 || !utf8.ValidString(user.DisplayName) {
				t.Fatalf("user display name = %q, %v; want %q", user.DisplayName, err, tt.want)
			}
			identities, err := s.ListOIDCIdentities(ctx, result.UserID)
			if err != nil || len(identities) != 1 || identities[0].DisplayName != tt.displayName {
				t.Fatalf("provider identity display name changed: %+v, %v", identities, err)
			}
		})
	}
}

func TestOIDCDeleteProviderPreconditionAndBindingConflict(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	oidcTestUser(t, s, "usr_admin", "admin", "hash")
	oidcTestSession(t, s, "usr_admin", "admin-session")
	actor := Actor{UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1}
	p := oidcTestProvider(t, s, "one")
	staleVersion := p.ConfigVersion
	p.DisplayName = "Updated"
	p, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{})
	testutil.NoError(t, err)
	flow := OIDCFlow{ID: "flow", Purpose: "login", ProviderID: p.ID, ProviderVersion: p.ConfigVersion,
		State: "state", Nonce: "nonce", PKCEVerifier: "verifier", BindingHash: "binding", NextPath: "/", ExpiresAt: time.Now().Add(time.Minute)}
	if _, err := s.CreateOIDCFlow(ctx, flow, false); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(staleVersion), &actor); !errors.Is(err, ErrOIDCProviderChanged) {
		t.Fatalf("stale delete = %v; want failed precondition", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_auth_flows WHERE flow_id=$1`, flow.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("stale delete changed flow: count=%d, %v", count, err)
	}
	if _, err := s.ResolveOIDC(ctx, OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion,
		Issuer: p.Issuer, Subject: "subject", UserID: actor.UserID, SessionHash: actor.SessionHash, SessionEpoch: actor.SessionEpoch}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(staleVersion), &actor); !errors.Is(err, ErrOIDCProviderInUse) {
		t.Fatalf("stale bound delete = %v; want binding conflict", err)
	}
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor); !errors.Is(err, ErrOIDCProviderInUse) {
		t.Fatalf("current bound delete = %v; want binding conflict", err)
	}
	if err := s.DeleteOIDCProvider(ctx, "missing", oidcTestVersion(p.ConfigVersion), &actor); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing provider delete = %v; want not found", err)
	}
	stored, err := s.OIDCProvider(ctx, p.ID)
	testutil.Requiref(t, err == nil && stored.ConfigVersion == p.ConfigVersion, "provider changed after rejected deletions: %+v, %v", stored, err)
	unbound := oidcTestProvider(t, s, "unbound")
	if err := s.DeleteOIDCProvider(ctx, unbound.ID, oidcTestVersion(unbound.ConfigVersion), &actor); err != nil {
		t.Fatalf("current unbound delete: %v", err)
	}
	if _, err := s.OIDCProvider(ctx, unbound.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted provider still found: %v", err)
	}
}

func TestOIDCDeleteProviderCASFailureRollsBack(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	p := oidcTestProvider(t, s, "one")
	flow := OIDCFlow{ID: "flow", Purpose: "login", ProviderID: p.ID, ProviderVersion: p.ConfigVersion,
		State: "state", Nonce: "nonce", PKCEVerifier: "verifier", BindingHash: "binding", NextPath: "/", ExpiresAt: time.Now().Add(time.Minute)}
	if _, err := s.CreateOIDCFlow(ctx, flow, false); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `CREATE FUNCTION bump_provider() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN UPDATE oidc_providers SET config_version = config_version + 100 WHERE provider_id = 'one'; RETURN NULL; END $$`)
	mustExec(t, s.db, `CREATE TRIGGER force_oidc_delete_race AFTER DELETE ON oidc_auth_flows
		FOR EACH ROW WHEN (OLD.provider_id = 'one') EXECUTE FUNCTION bump_provider()`)
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), nil); !errors.Is(err, ErrOIDCProviderChanged) {
		t.Fatalf("conditional delete = %v; want failed precondition", err)
	}
	stored, err := s.OIDCProvider(ctx, p.ID)
	testutil.Requiref(t, err == nil && stored.ConfigVersion == p.ConfigVersion, "conflicted delete did not restore provider: %+v, %v", stored, err)
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_auth_flows WHERE flow_id=$1`, flow.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("conflicted delete did not restore flow: count=%d, %v", count, err)
	}
	mustExec(t, s.db, `DROP TRIGGER force_oidc_delete_race ON oidc_auth_flows`)
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), nil); err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
}

func TestOIDCFlowAtomicConsumptionAndSessionFence(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	oidcTestUser(t, s, "usr_user", "user", "hash")
	p := oidcTestProvider(t, s, "one")
	now := time.Now().UTC()
	oidcTestSession(t, s, "usr_user", "session")
	f := OIDCFlow{ID: "flow", Purpose: "bind", ProviderID: p.ID, UserID: "usr_user", SessionHash: "session",
		BindingHash: "binding", State: "state", Nonce: "nonce", PKCEVerifier: "verifier", NextPath: "/devices",
		ProviderVersion: p.ConfigVersion, ExpiresAt: now.Add(time.Minute)}
	if _, err := s.CreateOIDCFlow(ctx, f, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("created binding flow without epoch: %v", err)
	}
	f.SessionEpoch = 1
	created, err := s.CreateOIDCFlow(ctx, f, false)
	testutil.Requiref(t, err == nil && created.SessionEpoch == 1, "create flow: %+v %v", created, err)
	if _, err := s.ConsumeOIDCFlow(ctx, p.ID, f.State, "wrong", f.UserID, f.SessionHash, "", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted wrong binding: %v", err)
	}
	if _, err := s.ConsumeOIDCFlow(ctx, p.ID, f.State, f.BindingHash, "usr_other", f.SessionHash, "", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted wrong user: %v", err)
	}
	if _, err := s.ConsumeOIDCFlow(ctx, p.ID, f.State, f.BindingHash, f.UserID, f.SessionHash, "", false); err != nil {
		t.Fatalf("consume bound flow: %v", err)
	}
	mustExec(t, s.db, `UPDATE console_sessions SET revoked_at=$1 WHERE session_hash='session'`, now.UnixNano())
	_, err = s.ResolveOIDC(ctx, OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion,
		Issuer: p.Issuer, Subject: "subject", UserID: f.UserID, SessionHash: f.SessionHash, SessionEpoch: created.SessionEpoch})
	testutil.Requiref(t, errors.Is(err, ErrInvalid), "revoked session bound identity: %v", err)

	login := OIDCFlow{ID: "login", Purpose: "login", ProviderID: p.ID,
		BindingHash: "binding", State: "login-state", Nonce: "nonce", PKCEVerifier: "verifier", NextPath: "/devices",
		ProviderVersion: p.ConfigVersion, ExpiresAt: now.Add(time.Minute)}
	if _, err := s.CreateOIDCFlow(ctx, login, false); err != nil {
		t.Fatal(err)
	}
	requireOneWinner(t, 2, ErrInvalid, func(int) error {
		_, err := s.ConsumeOIDCFlow(ctx, p.ID, login.State, login.BindingHash, "", "", "", false)
		return err
	})
}

func TestOIDCProviderRevisionSurvivesDeleteAndRecreate(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	old := oidcTestProvider(t, s, "one")
	testutil.NoError(t, s.DeleteOIDCProvider(ctx, old.ID, oidcTestVersion(old.ConfigVersion), nil))
	next := oidcTestProvider(t, s, "one")
	if next.ConfigVersion <= old.ConfigVersion {
		t.Fatalf("reused provider revision: old %d, new %d", old.ConfigVersion, next.ConfigVersion)
	}
	_, err := s.ResolveOIDC(ctx, OIDCResolve{Purpose: "oauth", ProviderID: old.ID, ProviderVersion: old.ConfigVersion,
		Issuer: old.Issuer, Subject: "subject"})
	testutil.Requiref(t, errors.Is(err, ErrInvalid), "old exchange accepted by recreated provider: %v", err)
}

func TestOIDCProviderRetainsLoginCapableAdmin(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	for _, id := range []string{"usr_a", "usr_b"} {
		oidcTestUser(t, s, id, "admin", "")
	}
	p := oidcTestProvider(t, s, "one")
	for _, id := range []string{"usr_a", "usr_b"} {
		mustExec(t, s.db, `INSERT INTO user_oidc_identities
			(issuer,subject,user_id,provider_id,email,display_name,created_at) VALUES ($1,$2,$2,$3,'','',$4)`,
			p.Issuer, id, p.ID, time.Now().UTC().UnixNano())
	}
	mustExec(t, s.db, `UPDATE users SET proxy_username='admin',proxy_username_normalized='admin' WHERE user_id='usr_a'`)
	p.Enabled = false
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled provider for both active admins, or counted unavailable proxy mapping: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, nil, SaveOIDCProviderOptions{}); err != nil {
		t.Fatalf("proxy login should remain available: %v", err)
	}
}

func TestOIDCSessionCreationReauthAndUnlinkAreGuarded(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	oidcTestUser(t, s, "usr_user", "user", "hash")
	oidcTestSession(t, s, "usr_user", "initial")
	p := oidcTestProvider(t, s, "one")
	bind := OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer,
		Subject: "subject", UserID: "usr_user", SessionHash: "initial", SessionEpoch: 1}
	if _, err := s.ResolveOIDC(ctx, bind); err != nil {
		t.Fatal(err)
	}
	login := OIDCResolve{Purpose: "login", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer,
		Subject: "subject", NewSessionHash: "oidc-session", SessionTTL: time.Hour}
	result, err := s.ResolveOIDC(ctx, login)
	testutil.Requiref(t, err == nil && result.UserID == "usr_user", "create session: %+v %v", result, err)
	if _, err := s.VerifyConsoleSession(ctx, "oidc-session", 0); err != nil {
		t.Fatalf("created session not valid: %v", err)
	}
	actor := Actor{UserID: "usr_user", SessionHash: "oidc-session", SessionEpoch: 1}
	if err := s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("unlink with stale reauth: %v", err)
	}
	freshBind := bind
	freshBind.SessionHash = actor.SessionHash
	freshBind.Subject = "other-subject"
	if _, err := s.ResolveOIDC(ctx, freshBind); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("bind with stale reauth: %v", err)
	}
	reauth := bind
	reauth.Purpose, reauth.SessionHash, reauth.RefreshReauth = "reauth", "oidc-session", true
	if _, err := s.ResolveOIDC(ctx, reauth); !errors.Is(err, ErrInvalid) {
		t.Fatalf("reauth without auth_time: %v", err)
	}
	reauth.AuthenticatedAt = time.Now().Add(-5 * time.Minute).Truncate(time.Second)
	result, err = s.ResolveOIDC(ctx, reauth)
	testutil.Requiref(t, err == nil, "reauth: %v", err)
	verified, err := s.VerifyConsoleSession(ctx, "oidc-session", 0)
	if err != nil || !result.ReauthenticatedAt.Equal(reauth.AuthenticatedAt) || !verified.Session.ReauthenticatedAt.Equal(result.ReauthenticatedAt) {
		t.Fatalf("committed OIDC reauth timestamp %v differs from persisted %v: %v", result.ReauthenticatedAt, verified.Session.ReauthenticatedAt, err)
	}
	if err := s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor); err != nil {
		t.Fatalf("unlink after reauth: %v", err)
	}
	if _, err := s.ResolveOIDC(ctx, reauth); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unlinked identity reauthenticated: %v", err)
	}
}

func TestOIDCProviderMutationRechecksAdminAuthentication(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	oidcTestUser(t, s, "usr_admin", "admin", "hash")
	oidcTestSession(t, s, "usr_admin", "admin-session")
	p := oidcTestProvider(t, s, "one")
	actor := Actor{UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1, Admin: true, RequireReauth: true}
	testutil.NoError(t, s.CheckActor(ctx, actor))
	testutil.NoError(t, s.SetConsoleSessionIdleTimeout(time.Minute))
	mustExec(t, s.db, `UPDATE console_sessions SET last_seen_at=$1 WHERE session_hash='admin-session'`, time.Now().Add(-2*time.Minute).UnixNano())
	if err := s.CheckActor(ctx, actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("idle session accepted: %v", err)
	}
	mustExec(t, s.db, `UPDATE console_sessions SET last_seen_at=$1 WHERE session_hash='admin-session'`, time.Now().UnixNano())
	mustExec(t, s.db, `UPDATE users SET role='user' WHERE user_id='usr_admin'`)
	p.DisplayName = "changed"
	actor.Admin, actor.RequireReauth = false, false
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("demoted actor changed provider: %v", err)
	}
	mustExec(t, s.db, `UPDATE users SET role='admin' WHERE user_id='usr_admin'`)
	mustExec(t, s.db, `UPDATE console_sessions SET reauthenticated_at=$1 WHERE session_hash='admin-session'`, time.Now().Add(-11*time.Minute).UnixNano())
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("actor changed provider with stale reauth: %v", err)
	}
	mustExec(t, s.db, `UPDATE console_sessions SET revoked_at=$1 WHERE session_hash='admin-session'`, time.Now().UnixNano())
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked actor deleted provider: %v", err)
	}
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	mustExec(t, s.db, `UPDATE users SET proxy_username='Current',proxy_username_normalized='current' WHERE user_id='usr_admin'`)
	actor = Actor{UserID: "usr_admin", ProxyUsername: "Old", SessionEpoch: 1, ProxyReauthConfirmed: true}
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("changed proxy mapping accepted: %v", err)
	}
	actor.ProxyUsername = "Current"
	actor.ProxyReauthConfirmed = false
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("proxy actor deleted provider without reauth: %v", err)
	}
	actor.ProxyReauthConfirmed = true
	if err := s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor); err != nil {
		t.Fatalf("valid proxy admin denied: %v", err)
	}
}

func TestOIDCProxyMappingRecheckedDuringFlow(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	testutil.NoError(t, s.SetConsoleAuthMode("proxy_header"))
	oidcTestUser(t, s, "usr_user", "user", "")
	mustExec(t, s.db, `UPDATE users SET proxy_username='before',proxy_username_normalized='before' WHERE user_id='usr_user'`)
	p := oidcTestProvider(t, s, "one")
	f := OIDCFlow{ID: "proxy-flow", Purpose: "bind", ProviderID: p.ID, UserID: "usr_user", ProxyUsername: "before",
		BindingHash: "binding", State: "state", Nonce: "nonce", PKCEVerifier: "verifier", NextPath: "/account",
		ProviderVersion: p.ConfigVersion, SessionEpoch: 1, ExpiresAt: time.Now().Add(time.Minute)}
	if _, err := s.CreateOIDCFlow(ctx, f, false); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("started proxy bind without confirmation: %v", err)
	}
	f.ProxyReauthConfirmed = true
	if _, err := s.CreateOIDCFlow(ctx, f, false); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `UPDATE users SET proxy_username='after',proxy_username_normalized='after' WHERE user_id='usr_user'`)
	if _, err := s.ConsumeOIDCFlow(ctx, p.ID, f.State, f.BindingHash, f.UserID, "", "before", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old proxy mapping consumed flow: %v", err)
	}
	consumed, err := s.ConsumeOIDCFlow(ctx, p.ID, f.State, f.BindingHash, f.UserID, "", "after", false)
	testutil.NoError(t, err)
	resolve := OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion,
		Issuer: p.Issuer, Subject: "subject", UserID: f.UserID, ProxyUsername: "after", SessionEpoch: consumed.SessionEpoch}
	mustExec(t, s.db, `UPDATE users SET proxy_username='latest',proxy_username_normalized='latest' WHERE user_id='usr_user'`)
	if _, err := s.ResolveOIDC(ctx, resolve); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old proxy mapping bound identity: %v", err)
	}
	resolve.ProxyUsername = "latest"
	if _, err := s.ResolveOIDC(ctx, resolve); err != nil {
		t.Fatal(err)
	}
	actor := Actor{UserID: f.UserID, ProxyUsername: "after", SessionEpoch: consumed.SessionEpoch, ProxyReauthConfirmed: true}
	if err := s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old proxy mapping unlinked identity: %v", err)
	}
	actor.ProxyUsername = "latest"
	testutil.NoError(t, s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor))
}

func TestOIDCPostgresTransactions(t *testing.T) {
	ctx := t.Context()
	s := postgresTestStore(t)
	testutil.NoError(t, s.SetConsoleSessionIdleTimeout(time.Minute))
	oidcTestUser(t, s, "usr_admin", "admin", "")
	oidcTestSession(t, s, "usr_admin", "admin-session")
	actor := Actor{UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1}
	p := oidcTestProvider(t, s, "one")
	bind := OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer,
		Subject: "subject", UserID: "usr_admin", SessionHash: "admin-session", SessionEpoch: 1}
	if _, err := s.ResolveOIDC(ctx, bind); err != nil {
		t.Fatal(err)
	}
	p.Enabled = false
	if _, err := s.SaveOIDCProvider(ctx, p, p.ConfigVersion, &actor, SaveOIDCProviderOptions{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled last admin's provider: %v", err)
	}
	if err := s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unlinked last admin's identity: %v", err)
	}
	mustExec(t, s.db, `UPDATE users SET username='admin', username_normalized='admin', password_hash='hash' WHERE user_id='usr_admin'`)
	testutil.NoError(t, s.UnlinkOIDCIdentity(ctx, p.Issuer, "subject", actor))
	testutil.NoError(t, s.DeleteOIDCProvider(ctx, p.ID, oidcTestVersion(p.ConfigVersion), &actor))
	if next := oidcTestProvider(t, s, p.ID); next.ConfigVersion <= p.ConfigVersion {
		t.Fatalf("provider version was reused: old=%d new=%d", p.ConfigVersion, next.ConfigVersion)
	}
}
