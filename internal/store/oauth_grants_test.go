package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func grantTestStore(t *testing.T) *Store {
	t.Helper()
	s := postgresTestStore(t)
	seedGrantTestStore(t, s)
	return s
}

func seedGrantTestStore(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	client := Client{ID: "client", Name: "Test connector", AuthMethod: "none", RedirectURIs: []string{"https://example.com/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}}
	testutil.NoError(t, s.Register(ctx, client, 10))
	mustExec(t, s.db, `INSERT INTO users
		(user_id, username, username_normalized, display_name, password_hash, role, status, created_at, updated_at)
		VALUES ('subject','subject','subject','Test user','test-hash','admin','active',$1,$1)`, time.Now().UnixNano())
}

func testOAuthGrantID(label string) string {
	sum := sha256.Sum256([]byte(label))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func testExchangeCodeRequest(f Flow, codeHash, grantLabel, refreshHash string) ExchangeCodeRequest {
	return ExchangeCodeRequest{
		CodeHash: codeHash, ClientID: f.ClientID, RedirectURI: f.RedirectURI, CodeChallenge: f.Challenge,
		Resource: f.Resource, GrantID: testOAuthGrantID(grantLabel), RefreshHash: refreshHash, AccessTTL: 30 * time.Minute,
	}
}

func grantTestCode(t *testing.T, s *Store, label, refreshHash string) ExchangeCodeRequest {
	t.Helper()
	f := newPasswordFlow(t, s, "flow-"+label)
	authenticatePasswordFlow(t, s, f)
	codeHash := "code-" + label
	if _, err := s.Consent(context.Background(), f.ID, f.BindingHash, "csrf", codeHash, true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	return testExchangeCodeRequest(f, codeHash, label, refreshHash)
}

func grantTestIssue(t *testing.T, s *Store, label, hash string) Grant {
	t.Helper()
	g, err := s.ExchangeCode(context.Background(), grantTestCode(t, s, label, hash))
	testutil.NoError(t, err)
	return g
}

func authenticateTestGrant(ctx context.Context, s *Store, g Grant) error {
	_, err := s.AuthenticateOAuthAccess(ctx, g.Epoch, g.UserID, g.UserEpoch, g.ClientID, g.GrantID)
	return err
}

func TestAuthorizationRevocationIsIndependent(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	a := grantTestIssue(t, s, "grant-a", "hash-a")
	b := grantTestIssue(t, s, "grant-b", "hash-b")
	codeOnly := grantTestIssue(t, s, "code-only", "")
	testutil.Requiref(t, codeOnly.GrantID == testOAuthGrantID("code-only"), "code-only grant ID: %+v", codeOnly)
	grants, err := s.Grants(ctx)
	testutil.Requiref(t, err == nil && len(grants) == 3, "active grants: %+v (%v)", grants, err)
	for _, g := range grants {
		if g.Client.ID != "client" || g.Client.Name != "Test connector" || g.Client.SecretHash != "" ||
			g.UserID != "subject" || g.LastUsedAt.Before(g.IssuedAt) || !g.ExpiresAt.After(g.IssuedAt) ||
			g.Refreshable != (g.ID != codeOnly.GrantID) {
			t.Fatalf("authorization metadata: %+v", g)
		}
	}
	if _, err := s.RotateRefresh(ctx, "hash-a", "next-a", "client", "", time.Minute); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.RevokeOAuthGrantOwned(ctx, a.GrantID, a.UserID); err != nil {
			t.Fatalf("owner revocation: %v", err)
		}
	}
	if err := authenticateTestGrant(ctx, s, a); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked grant accepted: %v", err)
	}
	if _, err := s.RotateRefresh(ctx, "next-a", "next-again-a", "client", "", time.Minute); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked refresh successor accepted: %v", err)
	}
	for _, g := range []Grant{b, codeOnly} {
		if err := authenticateTestGrant(ctx, s, g); err != nil {
			t.Fatalf("another grant was revoked: %+v (%v)", g, err)
		}
	}
	if id, owner, revoked, err := s.RevokeRefreshGrant(ctx, "hash-b", "client"); err != nil || !revoked || id != b.GrantID || owner != b.UserID {
		t.Fatalf("refresh revoke: id=%q owner=%q revoked=%t err=%v", id, owner, revoked, err)
	}
	if err := authenticateTestGrant(ctx, s, b); !errors.Is(err, ErrInvalid) {
		t.Fatalf("refresh revocation left access valid: %v", err)
	}
	testutil.NoError(t, s.RevokeOAuthGrantOwned(ctx, codeOnly.GrantID, codeOnly.UserID))
	if err := authenticateTestGrant(ctx, s, codeOnly); !errors.Is(err, ErrInvalid) {
		t.Fatalf("code-only authorization still accepted: %v", err)
	}
	grants, err = s.Grants(ctx)
	testutil.Requiref(t, err == nil && len(grants) == 0, "revoked grants still listed: %+v (%v)", grants, err)
	if err := s.RevokeOAuthGrantOwned(ctx, "unknown", a.UserID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown grant: %v", err)
	}
}

func TestOAuthGrantOwnershipAndSubjectFencing(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	first := grantTestIssue(t, s, "owner-one", "owner-one-hash")
	second, err := s.CreateUser(ctx, User{Username: "second", DisplayName: "Second user", Role: "user", Status: "active", PasswordHash: "second-hash"})
	testutil.NoError(t, err)
	flow := newPasswordFlow(t, s, "owner-two-flow")
	attempt, err := s.BeginPasswordAttempt(ctx, flow, flow.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, s.AuthenticatePasswordFlow(ctx, flow.ID, flow.BindingHash, second.ID, second.PasswordHash, "csrf", second.TokenEpoch, attempt))
	if _, err := s.Consent(ctx, flow.ID, flow.BindingHash, "csrf", "owner-two-code", true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	other, err := s.ExchangeCode(ctx, testExchangeCodeRequest(flow, "owner-two-code", "owner-two", "owner-two-hash"))
	testutil.NoError(t, err)

	grants, err := s.GrantsOwned(ctx, second.ID)
	if err != nil || len(grants) != 1 || grants[0].ID != other.GrantID || grants[0].UserID != second.ID || grants[0].DisplayName != second.DisplayName {
		t.Fatalf("owner grants = %+v (%v)", grants, err)
	}
	if err := s.RevokeOAuthGrantOwned(ctx, first.GrantID, second.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-owner revoke = %v", err)
	}
	if _, err := s.AuthenticateOAuthAccess(ctx, first.Epoch, second.ID, second.TokenEpoch, first.ClientID, first.GrantID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("different subject accepted = %v", err)
	}
	testutil.NoError(t, s.RevokeOAuthGrantOwned(ctx, other.GrantID, second.ID))
	if err := authenticateTestGrant(ctx, s, other); !errors.Is(err, ErrInvalid) {
		t.Fatalf("owner revocation not enforced = %v", err)
	}
	if err := authenticateTestGrant(ctx, s, first); err != nil {
		t.Fatalf("unrelated grant revoked = %v", err)
	}
}

func TestConsoleOAuthGrantRevocationRequiresLiveSession(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, s *Store, base Job) {
		ctx := t.Context()
		grant := jobTestGrant(t, s, base.OwnerUserID, "console-gate", "console-gate-hash")
		u, err := s.UserByID(ctx, grant.UserID)
		testutil.NoError(t, err)
		actor := Actor{UserID: u.ID, SessionEpoch: u.SessionEpoch, SessionHash: "revoked-session"}
		testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
		testutil.NoError(t, s.RevokeConsoleSession(ctx, actor.SessionHash))
		if err := s.RevokeOAuthGrantForActor(ctx, grant.GrantID, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("revoked console session revoked OAuth grant: %v", err)
		}
		if err := authenticateTestGrant(ctx, s, grant); err != nil {
			t.Fatalf("rejected operation changed grant authorization: %v", err)
		}
		actor.SessionHash = "live-session"
		testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
		testutil.NoError(t, s.RevokeOAuthGrantForActor(ctx, grant.GrantID, actor))
		if err := authenticateTestGrant(ctx, s, grant); !errors.Is(err, ErrInvalid) {
			t.Fatalf("live console session did not revoke OAuth grant: %v", err)
		}
	})
}

func TestExchangeCodeConflictKeepsCodeUsable(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	first := grantTestIssue(t, s, "grant-first", "refresh-first")
	valid := grantTestCode(t, s, "grant-next", "refresh-next")
	for _, tc := range []struct {
		name, grantID, refreshHash string
	}{
		{"malformed ID", "short", valid.RefreshHash},
		{"grant ID in use", first.GrantID, valid.RefreshHash},
		{"refresh hash in use", valid.GrantID, "refresh-first"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conflict := valid
			conflict.GrantID, conflict.RefreshHash = tc.grantID, tc.refreshHash
			if _, err := s.ExchangeCode(ctx, conflict); !errors.Is(err, ErrInvalid) {
				t.Fatalf("ineligible exchange: %v", err)
			}
		})
	}
	if g, err := s.ExchangeCode(ctx, valid); err != nil || g.GrantID != valid.GrantID {
		t.Fatalf("valid retry: %+v (%v)", g, err)
	}
	valid.GrantID, valid.RefreshHash = testOAuthGrantID("replay"), ""
	if _, err := s.ExchangeCode(ctx, valid); !errors.Is(err, ErrInvalid) {
		t.Fatalf("authorization code reused: %v", err)
	}
}

func TestConsumedAuthorizationCodeKeepsOriginalBinding(t *testing.T) {
	s := grantTestStore(t)
	ctx := t.Context()
	req := grantTestCode(t, s, "consumed", "")
	grant, err := s.ExchangeCode(ctx, req)
	testutil.NoError(t, err)
	const otherClient = "another-client"
	testutil.NoError(t, s.Register(ctx, Client{ID: otherClient, Name: "Another test client", AuthMethod: "none",
		RedirectURIs: []string{req.RedirectURI}, GrantTypes: []string{"authorization_code"}}, 10))
	req.GrantID = testOAuthGrantID("retry-candidate")
	for _, tc := range []struct {
		name  string
		alter func(*ExchangeCodeRequest)
	}{
		{"client", func(r *ExchangeCodeRequest) { r.ClientID = otherClient }},
		{"redirect", func(r *ExchangeCodeRequest) { r.RedirectURI += "/alternate" }},
		{"challenge", func(r *ExchangeCodeRequest) { r.CodeChallenge = "another-challenge" }},
		{"resource", func(r *ExchangeCodeRequest) { r.Resource += "/alternate" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := req
			tc.alter(&other)
			if _, err := s.ExchangeCode(ctx, other); !errors.Is(err, ErrInvalid) {
				t.Fatalf("mismatched binding error: %v", err)
			}
			if err := authenticateTestGrant(ctx, s, grant); err != nil {
				t.Fatalf("mismatched binding revoked the original grant: %v", err)
			}
		})
	}
	if _, err := s.ExchangeCode(ctx, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate exchange error: %v", err)
	}
	if err := authenticateTestGrant(ctx, s, grant); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bound grant remained active after duplicate exchange: %v", err)
	}
}

func TestAccessRevocationFailsClosed(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	g := grantTestIssue(t, s, "code-only", "")
	testutil.NoError(t, authenticateTestGrant(ctx, s, g))
	for _, tc := range []struct {
		name  string
		grant Grant
	}{
		{"wrong epoch", Grant{Epoch: g.Epoch + 1, UserID: g.UserID, UserEpoch: g.UserEpoch, ClientID: g.ClientID, GrantID: g.GrantID}},
		{"missing client", Grant{Epoch: g.Epoch, UserID: g.UserID, UserEpoch: g.UserEpoch, ClientID: "unknown", GrantID: g.GrantID}},
		{"missing grant", Grant{Epoch: g.Epoch, UserID: g.UserID, UserEpoch: g.UserEpoch, ClientID: g.ClientID, GrantID: testOAuthGrantID("unissued")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := authenticateTestGrant(ctx, s, tc.grant); !errors.Is(err, ErrInvalid) {
				t.Fatalf("access check: %v", err)
			}
		})
	}
	mustExec(t, s.db, `UPDATE oauth_clients SET revoked_at = $1 WHERE client_id = $2`, time.Now().UnixNano(), g.ClientID)
	if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked client accepted without epoch change: %v", err)
	}
	mustExec(t, s.db, `UPDATE oauth_clients SET revoked_at = NULL WHERE client_id = $1`, g.ClientID)
	testutil.NoError(t, s.RevokeAll(ctx))
	if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("global revocation did not cover a code-only grant: %v", err)
	}
	testutil.NoError(t, s.Close())
	testutil.Require(t, authenticateTestGrant(ctx, s, g) != nil, "closed database accepted access token")
}

func TestCleanupRetainsRevokedAccessTokenTail(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	g := grantTestIssue(t, s, "grant", "hash")
	testutil.NoError(t, s.RevokeOAuthGrantOwned(ctx, g.GrantID, g.UserID))
	mustExec(t, s.db, `UPDATE oauth_grants SET absolute_expires_at = $1 WHERE grant_id = $2`, time.Now().Add(-30*time.Minute).UnixNano(), g.GrantID)
	testutil.NoError(t, s.Cleanup(ctx))
	if err := authenticateTestGrant(ctx, s, g); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cleanup revived a JWT inside its maximum lifetime: %v", err)
	}
	var retained int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_grants WHERE grant_id = $1`, g.GrantID).Scan(&retained); err != nil || retained != 1 {
		t.Fatalf("revocation tail missing: count=%d err=%v", retained, err)
	}
	mustExec(t, s.db, `UPDATE oauth_grants SET absolute_expires_at = $1, access_valid_until = $1 WHERE grant_id = $2`, time.Now().Add(-2*time.Hour).UnixNano(), g.GrantID)
	testutil.NoError(t, s.Cleanup(ctx))
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_refresh_tokens WHERE grant_id = $1`, g.GrantID).Scan(&retained); err != nil || retained != 0 {
		t.Fatalf("old refresh token was not cleaned: count=%d err=%v", retained, err)
	}
}
