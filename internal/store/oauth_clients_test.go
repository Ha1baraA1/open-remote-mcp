package store

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDCRReclaimsOnlyNeededIdleRegistrations(t *testing.T) {
	s := grantTestStore(t)
	ctx := t.Context()
	static := cimdTestClient("static")
	cimd := cimdTestClient("https://example.com/client.json")
	testutil.NoError(t, s.SyncStatic(ctx, []Client{static}))
	testutil.NoError(t, s.SaveCIMDClient(ctx, cimd, time.Now().Add(time.Hour), 0))
	mustExec(t, s.db, `UPDATE oauth_clients SET created_at = 1`)
	oldest := grantTestIssue(t, s, "oldest", "refresh")
	testutil.NoError(t, s.RevokeOAuthGrantOwned(ctx, oldest.GrantID, oldest.UserID))
	mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = 2 WHERE client_id = 'client'`)

	idle := cimdTestClient("idle")
	testutil.NoError(t, s.Register(ctx, idle, 2))
	if _, err := s.Client(ctx, oldest.ClientID); err != nil {
		t.Fatalf("client reclaimed with capacity available: %v", err)
	}
	grant, err := s.ExchangeCode(ctx, cimdTestCode(t, s, idle, "idle"))
	testutil.NoError(t, err)
	mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = 3 WHERE client_id = $1`, idle.ID)
	mustExec(t, s.db, `UPDATE oauth_grants SET access_valid_until = 3, refresh_expires_at = 3 WHERE grant_id = $1`, grant.GrantID)
	testutil.NoError(t, s.Register(ctx, cimdTestClient("new"), 2))
	if _, _, err := s.ClientForResolution(ctx, oldest.ClientID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oldest client was not soft revoked: %v", err)
	}
	var clientID string
	if err := s.db.QueryRowContext(ctx, `SELECT client_id FROM oauth_grants WHERE grant_id = $1`, oldest.GrantID).Scan(&clientID); err != nil || clientID != oldest.ClientID {
		t.Fatalf("lost historical grant for %q: %v", clientID, err)
	}
	if err := s.Register(ctx, cimdTestClient("next"), 1); !errors.Is(err, ErrLimit) {
		t.Fatalf("insufficient reclaimable slots: %v", err)
	}
	for _, client := range []Client{static, cimd, idle} {
		if _, err := s.Client(ctx, client.ID); err != nil {
			t.Fatalf("unexpectedly reclaimed %q: %v", client.ID, err)
		}
	}
	if err := s.Register(ctx, cimdTestClient("next"), 2); err != nil {
		t.Fatalf("expired grant or revoked client still consumes capacity: %v", err)
	}
}

func TestDCRProtectsPendingAndActiveAuthorizations(t *testing.T) {
	s := grantTestStore(t)
	ctx := t.Context()
	requireFull := func(reason string) {
		t.Helper()
		testutil.NoError(t, s.Cleanup(ctx))
		if err := s.Register(ctx, cimdTestClient("new"), 1); !errors.Is(err, ErrLimit) {
			t.Fatalf("%s should retain the registration: %v", reason, err)
		}
	}
	f := newPasswordFlow(t, s, "pending")
	mustExec(t, s.db, `UPDATE oauth_clients SET created_at = 1`)
	requireFull("in-flight login")
	authenticatePasswordFlow(t, s, f)
	if _, err := s.Consent(ctx, f.ID, f.BindingHash, "csrf", "pending-code", true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	requireFull("unexchanged code")
	g, err := s.ExchangeCode(ctx, testExchangeCodeRequest(f, "pending-code", "pending", "refresh"))
	testutil.NoError(t, err)
	mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = 2`)
	mustExec(t, s.db, `UPDATE oauth_grants SET access_valid_until = 3`)
	requireFull("valid refresh")
	if _, err := s.RotateRefresh(ctx, "refresh", "next", g.ClientID, g.Resource, time.Minute); err != nil {
		t.Fatal(err)
	}
	mustExec(t, s.db, `UPDATE oauth_grants SET refresh_expires_at = 3`)
	mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = 2`)
	requireFull("valid access")
	testutil.NoError(t, s.RevokeOAuthGrantOwned(ctx, g.GrantID, g.UserID))
	mustExec(t, s.db, `UPDATE oauth_clients SET last_used_at = $1`, time.Now().UnixNano())
	requireFull("recent use")
}

func TestSyncStaticReorderedValuesKeepAuthorization(t *testing.T) {
	s := grantTestStore(t)
	ctx := t.Context()
	client := cimdTestClient("static-reordered")
	client.Static = true
	client.RedirectURIs = append(client.RedirectURIs, "https://example.com/another")
	testutil.NoError(t, s.SyncStatic(ctx, []Client{client}))
	grant, err := s.ExchangeCode(ctx, cimdTestCode(t, s, client, "reordered"))
	testutil.NoError(t, err)
	slices.Reverse(client.RedirectURIs)
	slices.Reverse(client.GrantTypes)
	testutil.NoError(t, s.SyncStatic(ctx, []Client{client}))
	if err := authenticateTestGrant(ctx, s, grant); err != nil {
		t.Fatalf("reordering revoked authorization: %v", err)
	}
}

func TestSyncStaticRevokesOnlyChangedClient(t *testing.T) {
	s := grantTestStore(t)
	ctx := t.Context()
	changed := cimdTestClient("static-changed")
	unaffected := cimdTestClient("static-unaffected")
	changed.Static, unaffected.Static = true, true
	testutil.NoError(t, s.SyncStatic(ctx, []Client{changed, unaffected}))
	changedGrant, err := s.ExchangeCode(ctx, cimdTestCode(t, s, changed, "changed"))
	testutil.NoError(t, err)
	otherGrant, err := s.ExchangeCode(ctx, cimdTestCode(t, s, unaffected, "unaffected"))
	testutil.NoError(t, err)
	dynamicGrant := grantTestIssue(t, s, "dynamic", "dynamic-refresh")
	pat, raw, err := s.CreateAccessToken(ctx, CreateAccessTokenInput{Name: "unrelated", OwnerUserID: "subject", ExpectedUserEpoch: 1, DeviceScope: device.AllDevicesScope()})
	testutil.NoError(t, err)

	changed.RedirectURIs = []string{"https://example.com/new-callback"}
	testutil.NoError(t, s.SyncStatic(ctx, []Client{changed, unaffected}))
	if err := authenticateTestGrant(ctx, s, changedGrant); !errors.Is(err, ErrInvalid) {
		t.Fatalf("changed client authorization remains valid: %v", err)
	}
	for _, grant := range []Grant{otherGrant, dynamicGrant} {
		if err := authenticateTestGrant(ctx, s, grant); err != nil {
			t.Fatalf("unrelated client %q lost authorization: %v", grant.ClientID, err)
		}
	}
	if got, err := s.AuthenticateAccessToken(ctx, HashPAT(raw)); err != nil || got.ID != pat.ID {
		t.Fatalf("unrelated PAT authentication: %+v (%v)", got, err)
	}
	if tokens, err := s.AccessTokensOwned(ctx, pat.OwnerUserID); err != nil || len(tokens) != 1 || tokens[0].ID != pat.ID {
		t.Fatalf("unrelated PAT list: %+v (%v)", tokens, err)
	}
	if _, _, _, err := s.RotateAccessTokenOwned(ctx, pat.ID, pat.OwnerUserID, pat.UserEpoch); err != nil {
		t.Fatalf("unrelated PAT rotation: %v", err)
	}
}
