package store

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOIDCFlowQuotaAcrossStores(t *testing.T) {
	ctx := t.Context()
	dsn := postgresTestDSN(t)
	first, second := openTestStore(t, dsn), openTestStore(t, dsn)
	oidcTestUser(t, first, "usr_user", "user", "hash")
	oidcTestSession(t, first, "usr_user", "session")
	provider := oidcTestProvider(t, first, "one")
	if _, err := first.ResolveOIDC(ctx, OIDCResolve{Purpose: "bind", ProviderID: provider.ID, ProviderVersion: provider.ConfigVersion,
		Issuer: provider.Issuer, Subject: "subject", UserID: "usr_user", SessionHash: "session", SessionEpoch: 1}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	seed := func(prefix, purpose string, count int, expires time.Time) {
		t.Helper()
		tx, err := first.db.BeginTx(ctx, nil)
		testutil.NoError(t, err)
		defer tx.Rollback()
		stmt, err := tx.PrepareContext(ctx, `INSERT INTO oidc_auth_flows
					(flow_id,purpose,provider_id,user_id,session_hash,browser_binding_hash,state,nonce,pkce_verifier,next_path,provider_version,user_session_epoch,created_at,expires_at)
					VALUES ($1,$2,$3,$4,$5,'binding',$1,'nonce','verifier','/account',$6,$7,$8,$9)`)
		testutil.NoError(t, err)
		defer stmt.Close()
		for i := 0; i < count; i++ {
			var user, session, epoch any
			if purpose != "login" {
				user = fmt.Sprintf("usr_seed_%d", i/maxOIDCUserFlows)
				session, epoch = fmt.Sprintf("seed-session-%d", i/maxOIDCUserFlows), 1
			}
			if _, err := stmt.ExecContext(ctx, fmt.Sprintf("%s-%d", prefix, i), purpose, provider.ID, user, session, provider.ConfigVersion, epoch, now.UnixNano(), expires.UnixNano()); err != nil {
				t.Fatal(err)
			}
		}
		testutil.NoError(t, tx.Commit())
	}
	flow := func(id, purpose string) OIDCFlow {
		f := OIDCFlow{ID: id, Purpose: purpose, ProviderID: provider.ID, BindingHash: "binding", State: id,
			Nonce: "nonce", PKCEVerifier: "verifier", NextPath: "/account", ProviderVersion: provider.ConfigVersion, ExpiresAt: now.Add(5 * time.Minute)}
		if purpose != "login" {
			f.UserID, f.SessionHash, f.SessionEpoch = "usr_user", "session", 1
		}
		return f
	}
	seed("active-login", "login", maxOIDCLoginFlows-1, now.Add(5*time.Minute))
	seed("expired", "login", 1, now.Add(-time.Minute))
	raceFlow := func(prefix, purpose string) {
		t.Helper()
		stores := []*Store{first, second}
		requireOneWinner(t, len(stores), ErrLimit, func(i int) error {
			_, err := stores[i].CreateOIDCFlow(ctx, flow(fmt.Sprintf("%s-%d", prefix, i), purpose), false)
			return err
		})
	}
	raceFlow("race", "login")
	for _, purpose := range []string{"bind", "reauth"} {
		if _, err := first.CreateOIDCFlow(ctx, flow("reserved-"+purpose, purpose), false); err != nil {
			t.Fatalf("%s could not use reserved capacity: %v", purpose, err)
		}
	}
	seedCount := maxOIDCFlows - maxOIDCLoginFlows - 2
	for i := 0; i < (seedCount+maxOIDCUserFlows-1)/maxOIDCUserFlows; i++ {
		user := fmt.Sprintf("usr_seed_%d", i)
		oidcTestUser(t, first, user, "user", "hash")
		oidcTestSession(t, first, user, fmt.Sprintf("seed-session-%d", i))
	}
	seed("active-bind", "bind", seedCount, now.Add(5*time.Minute))
	if _, err := second.CreateOIDCFlow(ctx, flow("global-overflow", "reauth"), false); !errors.Is(err, ErrLimit) {
		t.Fatalf("global active flow cap was not enforced: %v", err)
	}
	mustExec(t, first.db, `UPDATE oidc_auth_flows SET expires_at=$1 WHERE flow_id='active-login-0'`, now.Add(-time.Second).UnixNano())
	raceFlow("after-expiry", "reauth")
	var active int
	testutil.NoError(t, first.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_auth_flows WHERE expires_at>$1`, now.UnixNano()).Scan(&active))
	testutil.Requiref(t, active == maxOIDCFlows, "active flows = %d, want %d", active, maxOIDCFlows)
}
