package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func newPasswordFlow(t *testing.T, s *Store, id string) Flow {
	t.Helper()
	f := Flow{ID: id, ClientID: "client", RedirectURI: "https://example.com/callback", Challenge: "challenge",
		Scope: "mcp:tools", Resource: "https://mcp.example.com/mcp", BindingHash: "binding"}
	testutil.NoError(t, s.SaveFlow(context.Background(), f))
	return currentTestOAuthFlow(t, s, f)
}

func currentTestOAuthFlow(t *testing.T, s *Store, f Flow) Flow {
	t.Helper()
	current, err := s.FlowByID(context.Background(), f.ID, f.BindingHash)
	testutil.NoError(t, err)
	return current
}

func authenticatePasswordFlow(t *testing.T, s *Store, f Flow) {
	t.Helper()
	ctx := context.Background()
	attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, attempt))
}

func startTestOAuthOIDCFlow(t *testing.T, s *Store, f Flow, provider, state, nonce string, version int64) Flow {
	t.Helper()
	ctx := context.Background()
	testutil.NoError(t, s.ReserveOAuthOIDCFlow(ctx, f, f.BindingHash, provider, state, nonce))
	started, err := s.StartOIDCFlow(ctx, f.ID, f.BindingHash, provider, state, nonce, version)
	testutil.NoError(t, err)
	return started
}

func bumpTestUserEpoch(t *testing.T, s *Store) {
	t.Helper()
	mustExec(t, s.db, `UPDATE users SET token_epoch = token_epoch + 1 WHERE user_id = 'subject'`)
}

func TestPasswordFlowAttemptsAndBinding(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	f := newPasswordFlow(t, s, "password-limit")
	testutil.Requiref(t, f.Phase == FlowLogin && f.Revision == 0, "initial flow: %+v", f)
	if _, err := s.FlowByID(ctx, f.ID, "another-binding"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("flow accepted a different browser binding: %v", err)
	}
	if _, err := s.BeginPasswordAttempt(ctx, f, "another-binding"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("attempt accepted a different browser binding: %v", err)
	}
	for want := 1; want <= 5; want++ {
		attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
		testutil.Requiref(t, err == nil && attempt == want, "attempt %d: got %d, %v", want, attempt, err)
		if _, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash); !errors.Is(err, ErrInvalid) {
			t.Fatalf("stale revision accepted after attempt %d: %v", want, err)
		}
		testutil.NoError(t, s.FailPasswordAttempt(ctx, f.ID, f.BindingHash, attempt))
		if want < 5 {
			f = currentTestOAuthFlow(t, s, f)
			testutil.Requiref(t, f.Phase == FlowLogin && f.Revision == int64(want) && f.PasswordAttempts == want, "flow after %d failures: %+v", want, f)
		}
	}
	if _, err := s.FlowByID(ctx, f.ID, f.BindingHash); !errors.Is(err, ErrInvalid) {
		t.Fatalf("flow survived five failures: %v", err)
	}
	if _, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash); !errors.Is(err, ErrInvalid) {
		t.Fatalf("sixth attempt accepted: %v", err)
	}

	f = newPasswordFlow(t, s, "password-fifth-success")
	for want := 1; want <= 5; want++ {
		attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
		testutil.Requiref(t, err == nil && attempt == want, "attempt %d: got %d, %v", want, attempt, err)
		if want < 5 {
			testutil.NoError(t, s.FailPasswordAttempt(ctx, f.ID, f.BindingHash, attempt))
			f = currentTestOAuthFlow(t, s, f)
			continue
		}
		if err := s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, attempt); err != nil {
			t.Fatalf("fifth valid attempt failed: %v", err)
		}
	}
	if _, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash); !errors.Is(err, ErrInvalid) {
		t.Fatalf("authenticated flow accepted another attempt: %v", err)
	}
}

func TestOIDCFlowDoesNotBypassFifthPasswordAttempt(t *testing.T) {
	testOIDCFlowDoesNotBypassFifthPasswordAttempt(t, grantTestStore(t))
}

func testOIDCFlowDoesNotBypassFifthPasswordAttempt(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UnixNano()
	mustExec(t, s.db, `INSERT INTO oidc_providers
		(provider_id, display_name, issuer, client_id, client_secret_env, created_at, updated_at)
		VALUES ('first','First','https://issuer.example','client','REMOTE_MCP_OIDC_SECRET_TEST',$1,$1)`, now)
	f := newPasswordFlow(t, s, "oidc-password-limit")
	for want := 1; want <= 4; want++ {
		attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
		testutil.Requiref(t, err == nil && attempt == want, "attempt %d: got %d, %v", want, attempt, err)
		testutil.NoError(t, s.FailPasswordAttempt(ctx, f.ID, f.BindingHash, attempt))
		f = currentTestOAuthFlow(t, s, f)
	}
	f = startTestOAuthOIDCFlow(t, s, f, "first", "first-state", "nonce", 1)
	f = startTestOAuthOIDCFlow(t, s, f, "first", "retry-state", "nonce", 1)
	if _, err := s.FlowByState(ctx, "first-state"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("OIDC retry did not replace the previous state: %v", err)
	}
	attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.Requiref(t, err == nil && attempt == 5, "fifth attempt: got %d, %v", attempt, err)
	if _, err := s.FlowByState(ctx, "retry-state"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("password attempt did not invalidate OIDC state: %v", err)
	}
	f, err = s.FlowByID(ctx, f.ID, f.BindingHash)
	testutil.NoError(t, err)
	if err := s.ReserveOAuthOIDCFlow(ctx, f, f.BindingHash, "first", "bypass-state", "nonce"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("OIDC bypassed reserved fifth attempt: %v", err)
	}
	testutil.NoError(t, s.FailPasswordAttempt(ctx, f.ID, f.BindingHash, 4))
	if err := s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, attempt); err != nil {
		t.Fatalf("fifth valid attempt failed: %v", err)
	}
	testutil.NoError(t, s.FailPasswordAttempt(ctx, f.ID, f.BindingHash, attempt))
	flow, err := s.FlowByID(ctx, f.ID, f.BindingHash)
	testutil.Requiref(t, err == nil && flow.UserID == "subject" && flow.Phase == FlowConsent, "cleanup deleted an authenticated flow: %+v, %v", flow, err)
}

func TestPasswordFlowFencesCredentialAndEpochChanges(t *testing.T) {
	for _, tc := range []struct {
		name, update string
	}{
		{"password changed", `UPDATE users SET password_hash = 'new-hash' WHERE user_id = 'subject'`},
		{"tokens revoked", `UPDATE users SET token_epoch = token_epoch + 1 WHERE user_id = 'subject'`},
		{"account disabled", `UPDATE users SET status = 'disabled', token_epoch = token_epoch + 1 WHERE user_id = 'subject'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := grantTestStore(t)
			ctx := context.Background()
			f := newPasswordFlow(t, s, "password-stale")
			attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
			testutil.NoError(t, err)
			mustExec(t, s.db, tc.update)
			if err := s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, attempt); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale password authentication accepted: %v", err)
			}
		})
	}

	s := grantTestStore(t)
	ctx := context.Background()
	f := newPasswordFlow(t, s, "password-concurrent")
	first, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	f = currentTestOAuthFlow(t, s, f)
	second, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	if err := s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, first); !errors.Is(err, ErrInvalid) {
		t.Fatalf("superseded password attempt accepted: %v", err)
	}
	if err := s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, second); err != nil {
		t.Fatalf("latest password attempt failed: %v", err)
	}
}

func TestOAuthEpochFencesEachIssuanceStage(t *testing.T) {
	for _, stage := range []string{"consent", "code", "refresh"} {
		t.Run(stage, func(t *testing.T) {
			s := grantTestStore(t)
			ctx := context.Background()
			f := newPasswordFlow(t, s, "epoch-"+stage)
			authenticatePasswordFlow(t, s, f)
			if stage == "consent" {
				bumpTestUserEpoch(t, s)
				if _, err := s.FlowByID(ctx, f.ID, f.BindingHash); !errors.Is(err, ErrInvalid) {
					t.Fatalf("stale authenticated flow was readable: %v", err)
				}
				if _, err := s.Consent(ctx, f.ID, f.BindingHash, "csrf", "code", true, device.AllDevicesScope()); !errors.Is(err, ErrInvalid) {
					t.Fatalf("stale consent accepted: %v", err)
				}
				return
			}
			if _, err := s.Consent(ctx, f.ID, f.BindingHash, "csrf", "code", true, device.AllDevicesScope()); err != nil {
				t.Fatal(err)
			}
			req := testExchangeCodeRequest(f, "code", "grant", "refresh")
			if stage == "code" {
				bumpTestUserEpoch(t, s)
				if _, err := s.ExchangeCode(ctx, req); !errors.Is(err, ErrInvalid) {
					t.Fatalf("stale code accepted: %v", err)
				}
				return
			}
			grant, err := s.ExchangeCode(ctx, req)
			testutil.Requiref(t, err == nil && grant.UserID == "subject" && grant.UserEpoch == 1, "grant: %+v, %v", grant, err)
			if _, err := s.AuthenticateOAuthAccess(ctx, grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID); err != nil {
				t.Fatalf("fresh access token rejected: %v", err)
			}
			bumpTestUserEpoch(t, s)
			if _, err := s.AuthenticateOAuthAccess(ctx, grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale access token accepted: %v", err)
			}
			if _, err := s.RotateRefresh(ctx, "refresh", "refresh-next", f.ClientID, f.Resource, req.AccessTTL); !errors.Is(err, ErrInvalid) {
				t.Fatalf("stale refresh token accepted: %v", err)
			}
		})
	}
}

func TestOAuthRevocationIsIsolatedPerUser(t *testing.T) {
	s := grantTestStore(t)
	ctx := context.Background()
	mustExec(t, s.db, `INSERT INTO users
		(user_id, username, username_normalized, display_name, password_hash, role, status, created_at, updated_at)
		VALUES ('other','other','other','Other user','other-hash','user','active',$1,$1)`, time.Now().UnixNano())
	first := grantTestIssue(t, s, "subject-family", "subject-refresh")
	f := newPasswordFlow(t, s, "other-flow")
	attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	testutil.NoError(t, s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "other", "other-hash", "csrf", 1, attempt))
	if _, err := s.Consent(ctx, f.ID, f.BindingHash, "csrf", "other-code", true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	req := testExchangeCodeRequest(f, "other-code", "other-grant", "other-refresh")
	other, err := s.ExchangeCode(ctx, req)
	testutil.NoError(t, err)
	mustExec(t, s.db, `UPDATE users SET status = 'disabled', token_epoch = token_epoch + 1 WHERE user_id = 'subject'`)
	mustExec(t, s.db, `UPDATE users SET status = 'active' WHERE user_id = 'subject'`)
	if _, err := s.AuthenticateOAuthAccess(ctx, first.Epoch, first.UserID, first.UserEpoch, first.ClientID, first.GrantID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("re-enabled account revived its old JWT: %v", err)
	}
	if _, err := s.RotateRefresh(ctx, "subject-refresh", "subject-next", f.ClientID, f.Resource, req.AccessTTL); !errors.Is(err, ErrInvalid) {
		t.Fatalf("re-enabled account revived its old refresh token: %v", err)
	}
	if _, err := s.AuthenticateOAuthAccess(ctx, other.Epoch, other.UserID, other.UserEpoch, other.ClientID, other.GrantID); err != nil {
		t.Fatalf("other user's JWT was affected: %v", err)
	}
	rotation, err := s.RotateRefresh(ctx, "other-refresh", "other-next", f.ClientID, f.Resource, req.AccessTTL)
	if err != nil || rotation.UserEpoch != other.UserEpoch || rotation.UserID != other.UserID {
		t.Fatalf("other user's refresh was affected: %+v, %v", rotation, err)
	}
}

func TestOIDCFlowFencesStateProviderIdentityAndEpoch(t *testing.T) {
	checkOIDCFlowFencesStateProviderIdentityAndEpoch(t, grantTestStore(t))
}

func checkOIDCFlowFencesStateProviderIdentityAndEpoch(t *testing.T, s *Store) {
	ctx := context.Background()
	now := time.Now().UnixNano()
	mustExec(t, s.db, `INSERT INTO oidc_providers
		(provider_id, display_name, issuer, client_id, client_secret_env, created_at, updated_at)
		VALUES ('first','First','https://issuer.example','client','REMOTE_MCP_OIDC_SECRET_TEST',$1,$1)`, now)
	mustExec(t, s.db, `INSERT INTO user_oidc_identities
		(issuer, subject, user_id, provider_id, created_at) VALUES ('https://issuer.example','upstream-sub','subject','first',$1)`, now)
	f := newPasswordFlow(t, s, "oidc-switch")
	f = startTestOAuthOIDCFlow(t, s, f, "first", "old-state", "old-nonce", 1)
	testutil.Requiref(t, f.Phase == FlowOIDCRedirected && f.Revision == 2, "redirected flow: %+v", f)
	byState, err := s.FlowByState(ctx, "old-state")
	testutil.Requiref(t, err == nil && byState.ID == f.ID && byState.Revision == f.Revision, "lookup redirected flow: %+v (%v)", byState, err)
	var stateHash, claimHash, consentHash string
	const storedProofs = `SELECT COALESCE(oidc_state_hash, ''), COALESCE(callback_claim_hash, ''),
		COALESCE(consent_csrf_hash, '') FROM oauth_auth_flows WHERE id = $1`
	if err := s.db.QueryRowContext(ctx, storedProofs, f.ID).Scan(&stateHash, &claimHash, &consentHash); err != nil ||
		stateHash != oidcStateHash("old-state") || claimHash != "" || consentHash != "" {
		t.Fatalf("stored proofs before callback: %q %q %q (%v)", stateHash, claimHash, consentHash, err)
	}
	attempt, err := s.BeginPasswordAttempt(ctx, f, f.BindingHash)
	testutil.NoError(t, err)
	if _, err := s.FlowByState(ctx, "old-state"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("password login left previous OIDC state active: %v", err)
	}
	f, err = s.FlowByID(ctx, f.ID, f.BindingHash)
	testutil.NoError(t, err)
	f = startTestOAuthOIDCFlow(t, s, f, "first", "new-state", "new-nonce", 1)
	if err := s.AuthenticatePasswordFlow(ctx, f.ID, f.BindingHash, "subject", "test-hash", "csrf", 1, attempt); !errors.Is(err, ErrInvalid) {
		t.Fatalf("superseded password attempt accepted: %v", err)
	}
	claimed, err := s.ConsumeOAuthOIDCFlow(ctx, f.ID, "new-state", "first", f.BindingHash, "new-claim")
	testutil.Requiref(t, err == nil && claimed.Phase == FlowOIDCCallback && claimed.Revision == f.Revision+1, "claimed flow: %+v (%v)", claimed, err)
	if err := s.db.QueryRowContext(ctx, storedProofs, f.ID).Scan(&stateHash, &claimHash, &consentHash); err != nil ||
		stateHash != "" || claimHash == "" || claimHash == "new-claim" || consentHash != "" {
		t.Fatalf("stored proofs after callback: %q %q %q (%v)", stateHash, claimHash, consentHash, err)
	}
	if _, err := s.ConsumeOAuthOIDCFlow(ctx, f.ID, "new-state", "first", f.BindingHash, "another-claim"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("consumed state used again: %v", err)
	}
	for _, tc := range []struct {
		name, claim, provider, binding, issuer, upstream string
		epoch, version                                   int64
	}{
		{"old state", "old-state", "first", "binding", "https://issuer.example", "upstream-sub", 1, 1},
		{"wrong provider", "new-claim", "other", "binding", "https://issuer.example", "upstream-sub", 1, 1},
		{"wrong binding", "new-claim", "first", "other", "https://issuer.example", "upstream-sub", 1, 1},
		{"wrong issuer", "new-claim", "first", "binding", "https://other.example", "upstream-sub", 1, 1},
		{"wrong upstream identity", "new-claim", "first", "binding", "https://issuer.example", "other-sub", 1, 1},
		{"stale epoch", "new-claim", "first", "binding", "https://issuer.example", "upstream-sub", 2, 1},
		{"wrong version", "new-claim", "first", "binding", "https://issuer.example", "upstream-sub", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := s.AuthenticateOIDCFlow(ctx, f.ID, tc.claim, tc.provider, tc.binding, "subject", "", tc.issuer, tc.upstream, "csrf", tc.epoch, tc.version); !errors.Is(err, ErrInvalid) {
				t.Fatalf("mismatched OIDC result accepted: %v", err)
			}
		})
	}
	mustExec(t, s.db, `DELETE FROM user_oidc_identities WHERE issuer = 'https://issuer.example' AND subject = 'upstream-sub'`)
	if err := s.AuthenticateOIDCFlow(ctx, f.ID, "new-claim", "first", f.BindingHash, "subject", "", "https://issuer.example", "upstream-sub", "csrf", 1, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unbound identity accepted: %v", err)
	}
	mustExec(t, s.db, `INSERT INTO user_oidc_identities
		(issuer, subject, user_id, provider_id, created_at) VALUES ('https://issuer.example','upstream-sub','subject','first',$1)`, now)
	mustExec(t, s.db, `UPDATE oidc_providers SET config_version = 2 WHERE provider_id = 'first'`)
	if err := s.AuthenticateOIDCFlow(ctx, f.ID, "new-claim", "first", f.BindingHash, "subject", "", "https://issuer.example", "upstream-sub", "csrf", 1, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old provider configuration accepted: %v", err)
	}
	f, err = s.FlowByID(ctx, f.ID, f.BindingHash)
	testutil.NoError(t, err)
	f = startTestOAuthOIDCFlow(t, s, f, "first", "final-state", "final-nonce", 2)
	if _, err := s.ConsumeOAuthOIDCFlow(ctx, f.ID, "final-state", "first", f.BindingHash, "final-claim"); err != nil {
		t.Fatal(err)
	}
	if err := s.AuthenticateOIDCFlow(ctx, f.ID, "final-claim", "first", f.BindingHash, "subject", "", "https://issuer.example", "upstream-sub", "csrf", 1, 2); err != nil {
		t.Fatalf("bound OIDC identity rejected: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, storedProofs, f.ID).Scan(&stateHash, &claimHash, &consentHash); err != nil ||
		stateHash != "" || claimHash != "" || consentHash != "csrf" {
		t.Fatalf("stored proofs at consent: %q %q %q (%v)", stateHash, claimHash, consentHash, err)
	}
	if _, err := s.FlowByState(ctx, "final-state"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("OIDC state survived authentication: %v", err)
	}
}
