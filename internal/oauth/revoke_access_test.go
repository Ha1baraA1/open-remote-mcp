package oauth

import (
	"context"
	"encoding/base64"
	"errors"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func revokeRequest(s *Server, values url.Values) *httptest.ResponseRecorder {
	return serveOAuth(s, formRequest(s.cfg.BaseURL+"/oauth/revoke", values))
}

func assertRevocationOK(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusOK || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revocation: status=%d headers=%v body=%q", w.Code, w.Header(), w.Body.String())
	}
}

func TestRevokeAccessTokenRevokesOnlyItsGrant(t *testing.T) {
	for _, refreshable := range []bool{false, true} {
		name := "code-only"
		if refreshable {
			name = "refreshable"
		}
		t.Run(name, func(t *testing.T) {
			s := revocationTestServer(t, refreshable)
			ctx := context.Background()
			testutil.NoError(t, s.db.Register(ctx, store.Client{ID: "other-client", Name: "Other", AuthMethod: "none", RedirectURIs: []string{testRedirect}, GrantTypes: []string{"authorization_code"}}, 10))
			a, other := revocationIssue(t, s), revocationIssue(t, s)
			accesses := []string{a.Access}
			refresh := a.Refresh
			if refreshable {
				renewed := revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {a.Refresh}}, http.StatusOK)
				accesses = append(accesses, renewed.Access)
				refresh = renewed.Refresh
			}
			claims := revocationClaims(t, a.Access)
			grant := store.Grant{GrantID: claims.GrantID, ClientID: claims.ClientID, UserID: claims.UserID, Scope: claims.Scope, Resource: claims.Audience, Epoch: claims.Version, UserEpoch: claims.UserEpoch}
			expired, err := s.issueAccess(grant, claims.ID, time.Now().Add(-2*time.Hour))
			testutil.NoError(t, err)
			wrongUser := grant
			wrongUser.UserID = "another-user"
			mismatched, err := s.issueAccess(wrongUser, claims.ID, time.Now())
			testutil.NoError(t, err)
			parts := strings.Split(a.Access, ".")
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			testutil.NoError(t, err)
			sig[0] ^= 1
			parts[2] = base64.RawURLEncoding.EncodeToString(sig)
			invalidSignature := strings.Join(parts, ".")

			var notifications []GrantRevokeEvent
			s.SetGrantRevokeHandler(func(ctx context.Context, ev GrantRevokeEvent) {
				if _, err := s.Authenticate(ctx, a.Access); err == nil {
					t.Error("notification ran before revocation committed")
				}
				notifications = append(notifications, ev)
			})
			for _, tc := range []struct{ clientID, token string }{
				{"other-client", a.Access},
				{"connector", expired},
				{"connector", mismatched},
				{"connector", invalidSignature},
				{"connector", "unknown"},
			} {
				assertRevocationOK(t, revokeRequest(s, url.Values{"client_id": {tc.clientID}, "token": {tc.token}}))
				if _, err := s.Authenticate(ctx, a.Access); err != nil {
					t.Fatalf("invalid revocation affected grant: %v", err)
				}
			}
			testutil.Requiref(t, len(notifications) == 0, "invalid requests notified a revocation: %v", notifications)
			// RFC 7009 treats a token type hint as advisory.
			assertRevocationOK(t, revokeRequest(s, url.Values{"client_id": {"connector"}, "token": {a.Access}, "token_type_hint": {"refresh_token"}}))
			want := GrantRevokeEvent{GrantID: claims.GrantID, UserID: claims.UserID, ClientID: claims.ClientID, Reason: "revoke_endpoint"}
			testutil.Requiref(t, len(notifications) == 1 && notifications[0] == want, "notifications=%v, want %+v", notifications, want)
			for _, access := range accesses {
				if _, err := s.Authenticate(ctx, access); err == nil {
					t.Fatal("access token remains valid after grant revocation")
				}
			}
			if refreshable {
				revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, http.StatusBadRequest)
			}
			if _, err := s.Authenticate(ctx, other.Access); err != nil {
				t.Fatalf("independent grant was affected: %v", err)
			}
			assertRevocationOK(t, revokeRequest(s, url.Values{"client_id": {"connector"}, "token": {a.Access}}))
			testutil.Requiref(t, len(notifications) == 1, "repeated access revocation notified again: %v", notifications)
		})
	}
}

func TestRevokeAccessTokenPreservesConfidentialClientAuthentication(t *testing.T) {
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			s := revocationTestServer(t, true)
			ctx := context.Background()
			client := store.Client{ID: "confidential", Name: "Confidential", AuthMethod: method, SecretHash: hashValue("secret"), RedirectURIs: []string{testRedirect}, GrantTypes: []string{"authorization_code"}}
			testutil.NoError(t, s.db.Register(ctx, client, 10))
			form := codeExchange(t, s, client.ID)
			r := clientFormRequest("/oauth/token", form, method, client.ID, "secret")
			access := assertRevocationTokenResponse(t, serveOAuth(s, r), http.StatusOK).Access
			request := func(secret string) *httptest.ResponseRecorder {
				values := url.Values{"token": {access}}
				return serveOAuth(s, clientFormRequest("/oauth/revoke", values, method, client.ID, secret))
			}
			unauthorized := request("wrong")
			assertOAuthError(t, unauthorized, http.StatusUnauthorized, "invalid_client")
			if unauthorized.Header().Get("WWW-Authenticate") != `Basic realm="oauth"` {
				t.Fatalf("invalid client challenge = %q", unauthorized.Header().Get("WWW-Authenticate"))
			}
			if _, err := s.Authenticate(ctx, access); err != nil {
				t.Fatalf("invalid client credentials affected grant: %v", err)
			}
			assertRevocationOK(t, request("secret"))
			if _, err := s.Authenticate(ctx, access); !errors.Is(err, errInvalidAccessToken) {
				t.Fatalf("confidential client's access remains valid: %v", err)
			}
		})
	}
}

func TestRevokeRefreshTokenIgnoresAccessTokenHint(t *testing.T) {
	s := revocationTestServer(t, true)
	tokens := revocationIssue(t, s)
	assertRevocationOK(t, revokeRequest(s, url.Values{
		"client_id": {"connector"}, "token": {tokens.Refresh}, "token_type_hint": {"access_token"},
	}))
	if _, err := s.Authenticate(context.Background(), tokens.Access); err == nil {
		t.Fatal("access token remained valid after refresh token revocation")
	}
}

func TestCodeOnlyAccessWithoutGrantFailsClosed(t *testing.T) {
	db, fixture := openOAuthTestStoreWithSQL(t)
	s := newRevocationTestServer(t, false, db)
	tokens := revocationIssue(t, s)
	claims := revocationClaims(t, tokens.Access)
	if _, err := fixture.ExecContext(t.Context(), `DELETE FROM oauth_grants WHERE grant_id = $1`, claims.GrantID); err != nil {
		t.Fatal(store.SanitizeDBError("delete fixture grant", err))
	}
	if _, err := s.Authenticate(context.Background(), tokens.Access); err == nil {
		t.Fatal("access token without an owner-bound grant was accepted")
	}
}

func TestOAuthRevokeDoesNotRevokePAT(t *testing.T) {
	s := revocationTestServer(t, true)
	ctx := context.Background()
	user := testUser(t, s)
	_, raw, err := s.db.CreateAccessToken(ctx, store.CreateAccessTokenInput{Name: "operator", OwnerUserID: user.ID, ExpectedUserEpoch: user.TokenEpoch, DeviceScope: device.AllDevicesScope()})
	testutil.NoError(t, err)
	assertRevocationOK(t, revokeRequest(s, url.Values{"client_id": {"connector"}, "token": {raw}}))
	if _, err := s.Authenticate(ctx, raw); err != nil {
		t.Fatalf("OAuth revocation affected an independent PAT: %v", err)
	}
}
