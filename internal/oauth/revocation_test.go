package oauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const testRedirect = "https://oauth-redirect.googleusercontent.com/callback"
const testPassword = "test-password-long-enough"

var hashTestPassword = sync.OnceValues(func() (string, error) {
	return config.HashPasswordWithIterations(testPassword, config.MinPasswordIterations)
})

func testUser(t *testing.T, s *Server) store.User {
	t.Helper()
	u, err := s.db.UserByUsername(context.Background(), "subject")
	testutil.NoError(t, err)
	return u
}

func revocationTestServer(t *testing.T, refreshable bool) *Server {
	t.Helper()
	return newRevocationTestServer(t, refreshable, storetest.Open(t))
}

func newRevocationTestServer(t *testing.T, refreshable bool, db *store.Store) *Server {
	t.Helper()
	testHash, err := hashTestPassword()
	testutil.NoError(t, err)
	if _, err := db.BootstrapAdmin(context.Background(), store.User{Username: "subject", DisplayName: "Test user", PasswordHash: testHash}); err != nil {
		t.Fatal(err)
	}
	grantTypes := []string{"authorization_code"}
	if refreshable {
		grantTypes = append(grantTypes, "refresh_token")
	}
	testutil.NoError(t, db.Register(context.Background(), store.Client{ID: "connector", Name: "Test connector", RedirectURIs: []string{testRedirect}, AuthMethod: "none", GrantTypes: grantTypes}, 10))
	s, err := New(context.Background(), testOAuthConfig(t), db, slog.New(slog.NewTextHandler(io.Discard, nil)))
	testutil.NoError(t, err)
	return s
}

type revocationTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
	Error   string `json:"error"`
}

func codeExchange(t *testing.T, s *Server, clientID string) url.Values {
	t.Helper()
	ctx := context.Background()
	code, id, err := randomPair()
	testutil.NoError(t, err)
	f := store.Flow{ID: id, ClientID: clientID, RedirectURI: testRedirect,
		Challenge: authorizeValues(s).Get("code_challenge"), Scope: scopeTools, Resource: s.cfg.BaseURL + "/mcp",
		BindingHash: "binding", Phase: store.FlowLogin}
	testutil.NoError(t, s.db.SaveFlow(ctx, f))
	user := testUser(t, s)
	attempt, err := s.db.BeginPasswordAttempt(ctx, f, "binding")
	testutil.NoError(t, err)
	testutil.NoError(t, s.db.AuthenticatePasswordFlow(ctx, id, "binding", user.ID, user.PasswordHash, "csrf", user.TokenEpoch, attempt))
	if _, err := s.db.Consent(ctx, id, "binding", "csrf", hashValue(code), true, device.AllDevicesScope()); err != nil {
		t.Fatal(err)
	}
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {testVerifier}, "redirect_uri": {testRedirect}}
}

func revocationTokenRequest(t *testing.T, s *Server, values url.Values, want int) revocationTokens {
	t.Helper()
	return assertRevocationTokenResponse(t, recordTokenRequest(t.Context(), s, values), want)
}

func recordTokenRequest(ctx context.Context, s *Server, values url.Values) *httptest.ResponseRecorder {
	values.Set("client_id", "connector")
	return serveOAuth(s, formRequest(s.cfg.BaseURL+"/oauth/token", values).WithContext(ctx))
}

func assertRevocationTokenResponse(t *testing.T, w *httptest.ResponseRecorder, want int) revocationTokens {
	t.Helper()
	if w.Code != want {
		t.Fatalf("token request status=%d, expected %d: %s", w.Code, want, w.Body.String())
	}
	var tokens revocationTokens
	testutil.Require(t, json.Unmarshal(w.Body.Bytes(), &tokens) == nil, "invalid token response")
	if want == http.StatusBadRequest && tokens.Error != "invalid_grant" {
		t.Fatalf("token request error = %q, want invalid_grant", tokens.Error)
	}
	return tokens
}

func revocationIssue(t *testing.T, s *Server) revocationTokens {
	t.Helper()
	return revocationTokenRequest(t, s, codeExchange(t, s, "connector"), http.StatusOK)
}

func revocationClaims(t *testing.T, access string) accessClaims {
	t.Helper()
	parts := strings.Split(access, ".")
	testutil.Require(t, len(parts) == 3, "invalid JWT response")
	body, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims accessClaims
	testutil.Require(t, err == nil && json.Unmarshal(body, &claims) == nil, "invalid JWT claims")
	return claims
}

func TestCodeOnlyAuthorizationCanBeRevokedImmediately(t *testing.T) {
	s := revocationTestServer(t, false)
	a, b := revocationIssue(t, s), revocationIssue(t, s)
	testutil.Require(t, a.Refresh == "" && b.Refresh == "", "code-only client received a refresh token")
	claims := revocationClaims(t, a.Access)
	if !validRandom(claims.GrantID) || claims.GrantID == claims.ID || claims.GrantID == revocationClaims(t, b.Access).GrantID {
		t.Fatal("code-only grants must use independent grant IDs")
	}
	identity, err := s.Authenticate(context.Background(), a.Access)
	if err != nil || identity.Version != claims.Version || identity.GrantID != claims.GrantID {
		t.Fatalf("valid code-only JWT: %+v (%v)", identity, err)
	}
	grants, err := s.db.Grants(context.Background())
	if err != nil || len(grants) != 2 || grants[0].Refreshable || grants[1].Refreshable {
		t.Fatalf("code-only grants not manageable: %+v (%v)", grants, err)
	}
	testutil.NoError(t, s.db.RevokeOAuthGrantOwned(context.Background(), claims.GrantID, claims.UserID))
	if _, err := s.Authenticate(context.Background(), a.Access); err == nil {
		t.Fatal("revoked code-only JWT remained valid")
	}
	if _, err := s.Authenticate(context.Background(), b.Access); err != nil {
		t.Fatalf("independent code-only JWT was revoked: %v", err)
	}
}

func TestRecheckOAuthScopeRevocationAndExpiry(t *testing.T) {
	ctx := t.Context()
	s := revocationTestServer(t, false)
	id, err := s.Authenticate(ctx, revocationIssue(t, s).Access)
	testutil.NoError(t, err)
	testutil.Require(t, id.DeviceScope.Allows("pc"), "initial grant does not allow pc")
	_, _, err = s.db.SetOAuthGrantDeviceScopeOwned(ctx, id.GrantID, id.UserID, device.SelectedDevicesScope())
	testutil.NoError(t, err)
	scope, _, err := s.Recheck(ctx, id)
	testutil.Requiref(t, err == nil && !scope.Allows("pc"), "rechecked OAuth scope = %+v (%v)", scope, err)
	expired := id
	expired.jwtExpires = time.Now().Unix()
	if _, _, err := s.Recheck(ctx, expired); err == nil {
		t.Fatal("expired JWT passed recheck")
	}
	testutil.NoError(t, s.db.RevokeOAuthGrantOwned(ctx, id.GrantID, id.UserID))
	if _, _, err := s.Recheck(ctx, id); err == nil {
		t.Fatal("revoked grant passed recheck")
	}
}

func TestCodeExchangeReplayRevokesOnlyIssuedGrant(t *testing.T) {
	for _, tc := range []struct {
		name        string
		refreshable bool
	}{
		{name: "code only"},
		{name: "refreshable", refreshable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := revocationTestServer(t, tc.refreshable)
			exchange := codeExchange(t, s, "connector")
			values := maps.Clone(exchange)
			values.Set("resource", s.cfg.BaseURL+"/mcp")
			first := revocationTokenRequest(t, s, values, http.StatusOK)
			other := revocationIssue(t, s)
			claims := revocationClaims(t, first.Access)
			notifications := make(chan GrantRevokeEvent, 3)
			s.SetGrantRevokeHandler(func(ctx context.Context, event GrantRevokeEvent) {
				if _, err := s.Authenticate(ctx, first.Access); !errors.Is(err, errInvalidAccessToken) {
					t.Errorf("access at revocation callback: %v", err)
				}
				notifications <- event
			})
			values = maps.Clone(exchange)
			values.Set("code_verifier", strings.Repeat("w", len(testVerifier)))
			revocationTokenRequest(t, s, values, http.StatusBadRequest)
			if _, err := s.Authenticate(t.Context(), first.Access); err != nil {
				t.Fatalf("verifier mismatch changed the grant: %v", err)
			}
			testutil.Require(t, len(notifications) == 0, "verifier mismatch sent a revocation event")
			responses := make(chan *httptest.ResponseRecorder, 2)
			for range cap(responses) {
				go func() { responses <- recordTokenRequest(t.Context(), s, maps.Clone(exchange)) }()
			}
			for range cap(responses) {
				assertRevocationTokenResponse(t, <-responses, http.StatusBadRequest)
			}
			if got := len(notifications); got != 1 {
				t.Fatalf("revocation events for concurrent duplicate requests: %d, want 1", got)
			}
			want := GrantRevokeEvent{UserID: claims.UserID, GrantID: claims.GrantID, ClientID: claims.ClientID, Reason: "code_replay"}
			if got := <-notifications; got != want {
				t.Fatalf("revocation event = %+v, want %+v", got, want)
			}
			if _, err := s.Authenticate(t.Context(), first.Access); !errors.Is(err, errInvalidAccessToken) {
				t.Fatalf("duplicate exchange left access valid: %v", err)
			}
			if tc.refreshable {
				revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}}, http.StatusBadRequest)
			}
			if _, err := s.Authenticate(t.Context(), other.Access); err != nil {
				t.Fatalf("another authorization was affected: %v", err)
			}
		})
	}
}

func TestRefreshAuthorizationRevokesEveryIssuedJWT(t *testing.T) {
	s := revocationTestServer(t, true)
	a, b := revocationIssue(t, s), revocationIssue(t, s)
	refreshed := revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {a.Refresh}}, http.StatusOK)
	claims := revocationClaims(t, a.Access)
	if refreshed.Refresh == "" || refreshed.Refresh == a.Refresh || revocationClaims(t, refreshed.Access).GrantID != claims.GrantID {
		t.Fatal("refresh did not preserve independent grant identity")
	}
	testutil.NoError(t, s.db.RevokeOAuthGrantOwned(context.Background(), claims.GrantID, claims.UserID))
	for _, access := range []string{a.Access, refreshed.Access} {
		if _, err := s.Authenticate(context.Background(), access); err == nil {
			t.Fatal("revoked refresh family JWT remained valid")
		}
	}
	revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshed.Refresh}}, http.StatusBadRequest)
	if _, err := s.Authenticate(context.Background(), b.Access); err != nil {
		t.Fatalf("other connector lost its grant: %v", err)
	}
	testutil.NoError(t, s.db.RevokeAll(context.Background()))
	if _, err := s.Authenticate(context.Background(), b.Access); err == nil {
		t.Fatal("global revocation did not invalidate remaining JWT")
	}
	c := revocationIssue(t, s)
	identity, err := s.Authenticate(context.Background(), c.Access)
	testutil.Requiref(t, err == nil && identity.Version == 1, "new authorization after epoch bump: %+v (%v)", identity, err)
}

func TestRefreshReplayNotifiesRevokedGrant(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration
	}{
		{name: "past grace", offset: -181 * time.Second},
		{name: "clock rollback", offset: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, fixture := openOAuthTestStoreWithSQL(t)
			s := newRevocationTestServer(t, true, db)
			a, b := revocationIssue(t, s), revocationIssue(t, s)
			claims := revocationClaims(t, a.Access)
			type requestKey struct{}
			request, disconnect := context.WithCancel(context.WithValue(t.Context(), requestKey{}, "test-request"))
			defer disconnect()
			var revoked []GrantRevokeEvent
			s.SetGrantRevokeHandler(func(ctx context.Context, ev GrantRevokeEvent) {
				revoked = append(revoked, ev)
				disconnect()
				if _, bounded := ctx.Deadline(); !bounded || ctx.Err() != nil || ctx.Value(requestKey{}) != "test-request" {
					t.Error("refresh revocation notification must outlive request cancellation, retain request values and have a deadline")
				}
				if _, err := s.Authenticate(ctx, a.Access); !errors.Is(err, errInvalidAccessToken) {
					t.Errorf("access at revocation callback: %v", err)
				}
			})
			values := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {a.Refresh}}
			revocationTokenRequest(t, s, values, http.StatusOK)
			revocationTokenRequest(t, s, values, http.StatusOK) // grace-period retry
			testutil.Requiref(t, len(revoked) == 0, "successful refresh notified revocation: %v", revoked)
			if _, err := fixture.ExecContext(t.Context(), `UPDATE oauth_refresh_tokens SET rotated_at = $1 WHERE token_hash = $2`,
				time.Now().Add(tc.offset).UnixNano(), hashValue(a.Refresh)); err != nil {
				t.Fatal(store.SanitizeDBError("set replay rotation time", err))
			}
			var audit bytes.Buffer
			s.log = slog.New(slog.NewJSONHandler(&audit, nil))
			assertRevocationTokenResponse(t, recordTokenRequest(request, s, values), http.StatusBadRequest)
			revocationTokenRequest(t, s, values, http.StatusBadRequest)
			want := GrantRevokeEvent{GrantID: claims.GrantID, UserID: claims.UserID, ClientID: claims.ClientID, Reason: "refresh_replay"}
			testutil.Requiref(t, len(revoked) == 1 && revoked[0] == want, "replay notifications = %v, want [%+v]", revoked, want)
			if _, err := s.Authenticate(t.Context(), b.Access); err != nil {
				t.Fatalf("unrelated grant was revoked: %v", err)
			}
			testutil.Require(t, !bytes.Contains(audit.Bytes(), []byte(a.Refresh)), "replayed refresh token appeared in the audit log")
			assertRevocationAudit(t, &audit, want)
		})
	}
}

func TestRefreshGraceRevokesOlderGeneration(t *testing.T) {
	s := revocationTestServer(t, true)
	first, other := revocationIssue(t, s), revocationIssue(t, s)
	refresh := func(raw string, want int) revocationTokens {
		t.Helper()
		return revocationTokenRequest(t, s, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {raw}}, want)
	}
	second := refresh(first.Refresh, http.StatusOK)
	third := refresh(second.Refresh, http.StatusOK)
	if retry := refresh(second.Refresh, http.StatusOK); retry.Refresh != third.Refresh {
		t.Fatal("retry of the latest rotation did not return its successor")
	}
	var events []GrantRevokeEvent
	s.SetGrantRevokeHandler(func(_ context.Context, event GrantRevokeEvent) { events = append(events, event) })
	refresh(first.Refresh, http.StatusBadRequest)
	refresh(third.Refresh, http.StatusBadRequest)
	claims := revocationClaims(t, first.Access)
	want := GrantRevokeEvent{UserID: claims.UserID, GrantID: claims.GrantID, ClientID: claims.ClientID, Reason: "refresh_replay"}
	testutil.Requiref(t, len(events) == 1 && events[0] == want, "older refresh generation events = %v, want [%+v]", events, want)
	if _, err := s.Authenticate(t.Context(), third.Access); !errors.Is(err, errInvalidAccessToken) {
		t.Fatalf("latest access token survived detection: %v", err)
	}
	if _, err := s.Authenticate(t.Context(), other.Access); err != nil {
		t.Fatalf("another authorization was affected: %v", err)
	}
}

func TestTokenReplayRevocationFailureIsAudited(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reason     string
		wantStatus int
	}{
		{name: "authorization code", reason: "code_replay", wantStatus: http.StatusBadRequest},
		{name: "refresh token", reason: "refresh_replay", wantStatus: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertFailedReplayRevocationAudit(t, tc.reason, tc.wantStatus)
		})
	}
}

func assertFailedReplayRevocationAudit(t *testing.T, reason string, wantStatus int) {
	t.Helper()
	db, fixture := openOAuthTestStoreWithSQL(t)
	s := newRevocationTestServer(t, true, db)
	values := codeExchange(t, s, "connector")
	code := values.Get("code")
	tokens := revocationTokenRequest(t, s, values, http.StatusOK)
	claims := revocationClaims(t, tokens.Access)
	if reason == "refresh_replay" {
		values = url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}}
		revocationTokenRequest(t, s, values, http.StatusOK)
		if _, err := fixture.ExecContext(t.Context(), `UPDATE oauth_refresh_tokens SET rotated_at = $1 WHERE token_hash = $2`,
			time.Now().Add(-4*time.Minute).UnixNano(), hashValue(tokens.Refresh)); err != nil {
			t.Fatal(store.SanitizeDBError("set test rotation time", err))
		}
	}
	statements := []string{
		`CREATE FUNCTION fail_replay_revocation() RETURNS TRIGGER LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'test-only write fault'; END; $$`,
		`CREATE TRIGGER fail_replay_revocation BEFORE UPDATE OF revoked_at ON oauth_grants
			FOR EACH ROW EXECUTE FUNCTION fail_replay_revocation()`,
	}
	for _, statement := range statements {
		if _, err := fixture.ExecContext(t.Context(), statement); err != nil {
			t.Fatal(store.SanitizeDBError("configure test write fault", err))
		}
	}
	s.SetGrantRevokeHandler(func(context.Context, GrantRevokeEvent) {
		t.Error("failed revocation sent a successful revoke event")
	})
	var audit bytes.Buffer
	s.log = slog.New(slog.NewJSONHandler(&audit, nil))
	revocationTokenRequest(t, s, values, wantStatus)
	var entry struct {
		AuditType string `json:"audit_type"`
		Outcome   string `json:"outcome"`
		GrantID   string `json:"grant_id"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal(audit.Bytes(), &entry); err != nil || entry.AuditType != "oauth.revoke" || entry.Outcome != "error" ||
		entry.GrantID != claims.GrantID || entry.Reason != reason {
		t.Fatalf("missing structured revocation failure audit: %+v, %v", entry, err)
	}
	if strings.Contains(audit.String(), tokens.Refresh) || strings.Contains(audit.String(), code) || strings.Contains(audit.String(), "test-only write fault") {
		t.Fatal("revocation failure audit exposed token or raw driver message")
	}
}

func TestRevocationEndpointImmediatelyRejectsExistingAccess(t *testing.T) {
	s := revocationTestServer(t, true)
	a, b := revocationIssue(t, s), revocationIssue(t, s)
	claims := revocationClaims(t, a.Access)
	var revoked []GrantRevokeEvent
	s.SetGrantRevokeHandler(func(ctx context.Context, event GrantRevokeEvent) {
		if ctx != t.Context() {
			t.Error("revocation endpoint did not propagate the request context")
		}
		revoked = append(revoked, event)
	})
	var audit bytes.Buffer
	s.log = slog.New(slog.NewJSONHandler(&audit, nil))
	values := url.Values{"client_id": {"connector"}, "token": {a.Refresh}}
	w := serveOAuth(s, formRequest(s.cfg.BaseURL+"/oauth/revoke", values).WithContext(t.Context()))
	assertRevocationOK(t, w)
	assertRevocationOK(t, revokeRequest(s, values))
	want := GrantRevokeEvent{GrantID: claims.GrantID, UserID: claims.UserID, ClientID: claims.ClientID, Reason: "revoke_endpoint"}
	testutil.Requiref(t, len(revoked) == 1 && revoked[0] == want, "revocation notifications = %v, want [%+v]", revoked, want)
	if _, err := s.Authenticate(context.Background(), a.Access); err == nil {
		t.Fatal("existing access survived token endpoint revocation")
	}
	if _, err := s.Authenticate(context.Background(), b.Access); err != nil {
		t.Fatalf("other grant was affected: %v", err)
	}
	testutil.Require(t, !bytes.Contains(audit.Bytes(), []byte(a.Refresh)), "submitted refresh token appeared in the audit log")
	assertRevocationAudit(t, &audit, want, GrantRevokeEvent{ClientID: claims.ClientID, Reason: "noop"})
}

func assertRevocationAudit(t *testing.T, audit *bytes.Buffer, want ...GrantRevokeEvent) {
	t.Helper()
	dec := json.NewDecoder(audit)
	for _, expected := range want {
		var entry struct {
			Event       string `json:"event"`
			AuditType   string `json:"audit_type"`
			AuthType    string `json:"auth_type"`
			Outcome     string `json:"outcome"`
			UserID      string `json:"user_id"`
			OwnerUserID string `json:"owner_user_id"`
			ClientID    string `json:"client_id"`
			GrantID     string `json:"grant_id"`
			Reason      string `json:"reason"`
		}
		if err := dec.Decode(&entry); err != nil {
			t.Fatalf("read revocation audit: %v", err)
		}
		if entry.Event != "audit" || entry.AuditType != "oauth.revoke" || entry.AuthType != "oauth" || entry.Outcome != "ok" ||
			entry.UserID != expected.UserID || entry.OwnerUserID != expected.UserID || entry.ClientID != expected.ClientID ||
			entry.GrantID != expected.GrantID || entry.Reason != expected.Reason {
			t.Fatalf("revocation audit does not match event with reason %q", expected.Reason)
		}
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatal("unexpected extra audit record")
	}
}

func TestAuthenticateRejectsUnknownClientAndUnavailableStore(t *testing.T) {
	s := revocationTestServer(t, false)
	valid := revocationIssue(t, s)
	claims := revocationClaims(t, valid.Access)
	unknown, err := s.issueAccess(store.Grant{GrantID: claims.GrantID, ClientID: "unknown", UserID: claims.UserID,
		UserEpoch: claims.UserEpoch, Epoch: claims.Version, Scope: claims.Scope, Resource: claims.Audience}, claims.ID, time.Now())
	testutil.NoError(t, err)
	if _, err := s.Authenticate(context.Background(), unknown); err == nil {
		t.Fatal("signed JWT with unknown client was accepted")
	}
	testutil.NoError(t, s.db.Close())
	if _, err := s.Authenticate(context.Background(), valid.Access); err == nil {
		t.Fatal("valid JWT accepted while store unavailable")
	}
}

func TestConfidentialClientRefreshRenewsWithoutRotation(t *testing.T) {
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			db, fixture := openOAuthTestStoreWithSQL(t)
			s := newRevocationTestServer(t, true, db)
			ctx := t.Context()
			client := store.Client{
				ID:           "confidential-" + method,
				Name:         "Confidential connector",
				AuthMethod:   method,
				SecretHash:   hashValue("client-secret-value"),
				RedirectURIs: []string{testRedirect},
				GrantTypes:   []string{"authorization_code", "refresh_token"},
			}
			testutil.NoError(t, s.db.Register(ctx, client, 10))
			s.SetGrantRevokeHandler(func(_ context.Context, ev GrantRevokeEvent) {
				if ev.Reason == "refresh_replay" {
					t.Errorf("confidential refresh triggered replay revocation: %+v", ev)
				}
			})

			issue := func() revocationTokens {
				t.Helper()
				form := codeExchange(t, s, client.ID)
				r := clientFormRequest("/oauth/token", form, method, client.ID, "client-secret-value").WithContext(ctx)
				return assertRevocationTokenResponse(t, serveOAuth(s, r), http.StatusOK)
			}
			refresh := func(raw, secret string) *httptest.ResponseRecorder {
				values := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {raw}}
				r := clientFormRequest("/oauth/token", values, method, client.ID, secret).WithContext(ctx)
				return serveOAuth(s, r)
			}

			first := issue()
			secondGrant := issue()
			testutil.Require(t, validRandom(first.Refresh) && validRandom(secondGrant.Refresh), "confidential client missing refresh token")
			claims := revocationClaims(t, first.Access)

			// Concurrent refreshes with the same client-bound refresh token both succeed and return the same token.
			responses := make(chan *httptest.ResponseRecorder, 2)
			for range cap(responses) {
				go func() { responses <- refresh(first.Refresh, "client-secret-value") }()
			}
			issuedAccesses := []string{first.Access}
			for range cap(responses) {
				renewed := assertRevocationTokenResponse(t, <-responses, http.StatusOK)
				if renewed.Refresh != first.Refresh || revocationClaims(t, renewed.Access).GrantID != claims.GrantID {
					t.Fatalf("concurrent confidential refresh altered token or grant: got=%q want=%q", renewed.Refresh, first.Refresh)
				}
				if _, err := s.Authenticate(ctx, renewed.Access); err != nil {
					t.Fatalf("concurrently renewed JWT rejected: %v", err)
				}
				issuedAccesses = append(issuedAccesses, renewed.Access)
			}

			// Rewind grant and token timestamps well past the 180s public-client grace window and renew again.
			past := time.Now().UTC().Add(-20 * time.Minute).UnixNano()
			shortExpiry := time.Now().UTC().Add(15 * time.Minute).UnixNano()
			if _, err := fixture.ExecContext(ctx, `UPDATE oauth_grants SET last_issued_at = $1, access_valid_until = $2, refresh_expires_at = $3 WHERE grant_id = $4`,
				past, past+int64(time.Minute), shortExpiry, claims.GrantID); err != nil {
				t.Fatal(store.SanitizeDBError("rewind confidential grant bounds", err))
			}
			if _, err := fixture.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET expires_at = $1 WHERE token_hash = $2`,
				shortExpiry, hashValue(first.Refresh)); err != nil {
				t.Fatal(store.SanitizeDBError("rewind confidential refresh token expiry", err))
			}

			delayed := assertRevocationTokenResponse(t, refresh(first.Refresh, "client-secret-value"), http.StatusOK)
			if delayed.Refresh != first.Refresh {
				t.Fatalf("delayed confidential refresh rotated token: got=%q want=%q", delayed.Refresh, first.Refresh)
			}
			if _, err := s.Authenticate(ctx, delayed.Access); err != nil {
				t.Fatalf("delayed renewed JWT rejected: %v", err)
			}
			issuedAccesses = append(issuedAccesses, delayed.Access)

			var count int
			var refreshUntil, tokenExpires int64
			if err := fixture.QueryRowContext(ctx, `SELECT COUNT(*), MIN(g.refresh_expires_at), MIN(t.expires_at)
				FROM oauth_grants g JOIN oauth_refresh_tokens t ON t.grant_id = g.grant_id
				WHERE g.grant_id = $1 AND t.rotated_at IS NULL AND t.replaced_by_hash IS NULL`, claims.GrantID).
				Scan(&count, &refreshUntil, &tokenExpires); err != nil {
				t.Fatal(store.SanitizeDBError("inspect confidential refresh state", err))
			}
			if count != 1 || refreshUntil <= shortExpiry || tokenExpires != refreshUntil {
				t.Fatalf("confidential refresh rows/bounds unexpected: count=%d grant=%d token=%d", count, refreshUntil, tokenExpires)
			}

			// Invalid client secret returns 401 invalid_client without revoking the grant.
			unauthorized := refresh(first.Refresh, "wrong-secret")
			assertOAuthError(t, unauthorized, http.StatusUnauthorized, "invalid_client")
			if unauthorized.Header().Get("WWW-Authenticate") != `Basic realm="oauth"` {
				t.Fatalf("missing Basic challenge on invalid_client: %q", unauthorized.Header().Get("WWW-Authenticate"))
			}
			if _, err := s.Authenticate(ctx, delayed.Access); err != nil {
				t.Fatalf("wrong client secret affected active grant: %v", err)
			}

			// Explicit /oauth/revoke and owner revocation immediately invalidate the refresh token and all issued JWTs.
			revokeReq := clientFormRequest("/oauth/revoke", url.Values{"token": {first.Refresh}}, method, client.ID, "client-secret-value").WithContext(ctx)
			assertRevocationOK(t, serveOAuth(s, revokeReq))
			for _, access := range issuedAccesses {
				if _, err := s.Authenticate(ctx, access); !errors.Is(err, errInvalidAccessToken) {
					t.Fatalf("revoked confidential grant accepted JWT: %v", err)
				}
			}
			assertRevocationTokenResponse(t, refresh(first.Refresh, "client-secret-value"), http.StatusBadRequest)

			secondClaims := revocationClaims(t, secondGrant.Access)
			testutil.NoError(t, s.db.RevokeOAuthGrantOwned(ctx, secondClaims.GrantID, secondClaims.UserID))
			if _, err := s.Authenticate(ctx, secondGrant.Access); !errors.Is(err, errInvalidAccessToken) {
				t.Fatalf("owner-revoked confidential grant accepted JWT: %v", err)
			}
			assertRevocationTokenResponse(t, refresh(secondGrant.Refresh, "client-secret-value"), http.StatusBadRequest)
		})
	}
}
