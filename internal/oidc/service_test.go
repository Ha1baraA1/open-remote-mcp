package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type mockIDP struct {
	server           *httptest.Server
	key              *rsa.PrivateKey
	authorizationURL string
	allowed          atomic.Bool
	omitGroups       atomic.Bool
	omitEmail        atomic.Bool
	infoAllowed      atomic.Bool
	infoEmail        atomic.Bool
	infoFailure      atomic.Bool
	infoMismatch     atomic.Bool
	infoCalls        atomic.Int64
	authTime         atomic.Int64
	beforeToken      func()
	tokenClaims      func(map[string]any)
}

func newMockIDP(t *testing.T) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	testutil.NoError(t, err)
	m := &mockIDP{key: key}
	m.allowed.Store(true)
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": m.server.URL, "authorization_endpoint": m.authorizationURL, "token_endpoint": m.server.URL + "/token", "jwks_uri": m.server.URL + "/keys", "userinfo_endpoint": m.server.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{"RS256"}})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "RSA", "kid": "test", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
		case "/token":
			id, secret, _ := r.BasicAuth()
			if id != "client" || secret != "known-secret" || r.ParseForm() != nil || r.PostForm.Get("code_verifier") != strings.Repeat("v", 43) {
				http.Error(w, "invalid", http.StatusUnauthorized)
				return
			}
			if m.beforeToken != nil {
				m.beforeToken()
			}
			groups := []string{}
			if m.allowed.Load() {
				groups = append(groups, "team")
			}
			claims := map[string]any{"iss": m.server.URL, "aud": "client", "sub": r.PostForm.Get("code"), "nonce": "test-nonce", "exp": time.Now().Add(time.Minute).Unix(), "iat": time.Now().Unix(), "email": "same@example.test", "email_verified": true}
			if m.omitEmail.Load() {
				delete(claims, "email")
				delete(claims, "email_verified")
			}
			if !m.omitGroups.Load() {
				claims["groups"] = groups
			}
			authTime := m.authTime.Load()
			if authTime == 0 {
				authTime = time.Now().Unix()
			}
			if authTime > 0 {
				claims["auth_time"] = authTime
			}
			if m.tokenClaims != nil {
				m.tokenClaims(claims)
			}
			token := m.sign(t, claims)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": token})
		case "/userinfo":
			m.infoCalls.Add(1)
			if m.infoFailure.Load() {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
				return
			}
			if r.Header.Get("Authorization") != "Bearer access" {
				http.Error(w, "invalid", http.StatusUnauthorized)
				return
			}
			subject := "linked"
			if m.infoMismatch.Load() {
				subject = "different"
			}
			groups := []string{}
			if m.infoAllowed.Load() {
				groups = append(groups, "team")
			}
			claims := map[string]any{"sub": subject, "groups": groups}
			if m.infoEmail.Load() {
				claims["email"] = "same@example.test"
				claims["email_verified"] = true
			}
			_ = json.NewEncoder(w).Encode(claims)
		default:
			http.NotFound(w, r)
		}
	}))
	m.authorizationURL = m.server.URL + "/authorize"
	t.Cleanup(m.server.Close)
	return m
}

func TestAdmissionUserInfoOnlyForRecoverableMissingClaims(t *testing.T) {
	m := newMockIDP(t)
	s, _, p, _ := providerFixture(t, m)
	tests := []struct {
		name                      string
		emails, groups            []string
		omitEmail, omitGroups     bool
		groupAllowed, infoFailure bool
		wantInfo                  int64
		wantErr                   error
	}{
		{name: "explicit group mismatch", groups: []string{"team"}, infoFailure: true, wantErr: store.ErrInvalid},
		{name: "explicit email mismatch", emails: []string{"other@example.test"}, groupAllowed: true, infoFailure: true, wantErr: store.ErrInvalid},
		{name: "group mismatch with missing email", emails: []string{"same@example.test"}, groups: []string{"team"}, omitEmail: true, infoFailure: true, wantErr: store.ErrInvalid},
		{name: "email mismatch with missing groups", emails: []string{"other@example.test"}, groups: []string{"team"}, omitGroups: true, groupAllowed: true, infoFailure: true, wantErr: store.ErrInvalid},
		{name: "missing groups", groups: []string{"team"}, omitGroups: true, wantInfo: 1},
		{name: "missing email", emails: []string{"same@example.test"}, omitEmail: true, groupAllowed: true, wantInfo: 1},
		{name: "both claims missing", emails: []string{"same@example.test"}, groups: []string{"team"}, omitEmail: true, omitGroups: true, wantInfo: 1},
		{name: "missing group and unavailable userinfo", groups: []string{"team"}, omitGroups: true, infoFailure: true, wantInfo: 1, wantErr: ErrUnavailable},
		{name: "no restrictions", infoFailure: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p.AllowedEmails, p.AllowedGroups = tt.emails, tt.groups
			var err error
			p, err = s.SaveProvider(t.Context(), SaveProviderRequest{Provider: p, ExpectedVersion: p.ConfigVersion})
			testutil.NoError(t, err)
			m.omitEmail.Store(tt.omitEmail)
			m.omitGroups.Store(tt.omitGroups)
			m.allowed.Store(tt.groupAllowed)
			m.infoAllowed.Store(true)
			m.infoEmail.Store(true)
			m.infoFailure.Store(tt.infoFailure)
			before := m.infoCalls.Load()
			_, err = s.CompleteOAuth(t.Context(), p.ID, "linked", "test-nonce", strings.Repeat("v", 43), "http://localhost:8080/oidc/test/callback", p.ConfigVersion)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("got error %v; want %v", err, tt.wantErr)
			}
			if got := m.infoCalls.Load() - before; got != tt.wantInfo {
				t.Fatalf("userinfo calls = %d; want %d", got, tt.wantInfo)
			}
		})
	}
}

type observedCancelContext struct {
	context.Context
	observed chan struct{}
	once     sync.Once
}

func (c *observedCancelContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func blockedDiscovery(t *testing.T) (string, <-chan struct{}, func(), *atomic.Int64) {
	t.Helper()
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	var calls atomic.Int64
	var issuer string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
		})
	}))
	issuer = server.URL
	t.Cleanup(server.Close)
	t.Cleanup(unblock)
	return issuer, entered, unblock, &calls
}

func TestDiscoverySurvivesCanceledCallers(t *testing.T) {
	issuer, entered, unblock, calls := blockedDiscovery(t)
	s := NewService(nil, nil, true, ProtectedEndpoints{})
	p := store.OIDCProvider{ID: "test", Issuer: issuer, ConfigVersion: 1}
	loads := s.beginProviderLoad(p.ID)
	defer s.endProviderLoad(p.ID, loads)
	discover := func(ctx context.Context) <-chan error {
		result := make(chan error, 1)
		go func() {
			_, err := s.discovered(ctx, p, loads)
			result <- err
		}()
		return result
	}
	firstCtx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	first := discover(firstCtx)
	testutil.Receive(t, entered, 5*time.Second, "discovery request did not arrive")
	secondCtx := &observedCancelContext{Context: t.Context(), observed: make(chan struct{})}
	second := discover(secondCtx)
	testutil.Receive(t, secondCtx.observed, 2*time.Second, "second caller did not start waiting")
	cancelFirst()
	err := testutil.Receive(t, first, 2*time.Second, "first caller did not return when canceled")
	testutil.Requiref(t, errors.Is(err, ErrUnavailable), "canceled first caller: %v", err)
	thirdBase, cancelThird := context.WithCancel(t.Context())
	defer cancelThird()
	thirdCtx := &observedCancelContext{Context: thirdBase, observed: make(chan struct{})}
	third := discover(thirdCtx)
	testutil.Receive(t, thirdCtx.observed, 2*time.Second, "third caller did not start waiting")
	cancelThird()
	err = testutil.Receive(t, third, 2*time.Second, "third caller did not return when canceled")
	testutil.Requiref(t, errors.Is(err, ErrUnavailable), "canceled third caller: %v", err)
	// The same discovery must still be pending after both callers canceled.
	select {
	case err := <-second:
		t.Fatalf("discovery finished before release: %v", err)
	default:
	}
	unblock()
	err = testutil.Receive(t, second, 5*time.Second, "active caller did not receive discovery")
	testutil.Requiref(t, err == nil, "discovery for active caller: %v", err)
	if _, err := s.discovered(t.Context(), p, loads); err != nil || calls.Load() != 1 {
		t.Fatalf("cached discovery: calls=%d, err=%v", calls.Load(), err)
	}
}

func TestInvalidatedDiscoveryCannotRefillOrAcceptNewCallers(t *testing.T) {
	issuer, entered, unblock, calls := blockedDiscovery(t)
	s := NewService(nil, nil, true, ProtectedEndpoints{})
	p := store.OIDCProvider{ID: "test", Issuer: issuer, ConfigVersion: 1}
	old := s.beginProviderLoad(p.ID)
	defer s.endProviderLoad(p.ID, old)
	oldResult := make(chan error, 1)
	go func() {
		_, err := s.discovered(t.Context(), p, old)
		oldResult <- err
	}()
	testutil.Receive(t, entered, 5*time.Second, "old discovery did not arrive")
	s.invalidateCache(p.ID)
	if _, err := s.discovered(t.Context(), p, old); err != ErrUnavailable {
		t.Fatalf("discovery with invalidated configuration read = %v", err)
	}

	// Reusing the version isolates cache invalidation from revision changes.
	fresh := s.beginProviderLoad(p.ID)
	defer s.endProviderLoad(p.ID, fresh)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	provider, err := s.discovered(ctx, p, fresh)
	if err != nil || calls.Load() != 2 {
		t.Fatalf("fresh discovery is blocked by old discovery: calls=%d err=%v", calls.Load(), err)
	}
	unblock()
	err = testutil.Receive(t, oldResult, 5*time.Second, "invalidated discovery did not finish")
	testutil.Requiref(t, err == ErrUnavailable, "invalidated discovery = %v", err)
	if cached, err := s.discovered(ctx, p, fresh); err != nil || cached != provider || calls.Load() != 2 {
		t.Fatalf("late discovery changed the cache: calls=%d err=%v", calls.Load(), err)
	}
}

func TestDiscoveryCacheEvictsExpiredThenOldest(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(fmt.Sprintf("expired=%t", expired), func(t *testing.T) {
			s := NewService(nil, nil, true, ProtectedEndpoints{})
			now := time.Unix(10_000, 0)
			for i := range 128 {
				id := fmt.Sprintf("id-%03d", i)
				s.cache[id] = cachedProvider{version: 1, expires: now.Add(time.Duration(i+1) * time.Second)}
			}
			wantSize := 128
			if expired {
				s.cache["id-000"] = cachedProvider{expires: now}
				s.cache["id-001"] = cachedProvider{expires: now.Add(-time.Second)}
				wantSize--
			}
			s.cacheDiscovery(store.OIDCProvider{ID: "incoming", ConfigVersion: 2}, nil, now)
			if entry, ok := s.cache["incoming"]; !ok || entry.version != 2 || !entry.expires.Equal(now.Add(5*time.Minute)) {
				t.Fatalf("new cache entry = %+v, present = %t", entry, ok)
			}
			if _, retained := s.cache["id-000"]; retained || len(s.cache) != wantSize {
				t.Fatalf("oldest entry present = %t, cache size = %d, want %d", retained, len(s.cache), wantSize)
			}
			if _, retained := s.cache["id-001"]; retained == expired {
				t.Fatalf("second oldest entry present = %t; expired = %t", retained, expired)
			}
		})
	}
}

func (m *mockIDP) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "test", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	raw := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(raw))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Error(err)
		return ""
	}
	return raw + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func providerFixture(t *testing.T, m *mockIDP) (*Service, *store.Store, store.OIDCProvider, store.User) {
	t.Helper()
	ctx := context.Background()
	db := storetest.Open(t)
	testutil.NoError(t, db.SetConsoleAuthMode("proxy_header"))
	ring, err := secretbox.NewKeyring([]byte(strings.Repeat("k", 32)))
	testutil.NoError(t, err)
	s := NewService(db, ring, true, ProtectedEndpoints{})
	user, err := db.BootstrapAdmin(ctx, store.User{DisplayName: "Admin", ProxyUsername: "admin"})
	testutil.NoError(t, err)
	p, err := s.SaveProvider(ctx, SaveProviderRequest{
		Provider: store.OIDCProvider{ID: "test", DisplayName: "Test", Issuer: m.server.URL, ClientID: "client",
			Scopes: []string{"openid"}, AllowedGroups: []string{"team"}, Enabled: true, EnabledForConsole: true, EnabledForOAuth: true},
		ClientSecret: "known-secret",
	})
	testutil.NoError(t, err)
	_, err = db.ResolveOIDC(ctx, store.OIDCResolve{Purpose: "bind", ProviderID: p.ID, ProviderVersion: p.ConfigVersion, Issuer: p.Issuer, Subject: "linked", UserID: user.ID, ProxyUsername: user.ProxyUsername, SessionEpoch: user.SessionEpoch})
	testutil.NoError(t, err)
	return s, db, p, user
}

func TestProviderAdmissionLinkedOnlyAndNoEmailMerge(t *testing.T) {
	m := newMockIDP(t)
	s, db, p, user := providerFixture(t, m)
	ctx := context.Background()
	p.AllowedEmails = []string{"same@example.test"}
	var err error
	p, err = s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ExpectedVersion: p.ConfigVersion})
	testutil.NoError(t, err)
	verifier := strings.Repeat("v", 43)
	redirect := "http://localhost:8080/oidc/test/callback"
	url, version, err := s.StartOAuth(ctx, p.ID, "test-state", "test-nonce", verifier, redirect)
	testutil.Requiref(t, err == nil && version == p.ConfigVersion && strings.HasPrefix(url, m.server.URL+"/authorize?"), "start: %q %d %v", url, version, err)
	result, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, redirect, version)
	if err != nil || result.UserID != user.ID || result.Subject != "linked" || result.Issuer != p.Issuer {
		t.Fatalf("complete: %+v %v", result, err)
	}
	if _, err := s.CompleteOAuth(ctx, p.ID, "unlinked", "test-nonce", verifier, redirect, version); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("OAuth created or merged an unbound identity: %v", err)
	}
	p.AllowedEmails = []string{"other@example.test"}
	p, err = s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ExpectedVersion: version})
	testutil.NoError(t, err)
	version = p.ConfigVersion
	if _, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, redirect, version); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("allowed group bypassed denied email: %v", err)
	}
	p.AllowedEmails = []string{"same@example.test"}
	p, err = s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ExpectedVersion: version})
	testutil.NoError(t, err)
	version = p.ConfigVersion
	m.allowed.Store(false)
	if _, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, redirect, version); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("removed group still admitted: %v", err)
	}
	m.infoAllowed.Store(true)
	if _, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, redirect, version); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("userinfo overrode explicit denied groups: %v", err)
	}
	m.omitGroups.Store(true)
	if _, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, redirect, version); err != nil {
		t.Fatalf("userinfo fallback: %v", err)
	}
	m.infoMismatch.Store(true)
	if _, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", verifier, redirect, version); err == nil {
		t.Fatal("userinfo subject mismatch accepted")
	}
	m.infoMismatch.Store(false)
	m.infoAllowed.Store(false)
	m.omitGroups.Store(false)
	m.allowed.Store(true)
	testutil.NoError(t, db.SetSelfRegistrationEnabled(ctx, true))
	p.AllowSignup = true
	p, err = s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ExpectedVersion: version})
	testutil.NoError(t, err)
	consoleResult, err := s.CompleteConsole(ctx, p.ID, "unlinked", "test-nonce", verifier, "http://localhost:8081/auth/oidc/test/callback", p.ConfigVersion, store.OIDCResolve{Purpose: "login"})
	testutil.Requiref(t, err == nil && consoleResult.Created && consoleResult.UserID != user.ID, "signup merged identities: %+v %v", consoleResult, err)
}

func TestProviderVersionFencesInFlightExchange(t *testing.T) {
	m := newMockIDP(t)
	s, _, p, _ := providerFixture(t, m)
	ctx := context.Background()
	entered, proceed := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(proceed) })
	defer unblock()
	m.beforeToken = func() { close(entered); <-proceed }
	result := make(chan error, 1)
	go func() {
		_, err := s.CompleteOAuth(ctx, p.ID, "linked", "test-nonce", strings.Repeat("v", 43), "http://localhost:8080/oidc/test/callback", p.ConfigVersion)
		result <- err
	}()
	testutil.Receive(t, entered, 5*time.Second, "token request did not arrive")
	p.DisplayName = "Changed while exchanging"
	_, err := s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ExpectedVersion: p.ConfigVersion})
	testutil.NoError(t, err)
	unblock()
	err = testutil.Receive(t, result, 5*time.Second, "exchange did not complete")
	testutil.Require(t, err != nil, "stale provider configuration was accepted")
}

func TestClaimPathsAndAdmission(t *testing.T) {
	claims := map[string]any{
		"realm":   map[string]any{"groups": []any{"Team", 7, "others"}},
		"profile": map[string]any{"preferred": "Alice", "verified": true},
	}
	if got := stringClaim(claims, "profile.preferred"); got != "Alice" || !boolClaim(claims, "profile.verified") {
		t.Fatal("nested claim path was not resolved")
	}
	groups := claimStrings(claim(claims, "realm.groups"))
	groupOnly := store.OIDCProvider{AllowedGroups: []string{"Team"}}
	emailOnly := store.OIDCProvider{AllowedEmails: []string{"Admin@Example.test"}}
	both := store.OIDCProvider{AllowedGroups: groupOnly.AllowedGroups, AllowedEmails: emailOnly.AllowedEmails}
	testutil.Require(t, allowedIdentity(groupOnly, "", groups), "exact group not admitted")
	testutil.Require(t, !allowedIdentity(groupOnly, "", []string{"team"}), "group must be case-sensitive")
	testutil.Require(t, allowedIdentity(emailOnly, "admin@example.test", nil), "verified email comparison must ignore case")
	testutil.Require(t, !allowedIdentity(emailOnly, "", nil), "identity without verified email admitted")
	if !allowedIdentity(both, "admin@example.test", groups) || allowedIdentity(both, "admin@example.test", nil) || allowedIdentity(both, "other@example.test", groups) {
		t.Fatal("both configured filters must match")
	}
	testutil.Require(t, allowedIdentity(store.OIDCProvider{}, "", nil), "empty admission rules must allow verified identities")
}

func TestConsoleLoginUsesIDTokenAuthTime(t *testing.T) {
	m := newMockIDP(t)
	s, db, p, user := providerFixture(t, m)
	testutil.NoError(t, db.SetConsoleAuthMode("builtin"))
	now := time.Now().UTC().Truncate(time.Second)
	for _, tc := range []struct {
		name     string
		authTime int64
		want     time.Time
		wantErr  error
	}{
		{"missing", -1, time.Time{}, store.ErrReauthRequired},
		{"future", now.Add(2 * time.Minute).Unix(), time.Time{}, store.ErrReauthRequired},
		{"stale", now.Add(-time.Hour).Unix(), now.Add(-time.Hour), store.ErrReauthRequired},
		{"recent", now.Add(-5 * time.Minute).Unix(), now.Add(-5 * time.Minute), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.authTime.Store(tc.authTime)
			req := store.OIDCResolve{Purpose: "login", NewSessionHash: tc.name, SessionTTL: time.Hour}
			_, err := s.CompleteConsole(t.Context(), p.ID, "linked", "test-nonce", strings.Repeat("v", 43),
				"http://localhost:8081/auth/oidc/test/callback", p.ConfigVersion, req)
			testutil.NoError(t, err)
			verified, err := db.ReadConsoleSession(t.Context(), tc.name, time.Minute)
			if err != nil || !verified.Session.ReauthenticatedAt.Equal(tc.want) {
				t.Fatalf("session auth time = %v, want %v (%v)", verified.Session.ReauthenticatedAt, tc.want, err)
			}
			actor := store.Actor{UserID: user.ID, SessionHash: tc.name, SessionEpoch: user.SessionEpoch, RequireReauth: true}
			if err := db.CheckActor(t.Context(), actor); !errors.Is(err, tc.wantErr) {
				t.Fatalf("actor check = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestReauthRequiresFreshAuthTime(t *testing.T) {
	m := newMockIDP(t)
	s, db, p, user := providerFixture(t, m)
	ctx := context.Background()
	testutil.NoError(t, db.SetConsoleAuthMode("builtin"))
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, "session", user.ID, "oidc", user.SessionEpoch, time.Hour))
	startURL, _, err := s.StartConsole(ctx, p.ID, "state", "test-nonce", strings.Repeat("v", 43), "http://localhost:8081/auth/oidc/test/callback", "reauth", false)
	testutil.NoError(t, err)
	parsed, err := url.Parse(startURL)
	if err != nil || parsed.Query().Get("prompt") != "login" || parsed.Query().Get("max_age") != "0" || parsed.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("reauth did not request fresh authentication and PKCE: %q", startURL)
	}
	request := store.OIDCResolve{Purpose: "reauth", UserID: user.ID, SessionHash: "session", RefreshReauth: true, SessionEpoch: user.SessionEpoch, AuthStartedAt: time.Now()}
	complete := func() error {
		_, err := s.CompleteConsole(ctx, p.ID, "linked", "test-nonce", strings.Repeat("v", 43), "http://localhost:8081/auth/oidc/test/callback", p.ConfigVersion, request)
		return err
	}
	if err := complete(); err != nil {
		t.Fatalf("fresh auth_time: %v", err)
	}
	m.authTime.Store(time.Now().Add(-5 * time.Minute).Unix())
	if err := complete(); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("stale auth_time = %v, want store.ErrInvalid", err)
	}
	request.AuthStartedAt = time.Now().Add(-8 * time.Minute)
	if err := complete(); err != nil {
		t.Fatalf("authentication within a long flow: %v", err)
	}
	verified, err := db.ReadConsoleSession(ctx, "session", time.Minute)
	if err != nil || !verified.Session.ReauthenticatedAt.Equal(time.Unix(m.authTime.Load(), 0)) {
		t.Fatalf("long flow changed auth time: %v (%v)", verified.Session.ReauthenticatedAt, err)
	}
	// ID tokens encode auth_time in seconds; choose an integral start so the
	// exact boundary can be exercised independently of the wall clock.
	authTime := time.Now().Add(-2 * time.Minute).Truncate(time.Second)
	m.authTime.Store(authTime.Unix())
	request.AuthStartedAt = authTime.Add(time.Minute)
	if err := complete(); err != nil {
		t.Fatalf("auth_time at allowed flow-start skew: %v", err)
	}
	request.AuthStartedAt = authTime.Add(time.Minute + time.Second)
	if err := complete(); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("auth_time before allowed flow-start skew = %v, want store.ErrInvalid", err)
	}
	request.AuthStartedAt = time.Now()
	m.authTime.Store(-1)
	if err := complete(); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("missing auth_time = %v, want store.ErrInvalid", err)
	}
	m.authTime.Store(time.Now().Add(45 * time.Second).Unix())
	if err := complete(); err != nil {
		t.Fatalf("auth_time within allowed future skew: %v", err)
	}
	verified, err = db.ReadConsoleSession(ctx, "session", time.Minute)
	if err != nil || verified.Session.ReauthenticatedAt.IsZero() || verified.Session.ReauthenticatedAt.After(time.Now()) {
		t.Fatalf("future auth time was not clamped: %v (%v)", verified.Session.ReauthenticatedAt, err)
	}
	m.authTime.Store(time.Now().Add(75 * time.Second).Unix())
	if err := complete(); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("future auth_time = %v, want store.ErrInvalid", err)
	}
	request.AuthStartedAt = time.Time{}
	if err := complete(); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("missing flow start = %v, want store.ErrInvalid", err)
	}
}

func TestSecretSourcesAndIssuerOrigin(t *testing.T) {
	m := newMockIDP(t)
	s, db, p, _ := providerFixture(t, m)
	ctx := context.Background()
	testutil.Require(t, strings.HasPrefix(p.ClientSecretEncrypted, "enc:v1:"+s.ring.PrimaryKID()+":"), "secret was not encrypted")
	plain, kid, err := s.ring.Open("oidc-provider", "oidc_providers:"+p.ID, "client_secret", p.ClientSecretEncrypted)
	testutil.Require(t, err == nil && kid == s.ring.PrimaryKID() && string(plain) == "known-secret", "secretbox domain or AAD mismatch")
	if _, _, err := s.ring.Open("oidc-provider", "oidc_providers:another", "client_secret", p.ClientSecretEncrypted); err == nil {
		t.Fatal("ciphertext was not bound to provider")
	}
	changed := p
	changed.Issuer = "http://127.0.0.1:1"
	if _, err := s.SaveProvider(ctx, SaveProviderRequest{Provider: changed, ExpectedVersion: p.ConfigVersion}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("changed origin save = %v", err)
	}
	if err := s.TestProvider(ctx, SaveProviderRequest{Provider: changed, ExpectedVersion: p.ConfigVersion}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("changed origin test = %v", err)
	}
	unchanged, _ := db.OIDCProvider(ctx, p.ID)
	testutil.Require(t, unchanged.Issuer == p.Issuer && unchanged.ClientSecretEncrypted == p.ClientSecretEncrypted, "failed changes mutated provider")
	noKey := NewService(db, nil, true, ProtectedEndpoints{})
	other := p
	other.ID = "environment"
	other.ClientSecretEncrypted = ""
	other.ClientSecretEnv = "DATABASE_PASSWORD"
	if _, err := noKey.SaveProvider(ctx, SaveProviderRequest{Provider: other}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("unrestricted env = %v", err)
	}
	other.ClientSecretEnv = "REMOTE_MCP_OIDC_SECRET_TEST"
	t.Setenv(other.ClientSecretEnv, "known-secret")
	saved, err := noKey.SaveProvider(ctx, SaveProviderRequest{Provider: other})
	testutil.Requiref(t, err == nil && saved.ClientSecretEnv == other.ClientSecretEnv, "whitelisted env unavailable: %v", err)
	if _, err := noKey.SaveProvider(ctx, SaveProviderRequest{
		Provider:     store.OIDCProvider{ID: "nokey", DisplayName: "No key", Issuer: m.server.URL, ClientID: "client"},
		ClientSecret: "known-secret",
	}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("save without a keyring = %v", err)
	}
	if err := noKey.TestProvider(ctx, SaveProviderRequest{Provider: saved, ExpectedVersion: saved.ConfigVersion}); err != nil {
		t.Fatalf("test environment secret without a keyring: %v", err)
	}
	saved.Issuer = "http://127.0.0.1:1"
	update := SaveProviderRequest{Provider: saved, ExpectedVersion: saved.ConfigVersion}
	if _, err := noKey.SaveProvider(ctx, update); err != store.ErrInvalid {
		t.Fatalf("implicit env reuse across issuer origins = %v", err)
	}
	update.ConfirmSecretEnvReuse = true
	if _, err := noKey.SaveProvider(ctx, update); err != nil {
		t.Fatalf("explicit env reuse across issuer origins: %v", err)
	}
}

func TestConnectionTestChecksActorAndSyntaxBeforeCharging(t *testing.T) {
	ctx := t.Context()
	m := newMockIDP(t)
	s, db, p, admin := providerFixture(t, m)
	member, err := db.CreateUser(ctx, store.User{DisplayName: "Member", ProxyUsername: "member"})
	testutil.NoError(t, err)
	adminActor := store.Actor{UserID: admin.ID, ProxyUsername: admin.ProxyUsername, SessionEpoch: admin.SessionEpoch}
	memberActor := store.Actor{UserID: member.ID, ProxyUsername: member.ProxyUsername,
		SessionEpoch: member.SessionEpoch, ProxyReauthConfirmed: true}
	req := SaveProviderRequest{Provider: p, ExpectedVersion: p.ConfigVersion + 1, Actor: &memberActor}
	if err := s.TestProvider(ctx, req); err != store.ErrForbidden {
		t.Fatalf("member testing a stale version = %v", err)
	}
	req.Actor = &adminActor
	req.Provider.DisplayName = ""
	if err := s.TestProvider(ctx, req); err != store.ErrReauthRequired {
		t.Fatalf("unconfirmed admin testing invalid syntax = %v", err)
	}
	adminActor.ProxyReauthConfirmed = true
	for i := range 6 {
		if err := s.TestProvider(ctx, req); err != store.ErrInvalid {
			t.Fatalf("invalid syntax attempt %d = %v", i, err)
		}
	}
	req.Provider = p
	for i := range 5 {
		if err := s.TestProvider(ctx, req); err != store.ErrConflict {
			t.Fatalf("stale version attempt %d = %v", i, err)
		}
	}
	assertRateLimit(t, s.TestProvider(ctx, req), 12*time.Second)
	adminActor.ProxyReauthConfirmed = false
	if err := s.TestProvider(ctx, req); err != store.ErrReauthRequired {
		t.Fatalf("unconfirmed admin after rate limit = %v", err)
	}
}

func TestConnectionTestGlobalRateLimit(t *testing.T) {
	s := NewService(storetest.Open(t), nil, true, ProtectedEndpoints{})
	req := SaveProviderRequest{Provider: store.OIDCProvider{
		DisplayName: "Draft", Issuer: "https://issuer.example.test", ClientID: "client",
		ClientSecretEnv: "REMOTE_MCP_OIDC_SECRET_MISSING",
	}}
	t.Setenv(req.Provider.ClientSecretEnv, "")
	for i := range 30 {
		req.Provider.ID = fmt.Sprintf("draft-%d", i)
		if err := s.TestProvider(t.Context(), req); err != ErrUnavailable {
			t.Fatalf("draft %d with a missing environment secret = %v", i, err)
		}
	}
	req.Provider.ID = "another"
	assertRateLimit(t, s.TestProvider(t.Context(), req), 2*time.Second)
}

func assertRateLimit(t *testing.T, err error, maxWait time.Duration) {
	t.Helper()
	var limited *RateLimitError
	testutil.Requiref(t, errors.Is(err, ErrRateLimited) && errors.As(err, &limited), "connection test = %v, want *RateLimitError", err)
	if limited.RetryAfter <= 0 || limited.RetryAfter > maxWait || limited.RetryAfterSeconds() < 1 {
		t.Fatalf("retry duration = %s (%d seconds), max %s", limited.RetryAfter, limited.RetryAfterSeconds(), maxWait)
	}
}

func TestSafeStoreErrorStripsDriverDetails(t *testing.T) {
	for _, sentinel := range []error{
		store.ErrInvalid, store.ErrConflict, store.ErrNotFound,
		store.ErrForbidden, store.ErrReauthRequired, store.ErrLimit,
	} {
		if got := safeStoreError(fmt.Errorf("driver detail: %w", sentinel)); got != sentinel {
			t.Fatalf("wrapped %v became %v", sentinel, got)
		}
	}
	if got := safeStoreError(errors.New("driver connection detail")); got != ErrUnavailable {
		t.Fatalf("unclassified store error = %v", got)
	}
}

func TestProviderWriteInvalidatesDiscovery(t *testing.T) {
	ctx := t.Context()
	m := newMockIDP(t)
	s, _, bound, _ := providerFixture(t, m)
	p := bound
	p.ID = "unbound"
	p, err := s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ClientSecret: "known-secret"})
	testutil.NoError(t, err)
	start := func(version int64) {
		t.Helper()
		_, got, err := s.StartOAuth(ctx, p.ID, "state", "test-nonce", strings.Repeat("v", 43), "http://localhost/oidc/callback")
		if err != nil || got != version || s.cache[p.ID].version != version {
			t.Fatalf("start: version=%d, cached=%d, err=%v", got, s.cache[p.ID].version, err)
		}
	}
	start(p.ConfigVersion)
	p.DisplayName = "Updated"
	p, err = s.SaveProvider(ctx, SaveProviderRequest{Provider: p, ExpectedVersion: p.ConfigVersion})
	testutil.NoError(t, err)
	if _, found := s.cache[p.ID]; found {
		t.Fatal("saved provider retains an old cached discovery")
	}
	start(p.ConfigVersion)
	if err := s.DeleteProvider(ctx, p.ID, func(current store.OIDCProvider) bool { return current.ConfigVersion == p.ConfigVersion+1 }, nil); err != store.ErrOIDCProviderChanged {
		t.Fatalf("delete with stale version = %v", err)
	}
	if _, found := s.cache[p.ID]; !found {
		t.Fatal("conflicting delete evicted discovery")
	}
	testutil.NoError(t, s.DeleteProvider(ctx, p.ID, func(current store.OIDCProvider) bool { return current.ConfigVersion == p.ConfigVersion }, nil))
	if _, found := s.cache[p.ID]; found {
		t.Fatal("deleted provider retains a cached discovery")
	}
}

func TestCachedDiscoveryRechecksAuthorizationEndpointAtStart(t *testing.T) {
	m := newMockIDP(t)
	s, _, p, _ := providerFixture(t, m)
	m.authorizationURL = "http://authorization.example.test/authorize"
	var lookupAvailable atomic.Bool
	lookupAvailable.Store(true)
	s.guard.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "authorization.example.test" || !lookupAvailable.Load() {
			return nil, errors.New("test DNS failure")
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	verifier := strings.Repeat("v", 43)
	redirect := "http://localhost/oidc/callback"
	start := func() error {
		_, _, err := s.StartOAuth(t.Context(), p.ID, "state", "test-nonce", verifier, redirect)
		return err
	}
	exchange := func() error {
		_, err := s.CompleteOAuth(t.Context(), p.ID, "linked", "test-nonce", verifier, redirect, p.ConfigVersion)
		return err
	}
	if err := start(); err != nil {
		t.Fatalf("initial start: %v", err)
	}
	lookupAvailable.Store(false)
	if err := start(); err != ErrUnavailable {
		t.Fatalf("start after authorization DNS failure = %v", err)
	}
	if err := exchange(); err != nil {
		t.Fatalf("exchange after authorization DNS failure: %v", err)
	}
	s.SetProtectedListeners([]string{m.server.Listener.Addr().String()})
	if err := exchange(); err != ErrUnavailable {
		t.Fatalf("exchange using newly protected listener = %v", err)
	}
}
