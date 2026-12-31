package oauth

import (
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func postOIDCFrom(f *loginFixture, remote, forwarded string) *httptest.ResponseRecorder {
	values := url.Values{"flow_id": {f.flow.ID}, "csrf_token": {f.csrf}}
	r := formRequest(f.server.cfg.BaseURL+"/oauth/login/oidc/first", values)
	r.RemoteAddr = remote
	r.Header.Set("Origin", f.server.cfg.BaseURL)
	r.Header.Set("X-Forwarded-For", forwarded)
	r.AddCookie(f.cookie)
	return serveOAuth(f.server, r)
}

func TestOIDCStartRateLimitAndProxyPolicy(t *testing.T) {
	t.Run("untrusted peer and global allowance", func(t *testing.T) {
		s, _, upstream := oidcTestServer(t)
		s.limits.oidcLogin = newIPLimiter(2, 1, 8)
		if w := postOIDCFrom(newLoginFixture(t, s), "198.51.100.1:1234", "203.0.113.1"); w.Code != http.StatusSeeOther {
			t.Fatalf("valid OIDC start: %d %s", w.Code, w.Body.String())
		}
		w := postOIDCFrom(newLoginFixture(t, s), "198.51.100.1:1234", "203.0.113.2")
		assertOAuthError(t, w, http.StatusTooManyRequests, "temporarily_unavailable")
		if w := postOIDCFrom(newLoginFixture(t, s), "198.51.100.2:1234", ""); w.Code != http.StatusSeeOther {
			t.Fatalf("different address rejected: %d %s", w.Code, w.Body.String())
		}
		assertOAuthError(t, postOIDCFrom(newLoginFixture(t, s), "198.51.100.3:1234", ""), http.StatusTooManyRequests, "temporarily_unavailable")
		if upstream.starts != 2 {
			t.Fatalf("rate-limited requests reached the provider: %d starts", upstream.starts)
		}
	})
	t.Run("trusted proxy", func(t *testing.T) {
		s, _, upstream := oidcTestServer(t)
		var err error
		s.proxies, err = authlimit.NewTrustedProxyResolver([]string{"::ffff:192.0.2.0/120"})
		testutil.NoError(t, err)
		s.limits.oidcLogin = newIPLimiter(8, 1, 8)
		for _, forwarded := range []string{"203.0.113.1, 192.0.2.2", "203.0.113.2, 192.0.2.2"} {
			if w := postOIDCFrom(newLoginFixture(t, s), "192.0.2.1:1234", forwarded); w.Code != http.StatusSeeOther {
				t.Fatalf("trusted forwarded client rejected: %d %s", w.Code, w.Body.String())
			}
		}
		assertOAuthError(t, postOIDCFrom(newLoginFixture(t, s), "192.0.2.1:1234", "203.0.113.1"), http.StatusTooManyRequests, "temporarily_unavailable")
		if upstream.starts != 2 {
			t.Fatalf("rate-limited requests reached the provider: %d starts", upstream.starts)
		}
	})
}

func TestOIDCStartRejectsReservedFifthPasswordAttempt(t *testing.T) {
	s, _, upstream := oidcTestServer(t)
	f := newLoginFixture(t, s)
	f.reservePasswordAttempts(t, 5)
	assertOAuthError(t, postOIDCFrom(f, "198.51.100.1:1234", ""), http.StatusForbidden, "access_denied")
	testutil.Require(t, upstream.starts == 0, "exhausted flow contacted the OIDC service")
}

func TestOAuthPublicRateLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// These malformed requests exercise routing and admission before the store.
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		s, err := New(t.Context(), testOAuthConfig(t), &store.Store{}, log)
		testutil.NoError(t, err)
		mux := http.NewServeMux()
		s.Routes(mux)
		for _, tc := range []struct {
			method, path, retry string
			allowance, admitted int
		}{
			{http.MethodGet, "/oauth/authorize?client_id=a&client_id=b", "1", 60, http.StatusBadRequest},
			{http.MethodPost, "/oauth/login/oidc/example", "2", 30, http.StatusForbidden},
			{http.MethodGet, "/oidc/example/callback", "2", 30, http.StatusBadRequest},
			{http.MethodPost, "/oauth/token", "1", 120, http.StatusBadRequest},
			{http.MethodPost, "/oauth/revoke", "1", 60, http.StatusBadRequest},
			{http.MethodPost, "/oauth/register", "3", 20, http.StatusUnsupportedMediaType},
		} {
			request := func(ip string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(tc.method, tc.path, nil)
				r.RemoteAddr = ip + ":1234"
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				return w
			}
			for i := 0; i < tc.allowance; i++ {
				if w := request("192.0.2.1"); w.Code != tc.admitted {
					t.Fatalf("%s request %d returned %d, want %d", tc.path, i+1, w.Code, tc.admitted)
				}
			}
			w := request("192.0.2.1")
			assertOAuthError(t, w, http.StatusTooManyRequests, "temporarily_unavailable")
			if got := w.Header().Get("Retry-After"); got != tc.retry {
				t.Fatalf("%s Retry-After=%q, want %q", tc.path, got, tc.retry)
			}
			if w := request("192.0.2.2"); w.Code != tc.admitted {
				t.Fatalf("%s separate client returned %d, want %d", tc.path, w.Code, tc.admitted)
			}
			if tc.path == "/oauth/register" {
				time.Sleep(1500 * time.Millisecond)
				w := request("192.0.2.1")
				assertOAuthError(t, w, http.StatusTooManyRequests, "temporarily_unavailable")
				if got := w.Header().Get("Retry-After"); got != "2" {
					t.Fatalf("Retry-After after refill=%q, want 2", got)
				}
			}
		}
	})
}

func TestPasswordLoginUsesInjectedLimiter(t *testing.T) {
	s := revocationTestServer(t, true)
	f := newLoginFixture(t, s)
	now := time.Now()
	for i := 0; i < 5; i++ {
		if !s.cfg.PasswordLimiter.Allow(func() time.Time { return now }, "192.0.2.2", "SUBJECT").Allowed {
			t.Fatalf("shared limiter rejected request %d", i+1)
		}
	}
	assertOAuthError(t, f.login(testPassword), http.StatusTooManyRequests, "temporarily_unavailable")
	testutil.Require(t, f.observedFlow(t).PasswordAttempts == 0, "shared limiter rejection consumed a flow attempt")
}

func TestDCRRateLimitCapsTotalAcrossAddresses(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	for _, tc := range []struct {
		perIP, global int
	}{
		{1, 60}, {20, 80}, {math.MaxInt, 4096},
	} {
		t.Run(fmt.Sprint(tc.perIP), func(t *testing.T) {
			limiter := newDCRLimiter(tc.perIP)
			for i := 0; i < tc.global; i++ {
				testutil.Requiref(t, limiter.Allow(func() time.Time { return now }, fmt.Sprint(i)).Allowed, "global allowance exhausted after %d clients", i)
			}
			testutil.Require(t, !limiter.Allow(func() time.Time { return now }, "one-more").Allowed, "global rate limit was bypassed by a different address")
		})
	}
}

func TestDCRRateLimitConcurrentGlobalAllowance(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := newDCRLimiter(1)
	var wg sync.WaitGroup
	results := make(chan bool, 100)
	for i := 0; i < cap(results); i++ {
		wg.Go(func() {
			results <- limiter.Allow(func() time.Time { return now }, fmt.Sprint(i)).Allowed
		})
	}
	wg.Wait()
	close(results)
	allowed := 0
	for ok := range results {
		if ok {
			allowed++
		}
	}
	testutil.Requiref(t, allowed == 60, "allowed %d requests concurrently, want 60", allowed)
}
