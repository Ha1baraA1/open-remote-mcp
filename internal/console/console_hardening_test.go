package console

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestAccountUpstreamStoreFailureIsUnconfirmed(t *testing.T) {
	db, _, user := adminOIDCUsers(t)
	s := &Server{db: db, authMode: config.ConsoleAuthModeProxyHeader, cfg: Config{Origin: "https://console.example.test"},
		log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	mux := accountAdminMux(s)
	ctx := context.WithValue(t.Context(), requestKey{}, requestInfo{
		userID: user.ID, role: "user", userSessionEpoch: user.SessionEpoch, proxyUsername: user.ProxyUsername,
	})
	testutil.NoError(t, db.Close())
	for _, method := range []string{http.MethodGet, http.MethodPatch} {
		r := httptest.NewRequestWithContext(ctx, method, "/api/account/approval-upstreams", nil)
		if method == http.MethodPatch {
			r.Body = io.NopCloser(strings.NewReader(`{"expectedRevision":"rev","activeId":""}`))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", s.cfg.Origin)
			r.Header.Set(reauthConfirmHeader, "1")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		requireGuardProblem(t, w, http.StatusServiceUnavailable, "action_unconfirmed")
	}
}

func TestResetValidationDistinguishesInvalidFromStoreFailure(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		t.Run(fmt.Sprintf("store_unavailable=%t", unavailable), func(t *testing.T) {
			db := storetest.Open(t)
			s := &Server{db: db, cfg: Config{Origin: "https://console.example.test"}, sessionKey: bytes.Repeat([]byte{1}, 32)}
			csrfWriter := httptest.NewRecorder()
			csrf, err := s.issueCSRF(csrfWriter)
			testutil.NoError(t, err)
			if unavailable {
				testutil.NoError(t, db.Close())
			}
			for _, tc := range []struct {
				name, method, path string
				useCookie          bool
				clearsInvalid      bool
			}{
				{"link", http.MethodGet, "/auth/reset-password?token=missing", false, false},
				{"cookie", http.MethodGet, "/auth/reset-password", true, true},
				{"submit", http.MethodPost, "/auth/reset-password", true, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					form := url.Values{"password": {"some long password"}, "csrf_token": {csrf}}
					r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(form.Encode()))
					if tc.method == http.MethodPost {
						r.Header.Set("Origin", s.cfg.Origin)
						r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						for _, cookie := range csrfWriter.Result().Cookies() {
							r.AddCookie(cookie)
						}
					}
					if tc.useCookie {
						r.AddCookie(&http.Cookie{Name: s.resetCookieName(), Value: "missing"})
					}
					w := httptest.NewRecorder()
					if tc.method == http.MethodPost {
						s.resetPassword(w, r)
					} else {
						s.resetPage(w, r)
					}
					want := http.StatusBadRequest
					if unavailable {
						want = http.StatusServiceUnavailable
					}
					if w.Code != want {
						t.Fatalf("status = %d, want %d: %s", w.Code, want, w.Body.String())
					}
					cleared := false
					for _, cookie := range w.Result().Cookies() {
						cleared = cleared || cookie.Name == s.resetCookieName() && cookie.MaxAge < 0
					}
					if cleared != (tc.clearsInvalid && !unavailable) {
						t.Fatalf("cleared reset cookie = %t, headers: %v", cleared, w.Header())
					}
				})
			}
		})
	}
}

func TestEmptyUsernamePasswordLimitsArePerAccount(t *testing.T) {
	now := time.Now()
	s := &Server{
		cfg: Config{Now: func() time.Time { return now }},
		passwordLimit: authlimit.New(
			authlimit.Dimension{Name: "global", Limit: 60, Burst: 30},
			authlimit.Dimension{Name: "ip", Limit: 5},
			authlimit.Dimension{Name: "account", Limit: 5, MaxKeyLen: 64, FoldASCII: true},
		),
	}
	call := func(userID string, ip int) authlimit.Decision {
		r := httptest.NewRequest(http.MethodPut, "/api/account/password", nil)
		r.RemoteAddr = fmt.Sprintf("192.0.2.%d:12345", ip)
		return s.passwordAllowed(r, passwordLimitIdentity("", userID))
	}
	for i := 1; i <= 5; i++ {
		if got := call("usr_first", i); !got.Allowed {
			t.Fatalf("first account attempt %d: %+v", i, got)
		}
	}
	if got := call("usr_first", 6); got.Allowed || got.Dimension != "account" || got.RetryAfter != 12*time.Second {
		t.Fatalf("first account exceeded quota: %+v", got)
	}
	if got := call("usr_second", 7); !got.Allowed {
		t.Fatalf("other account shared quota: %+v", got)
	}
	if passwordLimitIdentity("", "usr_first") == passwordLimitIdentity("usr_first", "other") {
		t.Fatal("user ID fallback collides with a valid local username")
	}
	first := strings.ToLower(passwordLimitIdentity("", "usr_AbC"))
	second := strings.ToLower(passwordLimitIdentity("", "usr_aBc"))
	if first == second || len(first) > 64 || len(second) > 64 {
		t.Fatalf("case-sensitive IDs need distinct bounded buckets: %q %q", first, second)
	}
}
