package apitest

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

func TestOIDCCallbackLimitThroughMiddleware(t *testing.T) {
	for _, mode := range []string{"builtin", "proxy_header"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Now()
			db, browser, _ := authFixture(t, mode, func(cfg *console.Config) {
				cfg.TrustedProxyCIDRs = []string{"10.50.0.0/16"}
				cfg.Now = func() time.Time { return now }
			})
			_, err := db.BootstrapAdmin(context.Background(), store.User{
				Username: "admin", DisplayName: "Admin", PasswordHash: "test-hash", ProxyUsername: "admin",
			})
			if err != nil {
				t.Fatal(err)
			}
			path := "/auth/oidc/example/callback"
			forwarded := func(ip string) func(*http.Request) {
				return func(r *http.Request) { r.Header.Set("X-Forwarded-For", ip) }
			}
			browser.header = "admin"
			if mode == "proxy_header" {
				browser.ip = "198.51.100.1"
				if w := browser.request(http.MethodGet, path, nil, forwarded("203.0.113.1")); w.Code != http.StatusForbidden {
					t.Fatalf("untrusted authentication proxy accepted: %d", w.Code)
				}
				browser.ip, browser.header = "10.50.1.1", "unknown"
				if w := browser.request(http.MethodGet, path, nil, forwarded("203.0.113.1")); w.Code != http.StatusForbidden {
					t.Fatalf("unknown proxy identity accepted: %d", w.Code)
				}
				browser.header = "admin"
			}
			if w := browser.request(http.MethodPost, path, url.Values{}, forwarded("203.0.113.1")); w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("callback accepted POST: %d", w.Code)
			}
			for i := 0; i < 30; i++ {
				if w := browser.request(http.MethodGet, path, nil, forwarded("203.0.113.1")); w.Code != http.StatusBadRequest {
					t.Fatalf("callback %d unexpectedly limited: %d", i, w.Code)
				}
			}
			w := browser.request(http.MethodGet, path, nil, forwarded("203.0.113.1"))
			if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "2" ||
				w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Fatalf("callback limit: %d %v", w.Code, w.Header())
			}
			if w := browser.request(http.MethodGet, path, nil, forwarded("203.0.113.2")); w.Code != http.StatusBadRequest {
				t.Fatalf("different forwarded client denied: %d", w.Code)
			}
		})
	}
}
