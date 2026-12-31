package console

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type authQueryCounterKey struct{}

type authQueryTracer struct{ total atomic.Int64 }

func (c *authQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.total.Add(1)
	if count, ok := ctx.Value(authQueryCounterKey{}).(*atomic.Int64); ok {
		count.Add(1)
	}
	return ctx
}

func (*authQueryTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestSteadyConsoleAuthQueryBudgetPostgres(t *testing.T) {
	pg, err := pgx.ParseConfig(storetest.PostgresDSN(t))
	if err != nil {
		t.Fatal(store.SanitizeDBError("parse test PostgreSQL configuration", err))
	}
	tracer := new(authQueryTracer)
	pg.Tracer = tracer
	dsn := stdlib.RegisterConnConfig(pg)
	t.Cleanup(func() { stdlib.UnregisterConnConfig(dsn) })
	db, err := store.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(store.SanitizeDBError("open test Console store", err))
	}
	t.Cleanup(func() { _ = db.Close() })

	user, err := db.BootstrapAdmin(t.Context(), store.User{
		Username: "alice", ProxyUsername: "alice", DisplayName: "Alice", PasswordHash: "test-hash",
	})
	if err != nil {
		t.Fatal(store.SanitizeDBError("bootstrap test Console user", err))
	}
	for _, mode := range []string{"builtin", config.ConsoleAuthModeProxyHeader} {
		t.Run(mode, func(t *testing.T) {
			if err := db.SetConsoleAuthMode(mode); err != nil {
				t.Fatal(err)
			}
			const origin = "https://console.example.test"
			s := &Server{
				db: db, cfg: Config{Origin: origin}, authMode: mode, proxyHeader: config.DefaultConsoleHeader,
				sessionKey: bytes.Repeat([]byte{1}, 32), sessionTTL: time.Hour, sessionIdle: time.Hour,
			}

			var cookies []*http.Cookie
			method := mode
			if mode == "builtin" {
				method = "password"
				w := httptest.NewRecorder()
				r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/auth/login/password", nil)
				if err := s.issueSession(w, r, user.ID, method, user.SessionEpoch); err != nil {
					t.Fatal(store.SanitizeDBError("issue test Console session", err))
				}
				cookies = w.Result().Cookies()
			}
			request := func(ctx context.Context, path string) *http.Request {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, origin+path, nil)
				r.RemoteAddr = "127.0.0.1:12345"
				if mode == config.ConsoleAuthModeProxyHeader {
					r.Header.Set(s.proxyHeader, user.ProxyUsername)
				}
				for _, cookie := range cookies {
					r.AddCookie(cookie)
				}
				return r
			}

			// Count the SQL from protect, excluding the endpoint's own reads.
			handler := s.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				info, _ := r.Context().Value(requestKey{}).(requestInfo)
				if info.userID != user.ID || info.user != user.DisplayName || info.role != "admin" || !info.hasPassword || info.authMethod != method {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			warm := httptest.NewRecorder()
			handler.ServeHTTP(warm, request(t.Context(), "/api/devices"))
			if warm.Code != http.StatusNoContent {
				t.Fatalf("warm authentication returned %d, want %d", warm.Code, http.StatusNoContent)
			}
			for _, path := range []string{"/api/devices", "/assets/app-12345678.js", "/api/policies"} {
				t.Run(path, func(t *testing.T) {
					var requestQueries atomic.Int64
					ctx := context.WithValue(t.Context(), authQueryCounterKey{}, &requestQueries)
					w := httptest.NewRecorder()
					before := tracer.total.Load()
					handler.ServeHTTP(w, request(ctx, path))
					if w.Code != http.StatusNoContent {
						t.Fatalf("authenticated request returned %d, want %d", w.Code, http.StatusNoContent)
					}
					if total, marked := tracer.total.Load()-before, requestQueries.Load(); total != 1 || marked != 1 {
						t.Fatalf("authentication executed %d SQL queries (%d with request context), want 1", total, marked)
					}
				})
			}
		})
	}
}
