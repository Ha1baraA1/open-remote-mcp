//go:build linux && !android

package hub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
)

const testAdminToken = "test-admin-bearer"

type adminFixture struct {
	ready           atomic.Bool
	logs            bytes.Buffer
	calls           []string
	events          []eventstream.Event
	pingError       error
	ping            func(context.Context) error
	pingObserver    func(error)
	writeError      error
	invalidateError error
}

func (f *adminFixture) handler() http.Handler {
	return adminHandler(adminDeps{
		Ready: &f.ready, DB: f, Approvals: f, Jobs: f, PATClearer: f, Events: f, Token: testAdminToken,
		Log: slog.New(telemetry.NewTraceHandler(slog.NewJSONHandler(&f.logs, nil))), ObserveDBPing: f.pingObserver,
		Metrics: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "sample_metric 1\n")
		}),
	})
}

func (f *adminFixture) Ping(ctx context.Context) error {
	f.calls = append(f.calls, "ping")
	if f.ping != nil {
		return f.ping(ctx)
	}
	return f.pingError
}

func (f *adminFixture) SetPausedWithJobs(_ context.Context, paused bool, afterPause func()) ([]store.Job, error) {
	action := "resume"
	if paused {
		action = "pause"
	}
	f.calls = append(f.calls, action)
	if paused && f.writeError == nil {
		afterPause()
	}
	return nil, f.writeError
}

func (f *adminFixture) RevokeAllWithImpact(context.Context) (store.TokenRevocation, error) {
	f.calls = append(f.calls, "revoke-all")
	return store.TokenRevocation{}, f.writeError
}

func (f *adminFixture) InvalidateSnapshots(ctx context.Context, _ []store.Job) error {
	f.calls = append(f.calls, "invalidate")
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return f.invalidateError
}

func (f *adminFixture) CancelAll() { f.calls = append(f.calls, "cancel-all") }
func (f *adminFixture) Wake()      { f.calls = append(f.calls, "wake") }

func (f *adminFixture) CancelRevoked(store.TokenRevocation) {
	f.calls = append(f.calls, "cancel-revoked")
}

func (f *adminFixture) ClearPATSecrets(store.TokenRevocation) {
	f.calls = append(f.calls, "clear-pat-secrets")
}

func (f *adminFixture) PublishAll(e eventstream.Event) {
	f.calls = append(f.calls, "publish")
	f.events = append(f.events, e)
}

func TestAdminProbeReadiness(t *testing.T) {
	f := &adminFixture{}
	h := f.handler()
	check := func(path string, status int, body string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != status || w.Body.String() != body {
			t.Fatalf("GET %s returned %d %q, want %d %q", path, w.Code, w.Body.String(), status, body)
		}
	}
	check("/healthz", http.StatusOK, "ok\n")
	check("/readyz", http.StatusServiceUnavailable, "draining\n")
	check("/metrics", http.StatusOK, "sample_metric 1\n")
	if len(f.calls) != 0 {
		t.Fatalf("while draining, probes called the database %v", f.calls)
	}
	f.ready.Store(true)
	check("/readyz", http.StatusOK, "ready\n")
	f.pingError = errors.New("private database message")
	check("/readyz", http.StatusServiceUnavailable, "db_unavailable\n")
	check("/healthz", http.StatusOK, "ok\n")
	if !slices.Equal(f.calls, []string{"ping", "ping"}) {
		t.Fatalf("unexpected database calls %v", f.calls)
	}
}

func TestReadinessObservesDBTimeoutAfterProbeClientLeaves(t *testing.T) {
	_, metrics := openMetricsFixture(t)
	metrics.ready.Store(true)
	synctest.Test(t, func(t *testing.T) {
		f := &adminFixture{pingObserver: metrics.observeDBPing, ping: func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}}
		f.ready.Store(true)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		started := time.Now()
		w := httptest.NewRecorder()
		f.handler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodGet, "/readyz", nil))
		if w.Code != http.StatusServiceUnavailable || time.Since(started) != 2*time.Second {
			t.Errorf("readiness result = %d after %v, want application DB timeout", w.Code, time.Since(started))
		}
		assertMetricValue(t, metricFamilies(t, metrics), "remote_mcp_hub_ready", nil, 0)
	})
}

func TestAdminRejectsInvalidRequestsWithoutSideEffects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		method  string
		path    string
		headers http.Header
		body    string
		chunked bool
		status  int
		code    string
	}{
		{name: "removed devices", method: "GET", path: "/admin/devices", status: 404, code: "not_found"},
		{name: "removed clients", method: "GET", path: "/admin/clients", status: 404, code: "not_found"},
		{name: "empty Origin", headers: http.Header{"Origin": {""}}, status: 403, code: "forbidden_browser_request"},
		{name: "Origin", headers: http.Header{"Origin": {"https://example.test"}}, status: 403, code: "forbidden_browser_request"},
		{name: "same site", headers: http.Header{"Sec-Fetch-Site": {"same-site"}}, status: 403, code: "forbidden_browser_request"},
		{name: "same origin", headers: http.Header{"Sec-Fetch-Site": {"same-origin"}}, status: 403, code: "forbidden_browser_request"},
		{name: "cross site", headers: http.Header{"Sec-Fetch-Site": {"cross-site"}}, status: 403, code: "forbidden_browser_request"},
		{name: "multiple fetch sites", headers: http.Header{"Sec-Fetch-Site": {"", "none"}}, status: 403, code: "forbidden_browser_request"},
		{name: "missing bearer", headers: http.Header{"Authorization": {}}, status: 401, code: "unauthorized"},
		{name: "incorrect bearer", headers: http.Header{"Authorization": {"Bearer wrong"}}, status: 401, code: "unauthorized"},
		{name: "multiple bearers", headers: http.Header{"Authorization": {"Bearer " + testAdminToken, "Bearer wrong"}}, status: 401, code: "unauthorized"},
		{name: "GET mutation", method: "GET", status: 405, code: "method_not_allowed"},
		{name: "fixed length body", body: "{}", status: 400, code: "invalid_request"},
		{name: "chunked body", body: "{}", chunked: true, status: 400, code: "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &adminFixture{}
			method, path := tc.method, tc.path
			if method == "" {
				method = http.MethodPost
			}
			if path == "" {
				path = "/admin/pause"
			}
			req := httptest.NewRequest(method, path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+testAdminToken)
			for key, values := range tc.headers {
				req.Header[key] = values
			}
			if tc.chunked {
				req.ContentLength = -1
				req.TransferEncoding = []string{"chunked"}
			}
			w := httptest.NewRecorder()
			f.handler().ServeHTTP(w, req)
			assertAdminProblem(t, w, tc.status, tc.code)
			if len(f.calls) != 0 {
				t.Fatalf("rejected request caused side effects %v", f.calls)
			}
		})
	}
}

func assertAdminProblem(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var p console.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("invalid problem response %q: %v", w.Body.String(), err)
	}
	if w.Code != status || p.Status != status || p.Code != code || p.Type != "urn:rmcp:problem:"+code || p.Title == "" ||
		w.Header().Get("Content-Type") != console.ProblemContentType || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected problem response %d %v %s", w.Code, w.Header(), w.Body.String())
	}
}

func TestAdminCommitsBeforeInvalidationAndResync(t *testing.T) {
	for _, tc := range []struct {
		action, auditType, body string
		calls                   []string
	}{
		{"pause", "admin.pause", `{"ok":true,"paused":true,"warnings":["job_invalidation_deferred"]}`,
			[]string{"pause", "cancel-all", "invalidate", "wake", "publish"}},
		{"resume", "admin.pause", `{"ok":true,"paused":false}`, []string{"resume", "publish"}},
		{"revoke-all", "admin.revoke_all", `{"ok":true,"status":"revoked","warnings":["job_invalidation_deferred"]}`,
			[]string{"revoke-all", "clear-pat-secrets", "cancel-revoked", "invalidate", "wake", "publish"}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			const secretError = "private-database-reason"
			f := &adminFixture{invalidateError: errors.New(secretError)}
			provider := sdktrace.NewTracerProvider()
			defer provider.Shutdown(t.Context())
			tracer := telemetry.NewWithProvider(provider)
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/admin/"+tc.action, nil)
			req.Header.Set("Authorization", "Bearer "+testAdminToken)
			tracer.ContextHandler(f.handler()).ServeHTTP(w, req)
			if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != tc.body || !slices.Equal(f.calls, tc.calls) {
				t.Fatalf("admin %s returned %d %s and called %v", tc.action, w.Code, w.Body.String(), f.calls)
			}
			if len(f.events) != 1 || f.events[0].Name != "resync" || string(f.events[0].Data) != "{}" {
				t.Fatalf("missing resync event %v", f.events)
			}
			if strings.Contains(f.logs.String(), secretError) || strings.Contains(f.logs.String(), testAdminToken) {
				t.Fatal("admin audit exposed a private value")
			}
			var outcomes []string
			for line := range strings.Lines(f.logs.String()) {
				var fields struct {
					Event    string `json:"event"`
					Type     string `json:"audit_type"`
					UserID   string `json:"user_id"`
					AuthType string `json:"auth_type"`
					Outcome  string `json:"outcome"`
					TraceID  string `json:"trace_id"`
					SpanID   string `json:"span_id"`
				}
				testutil.NoError(t, json.Unmarshal([]byte(line), &fields))
				if fields.Event != "audit" || fields.Type != tc.auditType ||
					fields.UserID != "admin_token" || fields.AuthType != "admin_token" ||
					fields.TraceID == "" || fields.SpanID == "" {
					t.Fatalf("invalid admin audit %s", line)
				}
				outcomes = append(outcomes, fields.Outcome)
			}
			wantOutcomes := []string{"ok"}
			if tc.action != "resume" {
				wantOutcomes = []string{"error", "ok"}
			}
			testutil.Requiref(t, slices.Equal(outcomes, wantOutcomes), "unexpected admin audit outcomes %v", outcomes)
		})
	}
}

func TestAdminStoreFailureSkipsSideEffects(t *testing.T) {
	f := &adminFixture{writeError: errors.New("private-database-reason")}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/admin/pause", nil)
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	f.handler().ServeHTTP(w, req)
	assertAdminProblem(t, w, http.StatusServiceUnavailable, "store_unavailable")
	if !slices.Equal(f.calls, []string{"pause"}) || strings.Contains(f.logs.String(), f.writeError.Error()) {
		t.Fatalf("failed write caused side effects or logged a private value: %v %s", f.calls, f.logs.String())
	}
}
