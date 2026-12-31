package console

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestApprovalSettings(t *testing.T) {
	db, admin, _ := adminOIDCUsers(t)
	s := &Server{
		cfg: Config{Origin: "https://console.example.test"}, db: db, authMode: config.ConsoleAuthModeProxyHeader,
		proxyHeader: "Remote-User", log: slog.New(slog.NewTextHandler(io.Discard, nil)), events: eventstream.NewBroker(eventstream.Hooks{}),
	}
	t.Cleanup(s.events.Close)
	mux := accountAdminMux(s)
	call := func(body string, want int) adminSettings {
		t.Helper()
		method := http.MethodPatch
		if body == "" {
			method = http.MethodGet
		}
		r := httptest.NewRequest(method, "/api/admin/settings", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.cfg.Origin)
		r.Header.Set("Remote-User", admin.ProxyUsername)
		r.Header.Set(reauthConfirmHeader, "1")
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfo{
			userID: admin.ID, role: "admin", userSessionEpoch: admin.SessionEpoch, proxyUsername: admin.ProxyUsername,
		}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), "approvalUpstream") {
			t.Fatal("personal upstream settings leaked through the administrator endpoint")
		}
		if w.Code != want {
			t.Fatalf("settings status = %d, want %d: %s", w.Code, want, w.Body.String())
		}
		var settings adminSettings
		if want == http.StatusOK {
			testutil.NoError(t, json.Unmarshal(w.Body.Bytes(), &settings))
		}
		return settings
	}
	before := call("", http.StatusOK)
	if before.ApprovalDefaultsRevision == "" ||
		before.ApprovalDefaults.SyncHumanTimeoutSeconds != 90 || before.ApprovalDefaults.AsyncHumanTimeoutSeconds != 1800 {
		t.Fatal("unexpected initial approval settings")
	}
	if before.ExecutionRetentionRevision == "" ||
		before.ExecutionRetention.RetentionDays != 7 || before.ExecutionRetention.MaxRetainedJobs != 500 {
		t.Fatalf("unexpected initial execution retention settings: %+v rev=%q", before.ExecutionRetention, before.ExecutionRetentionRevision)
	}

	const defaults = `{"approvalDefaults":{"syncHumanTimeoutSeconds":30,"asyncHumanTimeoutSeconds":600},"expectedRevision":%q}`
	saved := call(fmt.Sprintf(defaults, before.ApprovalDefaultsRevision), http.StatusOK)
	if saved.ApprovalDefaults.SyncHumanTimeoutSeconds != 30 || saved.ApprovalDefaults.AsyncHumanTimeoutSeconds != 600 ||
		saved.ApprovalDefaultsRevision == before.ApprovalDefaultsRevision {
		t.Fatal("approval defaults were not saved with a new revision")
	}
	call(fmt.Sprintf(defaults, before.ApprovalDefaultsRevision), http.StatusConflict)
	call(strings.Replace(fmt.Sprintf(defaults, saved.ApprovalDefaultsRevision), "30", "91", 1), http.StatusBadRequest)

	now := time.Now().UTC()
	for _, item := range []struct {
		id  string
		age time.Duration
	}{
		{"call_old_3d", 72 * time.Hour},
		{"call_recent_12h", 12 * time.Hour},
	} {
		created := now.Add(-item.age)
		testutil.NoError(t, db.InsertToolCall(context.Background(), store.ToolCall{
			ID: item.id, OwnerUserID: admin.ID, DeviceID: "dev1", ToolName: "read_file",
			TargetSummary: "README.md", AuthType: "pat", GrantID: "g1", ClientID: "cli",
			RequestID: "req_" + item.id, OutcomeSource: "policy", OutcomeReason: "ok",
			CreatedAt: created, ExpiresAt: created.Add(7 * 24 * time.Hour),
		}))
	}

	const retentionPatch = `{"executionRetention":{"retentionDays":2,"maxRetainedJobs":120},"expectedRevision":%q}`
	savedRet := call(fmt.Sprintf(retentionPatch, saved.ExecutionRetentionRevision), http.StatusOK)
	if savedRet.ExecutionRetention.RetentionDays != 2 || savedRet.ExecutionRetention.MaxRetainedJobs != 120 ||
		savedRet.ExecutionRetentionRevision == saved.ExecutionRetentionRevision {
		t.Fatalf("execution retention was not saved with a new revision: %+v", savedRet.ExecutionRetention)
	}
	if db.RetentionTTL() != 48*time.Hour || db.MaxRetainedJobs() != 120 {
		t.Fatalf("live store retention mismatch: ttl=%v maxJobs=%d", db.RetentionTTL(), db.MaxRetainedJobs())
	}
	page, err := db.ListExecutions(context.Background(), store.ExecutionFilter{
		Mode: store.ExecutionSync, OwnerUserID: admin.ID, Limit: 10,
	})
	testutil.NoError(t, err)
	if len(page.Records) != 1 || page.Records[0].ID != "call_recent_12h" {
		t.Fatalf("expected 3-day-old sync call to be pruned immediately after shortening retentionDays to 2, got %+v", page.Records)
	}

	call(fmt.Sprintf(retentionPatch, saved.ExecutionRetentionRevision), http.StatusConflict)
	call(`{"executionRetention":{"retentionDays":2,"maxRetainedJobs":120}}`, http.StatusBadRequest)
	call(fmt.Sprintf(`{"executionRetention":{"retentionDays":0,"maxRetainedJobs":120},"expectedRevision":%q}`, savedRet.ExecutionRetentionRevision), http.StatusBadRequest)
	call(fmt.Sprintf(`{"executionRetention":{"retentionDays":366,"maxRetainedJobs":120},"expectedRevision":%q}`, savedRet.ExecutionRetentionRevision), http.StatusBadRequest)
	call(fmt.Sprintf(`{"executionRetention":{"retentionDays":2,"maxRetainedJobs":5001},"expectedRevision":%q}`, savedRet.ExecutionRetentionRevision), http.StatusBadRequest)
	call(`{"approvalUpstream":null,"expectedRevision":"unconfigured"}`, http.StatusBadRequest)
	call(`{"approvalUpstream":{"protocol":"openai_responses","baseUrl":"https://gateway.example.test/ai","model":"review"},"expectedRevision":"unconfigured"}`, http.StatusBadRequest)
	call(`{"approvalUpstreamRevision":"unconfigured","agentReleaseUrl":""}`, http.StatusBadRequest)
}

func TestAdminRegistrationSettingsRequireFreshAuthentication(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "admin", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, "session-hash", admin.ID, "password", admin.SessionEpoch, time.Hour))
	now := time.Now()
	s := &Server{db: db, authMode: config.ConsoleAuthModeBuiltin, log: slog.New(slog.NewTextHandler(io.Discard, nil)), cfg: Config{Origin: "https://console.example.test", Now: func() time.Time { return now }}}
	mux := accountAdminMux(s)
	patch := func(body string, authenticatedAt time.Time) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPatch, "/api/admin/settings", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", s.cfg.Origin)
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfo{userID: admin.ID, role: "admin", sessionHash: "session-hash", userSessionEpoch: admin.SessionEpoch, hasPassword: true, reauthenticatedAt: authenticatedAt}))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	const body = `{"allowSelfRegistration":true}`
	if w := patch(body, now.Add(-11*time.Minute)); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"hasPassword":true`) {
		t.Fatalf("stale reauthentication: %d %s", w.Code, w.Body.String())
	}
	if enabled, err := db.SelfRegistrationEnabled(ctx); err != nil || enabled {
		t.Fatalf("stale request changed setting: %v %v", enabled, err)
	}
	if w := patch(body, now); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"allowSelfRegistration":true`) || !strings.Contains(w.Body.String(), `"agentReleaseUrl":""`) {
		t.Fatalf("fresh reauthentication: %d %s", w.Code, w.Body.String())
	}
	if enabled, err := db.SelfRegistrationEnabled(ctx); err != nil || !enabled {
		t.Fatalf("registration setting not saved: %v %v", enabled, err)
	}
	if w := patch(`{"allowSelfRegistration":false,"agentReleaseUrl":""}`, now); w.Code != http.StatusBadRequest {
		t.Fatalf("multiple changes: %d %s", w.Code, w.Body.String())
	}
	if enabled, err := db.SelfRegistrationEnabled(ctx); err != nil || !enabled {
		t.Fatalf("invalid request partially changed setting: %v %v", enabled, err)
	}
	if _, err := db.CreateUser(ctx, store.User{Username: "second", DisplayName: "second", PasswordHash: "test-hash", Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, db.SetUserRole(ctx, admin.ID, "user"))
	if w := patch(`{"allowSelfRegistration":false}`, now); w.Code != http.StatusForbidden {
		t.Fatalf("demoted administrator changed settings: %d %s", w.Code, w.Body.String())
	}
	if enabled, err := db.SelfRegistrationEnabled(ctx); err != nil || !enabled {
		t.Fatalf("demoted administrator changed setting: %v %v", enabled, err)
	}
}
