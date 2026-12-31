//go:build linux && !android

package hub

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/coder/websocket"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"

	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func openMetricsFixture(t *testing.T) (*store.Store, *hubMetrics) {
	t.Helper()
	db := storetest.Open(t)
	return db, newHubMetrics(db)
}

func metricFamilies(t *testing.T, metrics *hubMetrics) map[string]*dto.MetricFamily {
	t.Helper()
	families, err := metrics.registry.Gather()
	testutil.NoError(t, err)
	index := make(map[string]*dto.MetricFamily, len(families))
	for _, family := range families {
		index[family.GetName()] = family
	}
	return index
}

func assertMetricValue(t *testing.T, families map[string]*dto.MetricFamily, name string, labels map[string]string, want float64) {
	t.Helper()
	for _, sample := range families[name].GetMetric() {
		match := len(sample.GetLabel()) == len(labels)
		for _, label := range sample.GetLabel() {
			match = match && labels[label.GetName()] == label.GetValue()
		}
		if !match {
			continue
		}
		got := sample.GetGauge().GetValue()
		switch families[name].GetType() {
		case dto.MetricType_COUNTER:
			got = sample.GetCounter().GetValue()
		case dto.MetricType_HISTOGRAM:
			got = sample.GetHistogram().GetSampleSum()
		}
		testutil.Requiref(t, got == want, "%s %v value is %v, want %v", name, labels, got, want)
		return
	}
	t.Fatalf("missing %s %v", name, labels)
}

func TestMetricsEndpointContract(t *testing.T) {
	db, metrics := openMetricsFixture(t)
	want := map[string][]string{
		"remote_mcp_hub_info":                             {"mode", "tunnel_proto", "version"},
		"remote_mcp_hub_ready":                            nil,
		"remote_mcp_hub_paused":                           nil,
		"remote_mcp_http_requests_total":                  {"listener", "status_class"},
		"remote_mcp_http_in_flight_requests":              {"listener"},
		"remote_mcp_tunnel_devices_online":                nil,
		"remote_mcp_tunnel_connections_total":             {"outcome"},
		"remote_mcp_tunnel_disconnects_total":             {"reason"},
		"remote_mcp_tunnel_heartbeat_rtt_seconds":         nil,
		"remote_mcp_agent_active_calls":                   nil,
		"remote_mcp_agent_active_jobs":                    nil,
		"remote_mcp_agent_pending_results":                nil,
		"remote_mcp_agent_pending_result_bytes":           nil,
		"remote_mcp_agent_max_memory_ratio":               nil,
		"remote_mcp_reconciler_runs_total":                {"kind", "outcome"},
		"remote_mcp_reconciler_retries_total":             {"kind", "reason"},
		"remote_mcp_mcp_tool_calls_total":                 {"outcome", "tool"},
		"remote_mcp_mcp_tool_call_duration_seconds":       {"tool"},
		"remote_mcp_mcp_tool_results_truncated_total":     {"tool"},
		"remote_mcp_tool_call_history_dropped_total":      nil,
		"remote_mcp_tool_call_history_write_errors_total": nil,
		"remote_mcp_mcp_cancellations_ambiguous_total":    nil,
		"remote_mcp_mcp_http_response_body_bytes":         nil,
		"remote_mcp_approvals_pending":                    {"mode"},
		"remote_mcp_jobs_active":                          {"status"},
		"remote_mcp_jobs_completed_total":                 {"status"},
		"remote_mcp_jobs_duration_seconds":                {"status"},
		"remote_mcp_jobs_tool_duration_seconds":           {"tool"},
		"remote_mcp_jobs_results_truncated_total":         {"tool"},
		"remote_mcp_jobs_stage_duration_seconds":          {"stage", "status"},
		"remote_mcp_execution_outcomes_total":             {"mode", "reason", "source", "tool"},
		"remote_mcp_job_result_persist_errors_total":      nil,
		"remote_mcp_console_sse_streams":                  nil,
		"remote_mcp_console_sse_events_dropped_total":     nil,
		"remote_mcp_auth_rate_limited_total":              {"dimension", "limiter"},
		"remote_mcp_db_cleanup_runs_total":                {"outcome"},
		"remote_mcp_db_cleanup_consecutive_failures":      nil,
	}
	admin := adminHandler(adminDeps{Metrics: promhttp.HandlerFor(metrics.registry, promhttp.HandlerOpts{})})
	w := httptest.NewRecorder()
	admin.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics returned %d", w.Code)
	}
	families := metricFamilies(t, metrics)
	total := 0
	for name, family := range families {
		if !strings.HasPrefix(name, "remote_mcp_") {
			continue
		}
		if _, ok := want[name]; !ok {
			t.Fatalf("unexpected Hub metric %s", name)
		}
		total++
		if !strings.Contains(w.Body.String(), "# TYPE "+name+" ") {
			t.Errorf("GET /metrics omitted %s", name)
		}
		for _, metric := range family.GetMetric() {
			var labels []string
			for _, label := range metric.GetLabel() {
				labels = append(labels, label.GetName())
			}
			if !slices.Equal(labels, want[name]) {
				t.Errorf("%s labels are %v, want %v", name, labels, want[name])
			}
		}
	}
	if total != len(want) {
		t.Fatalf("got %d remote_mcp metrics, want %d", total, len(want))
	}
	for _, name := range []string{
		"go_memstats_alloc_bytes", "process_resident_memory_bytes", "go_sql_open_connections", "go_sql_wait_duration_seconds_total",
	} {
		if !strings.Contains(w.Body.String(), "# TYPE "+name+" ") {
			t.Errorf("GET /metrics omitted standard collector metric %s", name)
		}
	}
	assertMetricValue(t, families, "go_sql_max_open_connections", map[string]string{"db_name": "hub"}, float64(db.SQLStats().MaxOpenConnections))
	assertMetricValue(t, families, "remote_mcp_job_result_persist_errors_total", nil, 0)
	assertMetricValue(t, families, "remote_mcp_agent_max_memory_ratio", nil, 0)
	if got := len(families["remote_mcp_execution_outcomes_total"].GetMetric()); got != 6 {
		t.Fatalf("got %d execution outcome series at startup, want six alert anchors", got)
	}
}

func TestMetricsReceiveSubsystemEvents(t *testing.T) {
	db, metrics := openMetricsFixture(t)
	metrics.ready.Store(true)
	metrics.onlineCount = func() int { return 2 }
	metrics.pendingSync = func() int { return 1 }
	var snapshots atomic.Int32
	metrics.agentHeartbeatStats = func() []proto.HeartbeatStats {
		snapshots.Add(1)
		return []proto.HeartbeatStats{
			{ActiveCalls: 5, ActiveJobs: 1, PendingResults: 2, PendingResultBytes: 800, MemBytes: 5, MemLimitBytes: 10},
			{ActiveCalls: 2, ActiveJobs: 3, PendingResults: 1, PendingResultBytes: 1000, MemBytes: 15, MemLimitBytes: 10},
			{MemBytes: 100},
		}
	}
	metrics.activeJobs(jobs.ActiveJobCounts{PendingApproval: 2, PendingHuman: 1, Queued: 3, Running: 4, Orphaned: 5})
	metrics.observeCleanup(errors.New("test database error"))
	metrics.observeCleanup(nil)
	tunnel := metrics.tunnelHooks()
	tunnel.OnConnect("connected")
	tunnel.OnDisconnect("event_queue_full")
	tunnel.OnHeartbeatRTT(5 * time.Millisecond)
	metrics.jobPersistErrors.Inc()
	tunnel.OnReconcile("config", "retry_scheduled")
	tunnel.OnReconcileRetry("config", "busy")
	events := metrics.eventHooks()
	events.OnStreamsDelta(1)
	events.OnStreamsDelta(1)
	events.OnStreamsDelta(-1)
	events.OnDropped()
	metrics.rateLimited("password", "overflow")
	metrics.rateLimited("invalid_client_value", "invalid_client_value")
	now := time.Now().UTC()
	metrics.jobObserver.ObserveJob(jobs.JobObservation{
		ToolName: "run_command", Status: string(store.JobFailed), CreatedAt: now, FinishedAt: now.Add(time.Second),
		Result: telemetry.Result{Source: "command", Reason: "nonzero_exit"}, ExecMS: new(int64(400)), Truncated: true,
	})

	testutil.NoError(t, db.SetConsoleAuthMode("proxy_header"))
	owner, err := db.BootstrapAdmin(t.Context(), store.User{DisplayName: "Admin", ProxyUsername: "admin"})
	testutil.NoError(t, err)
	actor := store.Actor{UserID: owner.ID, SessionEpoch: owner.SessionEpoch, ProxyUsername: owner.ProxyUsername}
	testutil.NoError(t, db.SetPausedForActor(t.Context(), true, actor))
	actor.SessionEpoch++
	if err := db.SetPausedForActor(t.Context(), false, actor); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("unauthorized pause writer returned %v", err)
	}

	families := metricFamilies(t, metrics)
	if got := snapshots.Load(); got != 1 {
		t.Errorf("one scrape read %d independent Agent heartbeat snapshots, want one", got)
	}
	for _, check := range []struct {
		name   string
		labels map[string]string
		value  float64
	}{
		{"remote_mcp_hub_ready", nil, 1},
		{"remote_mcp_hub_paused", nil, 1},
		{"remote_mcp_tunnel_devices_online", nil, 2},
		{"remote_mcp_approvals_pending", map[string]string{"mode": "sync"}, 1},
		{"remote_mcp_approvals_pending", map[string]string{"mode": "async"}, 1},
		{"remote_mcp_jobs_active", map[string]string{"status": "orphaned"}, 5},
		{"remote_mcp_jobs_completed_total", map[string]string{"status": "failed"}, 1},
		{"remote_mcp_jobs_results_truncated_total", map[string]string{"tool": "run_command"}, 1},
		{"remote_mcp_jobs_tool_duration_seconds", map[string]string{"tool": "run_command"}, 0.4},
		{"remote_mcp_execution_outcomes_total", map[string]string{"mode": "async", "tool": "run_command", "source": "command", "reason": "nonzero_exit"}, 1},
		{"remote_mcp_job_result_persist_errors_total", nil, 1},
		{"remote_mcp_tunnel_connections_total", map[string]string{"outcome": "connected"}, 1},
		{"remote_mcp_tunnel_disconnects_total", map[string]string{"reason": "event_queue_full"}, 1},
		{"remote_mcp_agent_active_calls", nil, 7},
		{"remote_mcp_agent_active_jobs", nil, 4},
		{"remote_mcp_agent_pending_results", nil, 3},
		{"remote_mcp_agent_pending_result_bytes", nil, 1800},
		{"remote_mcp_agent_max_memory_ratio", nil, 1.5},
		{"remote_mcp_reconciler_runs_total", map[string]string{"kind": "config", "outcome": "retry_scheduled"}, 1},
		{"remote_mcp_reconciler_retries_total", map[string]string{"kind": "config", "reason": "busy"}, 1},
		{"remote_mcp_console_sse_streams", nil, 1},
		{"remote_mcp_console_sse_events_dropped_total", nil, 1},
		{"remote_mcp_auth_rate_limited_total", map[string]string{"limiter": "password", "dimension": "overflow"}, 1},
		{"remote_mcp_db_cleanup_runs_total", map[string]string{"outcome": "ok"}, 1},
		{"remote_mcp_db_cleanup_runs_total", map[string]string{"outcome": "error"}, 1},
	} {
		assertMetricValue(t, families, check.name, check.labels, check.value)
	}
	rtt := families["remote_mcp_tunnel_heartbeat_rtt_seconds"].GetMetric()[0].GetHistogram()
	if rtt.GetSampleCount() != 1 || rtt.GetSampleSum() != 0.005 {
		t.Fatalf("unexpected RTT histogram count/sum: %d/%v", rtt.GetSampleCount(), rtt.GetSampleSum())
	}
	testutil.NoError(t, db.SetPaused(t.Context(), false))
	metrics.ready.Store(false)
	families = metricFamilies(t, metrics)
	assertMetricValue(t, families, "remote_mcp_hub_paused", nil, 0)
	assertMetricValue(t, families, "remote_mcp_hub_ready", nil, 0)
	assertMetricLabelValues(t, families["remote_mcp_tunnel_disconnects_total"], "reason",
		"agent_sync_timeout", "closed", "device_revoked", "event_queue_full", "heartbeat_timeout", "manager_closed",
		"proto_mismatch", "protocol_error", "queue_full", "replaced", "update_timeout", "user_disabled")
	rateLimits := families["remote_mcp_auth_rate_limited_total"]
	assertMetricLabelValues(t, rateLimits, "limiter", "oidc_account", "oidc_callback", "oidc_login", "oidc_test", "oauth_dcr",
		"oauth_flow", "oauth_oidc_callback", "oauth_oidc_login", "oauth_revoke", "oauth_token", "password")
	assertMetricLabelValues(t, rateLimits, "dimension", "account", "global", "ip", "overflow", "provider", "user")
	if len(rateLimits.GetMetric()) > 36 {
		t.Fatalf("auth metrics exceed the series budget: %d", len(rateLimits.GetMetric()))
	}
}

func assertMetricLabelValues(t *testing.T, family *dto.MetricFamily, name string, want ...string) {
	t.Helper()
	values := make(map[string]bool)
	for _, sample := range family.GetMetric() {
		for _, label := range sample.GetLabel() {
			if label.GetName() == name {
				values[label.GetValue()] = true
			}
		}
	}
	if len(values) != len(want) {
		t.Fatalf("%s %s values %v differ from %v", family.GetName(), name, values, want)
	}
	for _, expected := range want {
		if !values[expected] {
			t.Errorf("%s %s missing %s", family.GetName(), name, expected)
		}
	}
}

func TestReadyMetricTracksProbeAndDrain(t *testing.T) {
	_, metrics := openMetricsFixture(t)
	f := &adminFixture{pingObserver: metrics.observeDBPing}
	h := f.handler()
	f.ready.Store(true)
	metrics.ready.Store(true)
	check := func(status int, metric float64) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if w.Code != status {
			t.Fatalf("GET /readyz returned %d, want %d", w.Code, status)
		}
		assertMetricValue(t, metricFamilies(t, metrics), "remote_mcp_hub_ready", nil, metric)
	}
	check(http.StatusOK, 1)
	f.pingError = errors.New("test database outage")
	check(http.StatusServiceUnavailable, 0)
	f.pingError = nil
	check(http.StatusOK, 1)
	f.ready.Store(false)
	metrics.ready.Store(false)
	check(http.StatusServiceUnavailable, 0)
}

func TestMetricsMiddlewarePreservesStreamingAndWebSocket(t *testing.T) {
	_, metrics := openMetricsFixture(t)
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/events", metrics.middleware("console", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctrl := http.NewResponseController(w)
		if err := ctrl.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Errorf("could not set stream deadline: %v", err)
			return
		}
		_, _ = io.WriteString(w, "data: {}\n\n")
		if err := ctrl.Flush(); err != nil {
			t.Errorf("could not flush stream: %v", err)
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})))
	mux.Handle("/connect", metrics.middleware("agent", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("could not upgrade WebSocket: %v", err)
			return
		}
		defer c.CloseNow()
		<-release
	})))
	server := httptest.NewServer(mux)
	defer server.Close()
	defer close(release)
	client := server.Client()
	client.Timeout = 4 * time.Second
	resp, err := client.Get(server.URL + "/events")
	testutil.NoError(t, err)
	defer resp.Body.Close()
	buf := make([]byte, len("data: {}\n\n"))
	if _, err := io.ReadFull(resp.Body, buf); err != nil || string(buf) != "data: {}\n\n" {
		t.Fatalf("reading first frame before stream completion returned %q, %v", buf, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/connect", nil)
	testutil.NoError(t, err)
	defer ws.CloseNow()
	families := metricFamilies(t, metrics)
	assertMetricValue(t, families, "remote_mcp_http_requests_total", map[string]string{"listener": "console", "status_class": "2xx"}, 1)
	assertMetricValue(t, families, "remote_mcp_http_requests_total", map[string]string{"listener": "agent", "status_class": "1xx"}, 1)
	assertMetricValue(t, families, "remote_mcp_http_in_flight_requests", map[string]string{"listener": "console"}, 1)
}

func TestHubNotReadyAlert(t *testing.T) {
	checkPrometheusRules(t, []byte(`
rule_files: [rules.yml]
evaluation_interval: 1m
tests:
  - interval: 1m
    input_series:
      - series: 'remote_mcp_hub_ready{namespace="ha1bara-remote-mcp",job="remote-mcp-hub",endpoint="admin"}'
        values: '1 0 0 0 1'
    alert_rule_test:
      - eval_time: 2m
        alertname: RemoteMCPHubNotReady
      - eval_time: 3m
        alertname: RemoteMCPHubNotReady
        exp_alerts:
          - exp_labels: {namespace: ha1bara-remote-mcp, severity: critical}
            exp_annotations: {summary: Remote MCP Hub 持续未就绪}
      - eval_time: 4m
        alertname: RemoteMCPHubNotReady
`))
}
