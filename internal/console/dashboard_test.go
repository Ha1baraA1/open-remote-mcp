package console

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/prometheus/client_golang/prometheus"
)

func startupSnapshot(t *testing.T, registry *prometheus.Registry, mode store.ExecutionMode, includeHub bool) dashboardData {
	t.Helper()
	families, err := registry.Gather()
	testutil.NoError(t, err)
	d := newDashboardStats(mode, includeHub)
	d.liveMetrics(families)
	d.startupMetrics(families)
	return d.snapshot()
}

func TestDashboardEmptyRegistry(t *testing.T) {
	registry := prometheus.NewRegistry()
	calls := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_mcp_tool_calls_total", Help: "Calls."}, []string{"tool", "outcome"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "remote_mcp_mcp_tool_call_duration_seconds", Help: "Durations."}, []string{"tool"})
	truncated := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_mcp_tool_results_truncated_total", Help: "Truncated."}, []string{"tool"})
	jobs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_jobs_completed_total", Help: "Completed jobs."}, []string{"status"})
	outcomes := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_execution_outcomes_total", Help: "Execution outcomes."}, []string{"mode", "tool", "source", "reason"})
	registry.MustRegister(calls, duration, truncated, jobs, outcomes)
	calls.WithLabelValues("unknown", "tool_error")
	duration.WithLabelValues("unknown")
	truncated.WithLabelValues("unknown")
	jobs.WithLabelValues("succeeded")
	outcomes.WithLabelValues("sync", "unknown", "executor", "panic")
	outcomes.WithLabelValues("async", "unknown", "hub", "unavailable")
	data := startupSnapshot(t, registry, store.ExecutionAll, false)
	if data.Totals != (dashboardTotals{}) || data.History != nil || data.Tools == nil || len(data.Tools) != 0 || data.Jobs == nil || len(data.Jobs) != 0 {
		t.Errorf("empty dashboard = %+v", data)
	}
}

func TestDashboardMetrics(t *testing.T) {
	registry := prometheus.NewRegistry()
	calls := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_mcp_tool_calls_total", Help: "Calls."}, []string{"tool", "outcome"})
	outcomes := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_execution_outcomes_total", Help: "Execution outcomes."}, []string{"mode", "tool", "source", "reason"})
	truncated := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_mcp_tool_results_truncated_total", Help: "Truncated."}, []string{"tool"})
	duration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "remote_mcp_mcp_tool_call_duration_seconds", Help: "Durations.", Buckets: []float64{0.1, 0.5, 1, 120, 180},
	}, []string{"tool"})
	asyncDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "remote_mcp_jobs_tool_duration_seconds", Help: "Execution time.", Buckets: []float64{0.1, 0.5, 1, 120, 180},
	}, []string{"tool"})
	statusDuration := prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name: "remote_mcp_jobs_duration_seconds", Help: "Job duration.", Buckets: []float64{1, 10},
	}, []string{"status"})
	asyncTruncated := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_jobs_results_truncated_total", Help: "Truncated jobs."}, []string{"tool"})
	jobs := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_jobs_completed_total", Help: "Completed jobs."}, []string{"status"})
	connections := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_tunnel_connections_total", Help: "Tunnel connections."}, []string{"outcome"})
	registry.MustRegister(calls, outcomes, truncated, duration, jobs, connections, asyncDuration, statusDuration, asyncTruncated)
	// Device calls must come from attributed outcomes, not the old call counter.
	calls.WithLabelValues("run_command", "ok").Add(900)
	for _, tc := range []struct {
		mode, tool, source, reason string
		count                      float64
	}{
		{"sync", "run_command", "none", "ok", 3},
		{"sync", "run_command", "command", "nonzero_exit", 2},
		{"sync", "run_command", "hub", "unavailable", 1},
		{"sync", "run_command", "hub", "internal_error", 2},
		{"sync", "run_command", "executor", "panic", 3},
		{"sync", "run_command", "executor", "tool_error", 4},
		{"sync", "run_command", "unknown", "tool_error", 5},
		{"sync", "run_command", "policy", "denied", 6},
		{"sync", "run_command", "command", "timeout", 7},
		{"sync", "run_command", "hub", "reply_timeout", 8},
		{"sync", "run_command", "executor", "busy", 9},
		{"sync", "run_command", "tunnel", "disconnected", 10},
		{"sync", "run_command", "request", "invalid", 11},
		{"sync", "write_file", "executor", "timeout", 4},
		{"sync", "write_file", "executor", "cancelled", 2},
		{"sync", "write_file", "request", "cancelled", 1},
		{"sync", "read_file", "none", "ok", 1},
		{"async", "run_command", "none", "ok", 10},
		{"async", "run_command", "command", "nonzero_exit", 2},
		{"async", "run_command", "executor", "panic", 3},
		{"async", "run_command", "executor", "tool_error", 4},
		{"async", "unknown", "hub", "unavailable", 5},
		{"async", "run_command", "policy", "denied", 6},
		{"async", "read_image", "executor", "timeout", 7},
		{"async", "read_image", "executor", "cancelled", 1},
	} {
		outcomes.WithLabelValues(tc.mode, tc.tool, tc.source, tc.reason).Add(tc.count)
	}
	calls.WithLabelValues("get_job", "ok").Add(4)
	calls.WithLabelValues("get_job", "unavailable").Add(2)
	calls.WithLabelValues("get_job", "tool_error").Add(3)
	calls.WithLabelValues("get_job", "denied").Add(4)
	calls.WithLabelValues("get_job", "nonzero_exit").Add(5)
	calls.WithLabelValues("unknown", "tool_error").Add(3)
	truncated.WithLabelValues("run_command").Add(2)
	for range 19 {
		duration.WithLabelValues("run_command").Observe(0.4)
	}
	duration.WithLabelValues("read_file").Observe(110)
	duration.WithLabelValues("write_file").Observe(181)
	duration.WithLabelValues("get_job")
	asyncTruncated.WithLabelValues("run_command").Inc()
	asyncDuration.WithLabelValues("run_command").Observe(0.8)
	statusDuration.WithLabelValues("failed").Observe(3)
	jobs.WithLabelValues("succeeded").Add(4)
	jobs.WithLabelValues("failed").Inc()
	connections.WithLabelValues("connected").Inc()

	data := startupSnapshot(t, registry, store.ExecutionSync, true)
	if len(data.Tools) != 5 || len(data.Jobs) != 0 ||
		data.PlatformFailureCalls != 8 || data.ExceptionCalls != 90 {
		t.Fatalf("unexpected dashboard = %+v", data)
	}
	totals := data.Totals
	if totals.Calls != 100 || totals.OK != 8 || totals.NonzeroExit != 2 || totals.ExceptionCalls != 90 ||
		totals.Truncated != 2 || totals.P95UpperMS == nil || *totals.P95UpperMS != 120000 || totals.P95MS != nil {
		t.Errorf("combined counts or histogram P95 = %+v", totals)
	}
	byName := make(map[string]dashboardTool)
	for _, tool := range data.Tools {
		byName[tool.Name] = tool
		if total := tool.OK + tool.NonzeroExit + tool.PlatformFailure + tool.ExecutorTimeout + tool.ExecutorCancelled + tool.Unclassified + tool.Other; total != tool.Calls {
			t.Errorf("tool %s buckets total %v != calls %v", tool.Name, total, tool.Calls)
		}
	}
	command := byName["run_command"]
	if command.Calls != 71 || command.dashboardBuckets != (dashboardBuckets{OK: 3, NonzeroExit: 2, PlatformFailure: 6, Unclassified: 9, Other: 51}) ||
		command.Truncated != 2 || command.P95UpperMS == nil || *command.P95UpperMS != 500 || command.P95Overflow || command.P95MaxBucketMS != nil {
		t.Errorf("command metrics = %+v", command)
	}
	management := byName["get_job"]
	if !management.Hub || management.Calls != 18 || management.dashboardBuckets != (dashboardBuckets{OK: 4, PlatformFailure: 2, Unclassified: 3, Other: 9}) ||
		management.P95UpperMS != nil || management.P95Overflow || management.P95MaxBucketMS != nil {
		t.Errorf("management metrics = %+v", management)
	}
	if unknown := byName["unknown"]; unknown.Calls != 3 || unknown.Unclassified != 3 {
		t.Errorf("unknown tool metrics = %+v", unknown)
	}
	finite, overflow := byName["read_file"], byName["write_file"]
	if overflow.Calls != 7 || overflow.dashboardBuckets != (dashboardBuckets{ExecutorTimeout: 4, ExecutorCancelled: 2, Other: 1}) {
		t.Errorf("file metrics = %+v", overflow)
	}
	if finite.P95UpperMS == nil || *finite.P95UpperMS != 120000 || finite.P95Overflow || finite.P95MaxBucketMS != nil {
		t.Errorf("finite P95 = %+v", finite)
	}
	if overflow.P95UpperMS != nil || !overflow.P95Overflow || overflow.P95MaxBucketMS == nil || *overflow.P95MaxBucketMS != 180000 {
		t.Errorf("overflow P95 = %+v", overflow)
	}
	body, err := json.Marshal(data)
	testutil.NoError(t, err)
	if strings.Contains(string(body), "connections") || strings.Contains(string(body), "connected") {
		t.Errorf("unrelated metric leaked into response: %s", body)
	}
	for _, tc := range []struct {
		mode                         store.ExecutionMode
		calls, truncated, p95MS      float64
		platformFailures, exceptions float64
		outcomes                     dashboardBuckets
	}{
		{store.ExecutionAll, 96, 3, 500, 14, 99, dashboardBuckets{OK: 13, NonzeroExit: 4, PlatformFailure: 9, Unclassified: 13, Other: 57}},
		{store.ExecutionAsync, 25, 1, 1000, 8, 26, dashboardBuckets{OK: 10, NonzeroExit: 2, PlatformFailure: 3, Unclassified: 4, Other: 6}},
	} {
		t.Run(string(tc.mode), func(t *testing.T) {
			snapshot := startupSnapshot(t, registry, tc.mode, false)
			if snapshot.PlatformFailureCalls != tc.platformFailures || snapshot.ExceptionCalls != tc.exceptions || len(snapshot.Jobs) != 2 ||
				snapshot.Jobs[0].Status != "failed" || snapshot.Jobs[0].Completions != 1 ||
				snapshot.Jobs[0].P95UpperMS == nil || *snapshot.Jobs[0].P95UpperMS != 10000 ||
				snapshot.Jobs[1] != (dashboardJob{Status: "succeeded", Completions: 4}) {
				t.Fatalf("job metrics or window alerts = %+v", snapshot)
			}
			tools := make(map[string]dashboardTool)
			for _, item := range snapshot.Tools {
				if item.Hub || item.Name == "get_job" {
					t.Fatalf("control tool included by default: %+v", item)
				}
				tools[item.Name] = item
			}
			cmd := tools["run_command"]
			if cmd.Calls != tc.calls || cmd.Truncated != tc.truncated || cmd.dashboardBuckets != tc.outcomes ||
				cmd.P95UpperMS == nil || *cmd.P95UpperMS != tc.p95MS {
				t.Errorf("command metrics = %+v", cmd)
			}
			if other := tools["read_image"]; other.ExecutorTimeout != 7 || other.ExecutorCancelled != 1 || tools["unknown"].PlatformFailure != 5 {
				t.Errorf("async breakdown = %+v", tools)
			}
		})
	}
}

func TestDashboardLiveStateAndFilters(t *testing.T) {
	registry := prometheus.NewRegistry()
	gauge := func(name string, value float64, labels prometheus.Labels) {
		m := prometheus.NewGauge(prometheus.GaugeOpts{Name: "remote_mcp_" + name, Help: "Live state.", ConstLabels: labels})
		registry.MustRegister(m)
		m.Set(value)
	}
	gauge("hub_info", 1, prometheus.Labels{"version": "rc25"})
	gauge("hub_paused", 1, nil)
	gauge("agent_max_memory_ratio", 0.83, nil)
	gauge("agent_pending_results", 3, nil)
	gauge("agent_active_calls", 4, nil)
	gauge("approvals_pending", 2, prometheus.Labels{"mode": "sync"})
	gauge("approvals_pending", 1, prometheus.Labels{"mode": "async"})
	gauge("jobs_active", 1, prometheus.Labels{"status": "pending_approval"})
	gauge("jobs_active", 3, prometheus.Labels{"status": "running"})
	gauge("jobs_active", 2, prometheus.Labels{"status": "orphaned"})
	data := startupSnapshot(t, registry, store.ExecutionAll, false)
	if data.Version != "rc25" || !data.Paused || data.MaxMemoryRatio != 0.83 || data.PendingResults != 3 ||
		data.ActiveCalls != 4 || data.ActiveJobs != 5 || data.OrphanedJobs != 2 || data.PendingSync != 2 || data.PendingAsync != 1 {
		t.Fatalf("live state = %+v", data)
	}
	s := &Server{cfg: Config{Metrics: registry}}
	const scope = "device=pc&userId=usr_one&generation=first"
	for _, query := range []string{
		"window=3d", "mode=unknown", "includeHub=1", "mode=sync&mode=async", "window=", "unknown=true",
		"devices=1", "devices=true&devices=false", "devices=true&window=24h&device=pc",
		"devices=true&window=24h&device=pc&userId=usr_one", "devices=true&window=7d&userId=usr_one&generation=first",
		"devices=true&window=24h&device=pc&generation=first", "window=24h&" + scope, "devices=false&window=24h&" + scope,
		"devices=true&" + scope, "devices=true&window=startup&" + scope, "devices=true&window=24h&includeHub=true&" + scope,
		"devices=true&window=7d&" + scope + "&device=other", "devices=true&window=7d&" + scope + "%00",
		"devices=true&window=7d&device=pc&userId=*&generation=first", "devices=true&window=7d&" + scope + strings.Repeat("x", 128),
	} {
		recorder := httptest.NewRecorder()
		s.dashboard(recorder, httptest.NewRequest(http.MethodGet, dashboardPath+"?"+query, nil))
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d", query, recorder.Code)
		}
	}
}

type dashboardFailingCollector struct{ desc *prometheus.Desc }

func (c dashboardFailingCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c dashboardFailingCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.NewInvalidMetric(c.desc, errors.New("private collector failure"))
}

func TestDashboardUnavailable(t *testing.T) {
	registry := prometheus.NewRegistry()
	registry.MustRegister(dashboardFailingCollector{prometheus.NewDesc("broken_metric", "Always fails.", nil, nil)})
	for _, tc := range []struct {
		name     string
		metrics  prometheus.Gatherer
		language string
		message  string
	}{
		{name: "nil", language: "zh-CN", message: "仪表盘指标暂时无法读取。"},
		{name: "gather error", metrics: registry, language: "en", message: "Unable to load dashboard metrics right now."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/admin/dashboard", nil)
			req.Header.Set("Accept-Language", tc.language)
			recorder := httptest.NewRecorder()
			s := &Server{cfg: Config{Metrics: tc.metrics}}
			s.dashboard(recorder, req)
			if recorder.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
			}
			if contentType := recorder.Header().Get("Content-Type"); contentType != ProblemContentType {
				t.Errorf("Content-Type = %q", contentType)
			}
			var response struct {
				Status int    `json:"status"`
				Code   string `json:"code"`
				Title  string `json:"title"`
			}
			testutil.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
			if response.Status != http.StatusServiceUnavailable || response.Code != "dashboard_unavailable" || response.Title != tc.message {
				t.Errorf("response = %v", response)
			}
			if strings.Contains(recorder.Body.String(), "private collector failure") {
				t.Errorf("collector error leaked into response: %s", recorder.Body.String())
			}
		})
	}
}
