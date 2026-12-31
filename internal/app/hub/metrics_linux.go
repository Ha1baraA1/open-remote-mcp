//go:build linux && !android

package hub

import (
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/mcpserver"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type hubMetrics struct {
	registry         *prometheus.Registry
	toolMetrics      *mcpserver.ToolMetrics
	jobObserver      *jobMetrics
	paused           prometheus.Gauge
	requests         *prometheus.CounterVec
	inFlight         *prometheus.GaugeVec
	connections      *prometheus.CounterVec
	disconnects      *prometheus.CounterVec
	heartbeatRTT     prometheus.Histogram
	reconcileRuns    *prometheus.CounterVec
	reconcileRetry   *prometheus.CounterVec
	jobsActive       *prometheus.GaugeVec
	jobPersistErrors prometheus.Counter
	streams          prometheus.Gauge
	eventsDropped    prometheus.Counter
	authRejected     map[[2]string]prometheus.Counter
	cleanupRuns      *prometheus.CounterVec
	cleanupFailures  prometheus.Gauge
	ready            atomic.Bool
	dbPingFailed     atomic.Bool

	// These callbacks are wired before the HTTP listeners open.
	onlineCount         func() int
	agentHeartbeatStats func() []proto.HeartbeatStats
	pendingSync         func() int
	pendingAsync        atomic.Int64
}

func newHubMetrics(db *store.Store) *hubMetrics {
	r := prometheus.NewRegistry()
	r.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		newDBStatsCollector(db.SQLStats))
	factory := promauto.With(r)
	gauge := func(name, help string) prometheus.Gauge {
		return factory.NewGauge(prometheus.GaugeOpts{Name: "remote_mcp_" + name, Help: help})
	}
	counter := func(name, help string) prometheus.Counter {
		return factory.NewCounter(prometheus.CounterOpts{Name: "remote_mcp_" + name, Help: help})
	}
	counterVec := func(name, help string, labels ...string) *prometheus.CounterVec {
		return factory.NewCounterVec(prometheus.CounterOpts{Name: "remote_mcp_" + name, Help: help}, labels)
	}
	gaugeVec := func(name, help string, labels ...string) *prometheus.GaugeVec {
		return factory.NewGaugeVec(prometheus.GaugeOpts{Name: "remote_mcp_" + name, Help: help}, labels)
	}
	gaugeFunc := func(name, help string, labels prometheus.Labels, value func() float64) {
		factory.NewGaugeFunc(prometheus.GaugeOpts{Name: "remote_mcp_" + name, Help: help, ConstLabels: labels}, value)
	}
	m := &hubMetrics{
		registry:            r,
		pendingSync:         func() int { return 0 },
		onlineCount:         func() int { return 0 },
		agentHeartbeatStats: func() []proto.HeartbeatStats { return nil },
		toolMetrics:         mcpserver.NewToolMetrics(r),
		paused:              gauge("hub_paused", "Whether tool execution is paused."),
		requests:            counterVec("http_requests_total", "HTTP responses by listener and status class.", "listener", "status_class"),
		inFlight:            gaugeVec("http_in_flight_requests", "Active HTTP handlers by listener.", "listener"),
		connections:         counterVec("tunnel_connections_total", "Agent tunnel connection attempts by outcome.", "outcome"),
		disconnects:         counterVec("tunnel_disconnects_total", "Agent tunnel disconnections by reason.", "reason"),
		reconcileRuns:       counterVec("reconciler_runs_total", "Configuration and update reconciliation runs by outcome.", "kind", "outcome"),
		reconcileRetry:      counterVec("reconciler_retries_total", "Reconciliation retries by kind and reason.", "kind", "reason"),
		jobsActive:          gaugeVec("jobs_active", "Active durable jobs by status.", "status"),
		jobPersistErrors:    counter("job_result_persist_errors_total", "Failed attempts to persist an asynchronous execution result."),
		streams:             gauge("console_sse_streams", "Live Console event streams."),
		eventsDropped:       counter("console_sse_events_dropped_total", "Console events replaced with resync because the stream queue was full."),
		authRejected:        make(map[[2]string]prometheus.Counter),
		cleanupRuns:         counterVec("db_cleanup_runs_total", "Database cleanup runs by outcome.", "outcome"),
		cleanupFailures:     gauge("db_cleanup_consecutive_failures", "Database cleanup failures since the last successful run."),
	}
	m.jobObserver = newJobMetrics(r, m.toolMetrics)
	m.heartbeatRTT = factory.NewHistogram(prometheus.HistogramOpts{
		Name:    "remote_mcp_tunnel_heartbeat_rtt_seconds",
		Help:    "Round trip time of acknowledged Agent tunnel heartbeats.",
		Buckets: []float64{0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5},
	})
	r.MustRegister(m.heartbeatCollector())
	rateLimit := counterVec("auth_rate_limited_total", "Authentication rate-limit rejections by limiter and dimension.", "limiter", "dimension")
	for _, limiter := range []string{
		"password", "oidc_login", "oidc_callback", "oidc_account", "oidc_test", "oauth_dcr",
		"oauth_flow", "oauth_oidc_login", "oauth_oidc_callback", "oauth_token", "oauth_revoke",
	} {
		dimensions := []string{"global", "ip", "overflow"}
		switch limiter {
		case "password":
			dimensions = append(dimensions, "account")
		case "oidc_account":
			dimensions = append(dimensions, "user")
		case "oidc_test":
			dimensions = []string{"global", "provider", "overflow"}
		}
		for _, dimension := range dimensions {
			m.authRejected[[2]string{limiter, dimension}] = rateLimit.WithLabelValues(limiter, dimension)
		}
	}
	gaugeFunc("hub_info", "Hub build and runtime information.", prometheus.Labels{
		"version": buildinfo.Version, "mode": "hub", "tunnel_proto": strconv.Itoa(proto.Version),
	}, func() float64 { return 1 })
	gaugeFunc("hub_ready", "Whether the Hub is accepting traffic and the readiness probe can reach the database.", nil, func() float64 {
		return boolMetric(m.ready.Load() && !m.dbPingFailed.Load())
	})
	gaugeFunc("tunnel_devices_online", "Online remote agents.", nil, func() float64 {
		return float64(m.onlineCount())
	})
	gaugeFunc("approvals_pending", "Pending synchronous and asynchronous approvals.", prometheus.Labels{"mode": "sync"}, func() float64 {
		return float64(m.pendingSync())
	})
	gaugeFunc("approvals_pending", "Pending synchronous and asynchronous approvals.", prometheus.Labels{"mode": "async"}, func() float64 {
		return float64(m.pendingAsync.Load())
	})
	m.initSeries()
	db.SetPausedObserver(m.setPaused)
	return m
}

func boolMetric(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

// Use the same set of online Agents and heartbeats for every gauge in a scrape.
func (m *hubMetrics) heartbeatCollector() prometheus.Collector {
	stat := func(name, help string) *prometheus.Desc {
		return prometheus.NewDesc("remote_mcp_agent_"+name, help, nil, nil)
	}
	calls := stat("active_calls", "Reported synchronous executions across online agents.")
	activeJobs := stat("active_jobs", "Reported asynchronous executions across online agents.")
	results := stat("pending_results", "Reported unacknowledged job results across online agents.")
	resultBytes := stat("pending_result_bytes", "Reported bytes of unacknowledged job results across online agents.")
	memory := stat("max_memory_ratio", "Highest reported ratio of Go memory use to the soft limit among online agents with a limit.")
	return prometheus.CollectorFunc(func(ch chan<- prometheus.Metric) {
		var syncCount, asyncCount, pending, size, ratio float64
		for _, s := range m.agentHeartbeatStats() {
			syncCount += float64(s.ActiveCalls)
			asyncCount += float64(s.ActiveJobs)
			pending += float64(s.PendingResults)
			size += float64(s.PendingResultBytes)
			if s.MemLimitBytes > 0 {
				ratio = max(ratio, float64(s.MemBytes)/float64(s.MemLimitBytes))
			}
		}
		ch <- prometheus.MustNewConstMetric(calls, prometheus.GaugeValue, syncCount)
		ch <- prometheus.MustNewConstMetric(activeJobs, prometheus.GaugeValue, asyncCount)
		ch <- prometheus.MustNewConstMetric(results, prometheus.GaugeValue, pending)
		ch <- prometheus.MustNewConstMetric(resultBytes, prometheus.GaugeValue, size)
		ch <- prometheus.MustNewConstMetric(memory, prometheus.GaugeValue, ratio)
	})
}

func (m *hubMetrics) initSeries() {
	for _, listener := range []string{"public", "agent", "admin", "console"} {
		m.inFlight.WithLabelValues(listener)
		for _, class := range []string{"1xx", "2xx", "3xx", "4xx", "5xx"} {
			m.requests.WithLabelValues(listener, class)
		}
	}
	for _, outcome := range []string{"connected", "auth_rejected", proto.CloseProtoMismatch, "rejected"} {
		m.connections.WithLabelValues(outcome)
	}
	for _, reason := range []string{
		proto.CloseReplaced, proto.CloseDeviceRevoked, proto.CloseUserDisabled, proto.CloseProtoMismatch, proto.CloseHeartbeatTimeout,
		proto.CloseProtocolError, proto.CloseQueueFull, proto.CloseEventQueueFull, proto.CloseAgentSyncTimeout, proto.CloseUpdateTimeout, proto.CloseManagerClosed, "closed",
	} {
		m.disconnects.WithLabelValues(reason)
	}
	for _, kind := range []string{"config", "update"} {
		for _, outcome := range []string{"noop", "delivered", "settled", "retry_scheduled", "error"} {
			m.reconcileRuns.WithLabelValues(kind, outcome)
		}
		for _, reason := range []string{"busy", "unavailable"} {
			m.reconcileRetry.WithLabelValues(kind, reason)
		}
	}
	m.activeJobs(jobs.ActiveJobCounts{})
	m.cleanupRuns.WithLabelValues("ok")
	m.cleanupRuns.WithLabelValues("error")
}

func (m *hubMetrics) setPaused(paused bool)   { m.paused.Set(boolMetric(paused)) }
func (m *hubMetrics) observeDBPing(err error) { m.dbPingFailed.Store(err != nil) }

func (m *hubMetrics) observeCleanup(err error) {
	if err != nil {
		m.cleanupRuns.WithLabelValues("error").Inc()
		m.cleanupFailures.Inc()
		return
	}
	m.cleanupRuns.WithLabelValues("ok").Inc()
	m.cleanupFailures.Set(0)
}

func (m *hubMetrics) activeJobs(counts jobs.ActiveJobCounts) {
	m.jobsActive.WithLabelValues(string(store.JobPendingApproval)).Set(float64(counts.PendingApproval))
	m.jobsActive.WithLabelValues(string(store.JobQueued)).Set(float64(counts.Queued))
	m.jobsActive.WithLabelValues(string(store.JobRunning)).Set(float64(counts.Running))
	m.jobsActive.WithLabelValues(string(store.JobOrphaned)).Set(float64(counts.Orphaned))
	m.pendingAsync.Store(int64(counts.PendingHuman))
}

func (m *hubMetrics) rateLimited(limiter, dimension string) {
	if counter := m.authRejected[[2]string{limiter, dimension}]; counter != nil {
		counter.Inc()
	}
}

func (m *hubMetrics) eventHooks() eventstream.Hooks {
	return eventstream.Hooks{
		OnStreamsDelta: func(delta int) { m.streams.Add(float64(delta)) },
		OnDropped:      m.eventsDropped.Inc,
	}
}

func (m *hubMetrics) tunnelHooks() tunnelhub.MetricsHooks {
	return tunnelhub.MetricsHooks{
		OnConnect:    func(outcome string) { m.connections.WithLabelValues(outcome).Inc() },
		OnDisconnect: func(reason string) { m.disconnects.WithLabelValues(reason).Inc() },
		OnHeartbeatRTT: func(elapsed time.Duration) {
			m.heartbeatRTT.Observe(elapsed.Seconds())
		},
		OnReconcile: func(kind, outcome string) { m.reconcileRuns.WithLabelValues(kind, outcome).Inc() },
		OnReconcileRetry: func(kind, reason string) {
			m.reconcileRetry.WithLabelValues(kind, reason).Inc()
		},
	}
}

func (m *hubMetrics) middleware(listener string, next http.Handler) http.Handler {
	active := m.inFlight.WithLabelValues(listener)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		active.Inc()
		defer active.Dec()
		wrapped := &metricsResponseWriter{
			ResponseWriter: w,
			record: func(status int) {
				class := strconv.Itoa(min(status/100, 5)) + "xx"
				m.requests.WithLabelValues(listener, class).Inc()
			},
		}
		completed := false
		defer func() {
			if completed {
				wrapped.count(http.StatusOK)
			} else {
				wrapped.count(http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(wrapped, r)
		completed = true
	})
}

type metricsResponseWriter struct {
	http.ResponseWriter
	record func(int)
}

func (w *metricsResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *metricsResponseWriter) count(status int) {
	if w.record != nil {
		w.record(status)
		w.record = nil
	}
}

func (w *metricsResponseWriter) WriteHeader(status int) {
	// 101 is the final HTTP response for a WebSocket upgrade.
	if status >= 200 || status == http.StatusSwitchingProtocols {
		w.count(status)
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *metricsResponseWriter) Write(p []byte) (int, error) {
	w.count(http.StatusOK)
	return w.ResponseWriter.Write(p)
}

func (w *metricsResponseWriter) FlushError() error {
	w.count(http.StatusOK)
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *metricsResponseWriter) Flush() { _ = w.FlushError() }

type jobMetrics struct {
	execution   *mcpserver.ToolMetrics
	completions *prometheus.CounterVec
	duration    *prometheus.HistogramVec
	stages      *prometheus.HistogramVec
}

func newJobMetrics(registry prometheus.Registerer, execution *mcpserver.ToolMetrics) *jobMetrics {
	m := &jobMetrics{
		execution: execution,
		completions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "remote_mcp_jobs_completed_total",
			Help: "Jobs reaching a terminal state.",
		}, []string{"status"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "remote_mcp_jobs_duration_seconds",
			Help:    "Time from job submission to a terminal state, including approval and queueing.",
			Buckets: []float64{0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 86400},
		}, []string{"status"}),
		stages: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "remote_mcp_jobs_stage_duration_seconds",
			Help:    "Observed job stage durations by terminal status.",
			Buckets: []float64{0.01, 0.1, 0.5, 1, 5, 10, 30, 60, 120, 300, 600, 1800, 3600, 7200, 86400},
		}, []string{"stage", "status"}),
	}
	registry.MustRegister(m.completions, m.duration, m.stages)
	for _, status := range []store.JobStatus{store.JobSucceeded, store.JobFailed, store.JobCancelled, store.JobDenied, store.JobApprovalTimeout} {
		m.completions.WithLabelValues(string(status))
		m.duration.WithLabelValues(string(status))
		for _, stage := range []string{"approval_wait", "queue_wait", "agent_exec"} {
			m.stages.WithLabelValues(stage, string(status))
		}
	}
	return m
}

func (m *jobMetrics) ObserveJob(job jobs.JobObservation) {
	if !store.JobStatus(job.Status).Terminal() {
		return
	}
	m.completions.WithLabelValues(job.Status).Inc()
	m.execution.ObserveJobTool(job)
	if elapsed := job.FinishedAt.Sub(job.CreatedAt); elapsed >= 0 {
		m.duration.WithLabelValues(job.Status).Observe(elapsed.Seconds())
	}
	approvalEnd := job.ApprovedAt
	if approvalEnd == nil && job.QueuedAt == nil {
		approvalEnd = &job.FinishedAt
	}
	if approvalEnd != nil {
		m.observeStage("approval_wait", job.Status, approvalEnd.Sub(job.CreatedAt))
	}
	if job.QueuedAt != nil {
		queueEnd := job.FinishedAt
		if job.StartedAt != nil {
			queueEnd = *job.StartedAt
		}
		m.observeStage("queue_wait", job.Status, queueEnd.Sub(*job.QueuedAt))
	}
	if job.ExecMS != nil {
		m.stages.WithLabelValues("agent_exec", job.Status).Observe(float64(*job.ExecMS) / 1000)
	}
}

func (m *jobMetrics) observeStage(stage, status string, elapsed time.Duration) {
	if elapsed >= 0 {
		m.stages.WithLabelValues(stage, status).Observe(elapsed.Seconds())
	}
}
