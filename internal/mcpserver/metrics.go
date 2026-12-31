package mcpserver

import (
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
)

// ToolMetrics records completed MCP tool calls and HTTP responses on the Hub.
type ToolMetrics struct {
	calls                 *prometheus.CounterVec
	duration              *prometheus.HistogramVec
	truncated             *prometheus.CounterVec
	executionOutcomes     *prometheus.CounterVec
	jobDuration           *prometheus.HistogramVec
	jobTruncated          *prometheus.CounterVec
	historyDropped        prometheus.Counter
	historyWriteErrors    prometheus.Counter
	cancelAmbiguous       prometheus.Counter
	httpResponseBodyBytes prometheus.Histogram
}

// NewToolMetrics registers metrics for the MCP endpoint.
func NewToolMetrics(registry prometheus.Registerer) *ToolMetrics {
	// The dashboard merges cumulative counts from both tool histograms.
	buckets := []float64{0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 25, 60, 90, 120, 180}
	m := &ToolMetrics{
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "remote_mcp_mcp_tool_calls_total",
			Help: "MCP tool calls completed by the Hub, by tool and outcome.",
		}, []string{"tool", "outcome"}),
		duration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "remote_mcp_mcp_tool_call_duration_seconds",
			Help:    "MCP tool call duration at the Hub in seconds, including approval and execution.",
			Buckets: buckets,
		}, []string{"tool"}),
		executionOutcomes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "remote_mcp_execution_outcomes_total",
			Help: "Completed device tool executions by mode, tool and attributed result.",
		}, []string{"mode", "tool", "source", "reason"}),
		truncated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "remote_mcp_mcp_tool_results_truncated_total",
			Help: "MCP tool results that reported truncation, by tool.",
		}, []string{"tool"}),
		jobDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "remote_mcp_jobs_tool_duration_seconds",
			Help:    "Agent execution time for completed jobs by tool, excluding approval and queueing.",
			Buckets: buckets,
		}, []string{"tool"}),
		jobTruncated: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "remote_mcp_jobs_results_truncated_total",
			Help: "Completed jobs reporting a truncated result, by tool.",
		}, []string{"tool"}),
		historyDropped: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "remote_mcp_tool_call_history_dropped_total",
			Help: "MCP history entries dropped due to queue capacity or shutdown.",
		}),
		historyWriteErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "remote_mcp_tool_call_history_write_errors_total",
			Help: "MCP history entries that could not be persisted.",
		}),
		cancelAmbiguous: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "remote_mcp_mcp_cancellations_ambiguous_total",
			Help: "Cancellation notifications ignored because the request ID matched multiple calls in the same grant.",
		}),
		httpResponseBodyBytes: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "remote_mcp_mcp_http_response_body_bytes",
			Help:    "HTTP response body bytes accepted by the Hub's MCP response writer, including JSON-RPC and SSE framing.",
			Buckets: []float64{0, 128, 512, 2 << 10, 8 << 10, 32 << 10, 128 << 10, 512 << 10, 1 << 20, 2 << 20, 4 << 20, 8 << 20, 16 << 20, 32 << 20, 64 << 20},
		}),
	}
	registry.MustRegister(m.calls, m.duration, m.truncated, m.executionOutcomes, m.jobDuration, m.jobTruncated, m.historyDropped, m.historyWriteErrors,
		m.cancelAmbiguous, m.httpResponseBodyBytes)
	// Make the families scrapeable before the Hub serves its first tool call.
	m.calls.WithLabelValues("unknown", device.StatusToolError)
	m.duration.WithLabelValues("unknown")
	m.truncated.WithLabelValues("unknown")
	m.jobDuration.WithLabelValues("unknown")
	m.jobTruncated.WithLabelValues("unknown")
	for _, mode := range []string{"sync", "async"} {
		for _, result := range []telemetry.Result{
			{Source: "hub", Reason: device.StatusUnavailable},
			{Source: "hub", Reason: device.StatusInternalError},
			{Source: "executor", Reason: device.StatusPanic},
		} {
			m.executionOutcomes.WithLabelValues(mode, "unknown", result.Source, result.Reason)
		}
	}
	return m
}

func metricToolLabel(tool string) string {
	if device.IsCapabilityTool(tool) {
		return device.ToolRunCapability
	}
	return tool
}

// The caller already resolved a registered device tool, never a management call.
func (m *ToolMetrics) observeDeviceOutcome(tool string, result telemetry.Result) {
	if m != nil && result.Valid() {
		m.executionOutcomes.WithLabelValues("sync", metricToolLabel(tool), result.Source, result.Reason).Inc()
	}
}

// ObserveJobTool shares the same bounded tool labels for all job metrics.
func (m *ToolMetrics) ObserveJobTool(job jobs.JobObservation) {
	label := "unknown"
	if device.ValidDeviceOperation(job.ToolName) {
		label = metricToolLabel(job.ToolName)
	}
	if job.Result.Valid() {
		m.executionOutcomes.WithLabelValues("async", label, job.Result.Source, job.Result.Reason).Inc()
	}
	if job.Truncated {
		m.jobTruncated.WithLabelValues(label).Inc()
	}
	if job.ExecMS != nil {
		m.jobDuration.WithLabelValues(label).Observe(float64(*job.ExecMS) / 1000)
	}
}

func (m *ToolMetrics) observe(tool, errorCode string, elapsed time.Duration, result toolResultSummary) {
	if m == nil {
		return
	}
	outcome := errorCode
	if outcome == "" {
		outcome = device.StatusOK
		if device.IsCommandExecutionTool(tool) && result.ExitCode != nil && *result.ExitCode != 0 {
			outcome = device.StatusNonzeroExit
		}
	}
	label := metricToolLabel(tool)
	m.calls.WithLabelValues(label, outcome).Inc()
	m.duration.WithLabelValues(label).Observe(elapsed.Seconds())
	if result.Truncated {
		m.truncated.WithLabelValues(label).Inc()
	}
}
