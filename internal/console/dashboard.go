package console

import (
	"cmp"
	"errors"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	dto "github.com/prometheus/client_model/go"
)

const dashboardPath = "/api/admin/dashboard"

// MetricGatherer supplies metric snapshots to the dashboard.
type MetricGatherer interface {
	Gather() ([]*dto.MetricFamily, error)
}

type dashboardTool struct {
	Name string `json:"name"`
	Hub  bool   `json:"hub"`
	dashboardMetrics
}

type dashboardAuth struct {
	AuthType string `json:"authType"`
	dashboardMetrics
}

type dashboardMetrics struct {
	Calls float64 `json:"calls"`
	dashboardBuckets
	Truncated float64 `json:"truncated"`
	dashboardLatency
}

type dashboardLatency struct {
	P95MS          *float64 `json:"p95Ms,omitempty"`
	P95UpperMS     *float64 `json:"p95UpperMs,omitempty"`
	P95Overflow    bool     `json:"p95Overflow,omitempty"`
	P95MaxBucketMS *float64 `json:"p95MaxBucketMs,omitempty"`
}

type dashboardBuckets struct {
	OK                float64 `json:"ok"`
	NonzeroExit       float64 `json:"nonzeroExit"`
	PlatformFailure   float64 `json:"platformFailure"`
	ExecutorTimeout   float64 `json:"executorTimeout"`
	ExecutorCancelled float64 `json:"executorCancelled"`
	Unclassified      float64 `json:"unclassified"`
	Other             float64 `json:"other"`
}

type dashboardJob struct {
	Status      string  `json:"status"`
	Completions float64 `json:"completions"`
	dashboardLatency
}

type dashboardTotals struct {
	Calls          float64 `json:"calls"`
	OK             float64 `json:"ok"`
	NonzeroExit    float64 `json:"nonzeroExit"`
	ExceptionCalls float64 `json:"exceptionCalls"`
	Truncated      float64 `json:"truncated"`
	dashboardLatency
}

type dashboardHistory struct {
	FinishedFrom time.Time             `json:"finishedFrom"`
	FinishedTo   time.Time             `json:"finishedTo"`
	Buckets      []dashboardTimeBucket `json:"buckets"`
}

type dashboardTimeBucket struct {
	From           time.Time `json:"from"`
	To             time.Time `json:"to"`
	Calls          *float64  `json:"calls"`
	ExceptionCalls *float64  `json:"exceptionCalls"`
}

type dashboardDeviceStats struct {
	Devices           []dashboardDevice           `json:"devices"`
	Selected          *store.DashboardDeviceScope `json:"selected,omitempty"`
	UnattributedCalls float64                     `json:"unattributedCalls"`
	HubCalls          float64                     `json:"hubCalls"`
}

type dashboardDevice struct {
	store.DashboardDeviceScope
	OwnerDisplayName string                  `json:"ownerDisplayName"`
	Status           string                  `json:"status"`
	Metrics          *dashboardDeviceMetrics `json:"metrics,omitempty"`
}

type dashboardDeviceMetrics struct {
	dashboardTotals
	FailedJobs float64 `json:"failedJobs"`
}

type dashboardData struct {
	SampledAt            time.Time             `json:"sampledAt"`
	ProcessStartedAt     time.Time             `json:"processStartedAt"`
	TotalDevices         int                   `json:"totalDevices"`
	OnlineDevices        int                   `json:"onlineDevices"`
	OfflineDevices       int                   `json:"offlineDevices"`
	DisabledDevices      int                   `json:"disabledDevices"`
	DeviceStatsAvailable bool                  `json:"deviceStatsAvailable"`
	DeviceStats          *dashboardDeviceStats `json:"deviceStats,omitempty"`
	RetentionDays        int                   `json:"retentionDays"`
	Totals               dashboardTotals       `json:"totals"`
	History              *dashboardHistory     `json:"history,omitempty"`
	Tools                []dashboardTool       `json:"tools"`
	AuthStats            []dashboardAuth       `json:"authStats,omitzero"`
	Jobs                 []dashboardJob        `json:"jobs"`
	Version              string                `json:"version"`
	Paused               bool                  `json:"paused"`
	MaxMemoryRatio       float64               `json:"maxMemoryRatio"`
	PendingSync          float64               `json:"pendingSync"`
	PendingAsync         float64               `json:"pendingAsync"`
	ActiveCalls          float64               `json:"activeCalls"`
	ActiveJobs           float64               `json:"activeJobs"`
	OrphanedJobs         float64               `json:"orphanedJobs"`
	PlatformFailureCalls float64               `json:"platformFailureCalls"`
	ExceptionCalls       float64               `json:"exceptionCalls"`
	PendingResults       float64               `json:"pendingResults"`
}

type dashboardStats struct {
	dashboardData
	mode       store.ExecutionMode
	includeHub bool
	tools      map[string]*dashboardTool
	jobs       map[string]*dashboardJob
	devices    map[string]*dashboardDeviceMetrics
}

func dashboardFilter(r *http.Request, now time.Time) (store.DashboardFilter, bool) {
	query, ok := queryValues(r, "window", "mode", "includeHub", "devices", "device", "userId", "generation")
	window, hub := query.Get("window"), query.Get("includeHub")
	mode := cmp.Or(store.ExecutionMode(query.Get("mode")), store.ExecutionAll)
	if !ok || !slices.Contains([]store.ExecutionMode{store.ExecutionAll, store.ExecutionSync, store.ExecutionAsync}, mode) ||
		!slices.Contains([]string{"", "true", "false"}, hub) || !slices.Contains([]string{"", "true", "false"}, query.Get("devices")) {
		return store.DashboardFilter{}, false
	}
	f := store.DashboardFilter{Mode: mode, IncludeHub: hub == "true", Devices: query.Get("devices") == "true", To: now}
	switch window {
	case "", "startup":
	case "24h":
		f.Step, f.From = time.Hour, now.Add(-24*time.Hour)
	case "7d":
		f.Step, f.From = 24*time.Hour, now.Add(-7*24*time.Hour)
	default:
		return store.DashboardFilter{}, false
	}
	if query.Has("device") || query.Has("userId") || query.Has("generation") {
		id, owner, generation := query.Get("device"), query.Get("userId"), query.Get("generation")
		if !f.Devices || f.Step == 0 || f.IncludeHub || !store.ValidDeviceID(id) ||
			!dashboardScopeID.MatchString(owner) || !dashboardScopeID.MatchString(generation) {
			return store.DashboardFilter{}, false
		}
		f.Selected = &store.DashboardDeviceScope{DeviceID: id, OwnerUserID: owner, Generation: generation}
	}
	return f, true
}

func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	f, ok := dashboardFilter(r, s.now())
	if !ok {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if s.cfg.Metrics == nil {
		writeError(w, r, http.StatusServiceUnavailable, "dashboard_unavailable")
		return
	}
	families, err := s.cfg.Metrics.Gather()
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "dashboard_unavailable")
		return
	}

	snapshot, err := s.db.Dashboard(r.Context(), f)
	if errors.Is(err, store.ErrDeviceChanged) {
		s.auditError(w, r, "audit.dashboard_devices", "conflict", http.StatusConflict, codeDeviceChanged)
		return
	}
	if err != nil {
		s.log.ErrorContext(r.Context(), "dashboard snapshot unavailable", "error", store.SanitizeDBError("dashboard", err))
		writeError(w, r, http.StatusServiceUnavailable, "dashboard_unavailable")
		return
	}
	d := newDashboardStats(f.Mode, f.IncludeHub)
	d.SampledAt, d.ProcessStartedAt, d.RetentionDays = f.To, s.cfg.StartedAt.UTC(), snapshot.RetentionDays
	d.registrations(f, snapshot.Devices, s.devices.LiveSnapshot())
	d.liveMetrics(families)
	if f.Step == 0 {
		d.startupMetrics(families)
	} else {
		count := int(f.To.Sub(f.From) / f.Step)
		d.History = &dashboardHistory{FinishedFrom: f.From, FinishedTo: f.To, Buckets: make([]dashboardTimeBucket, count)}
		for i := range d.History.Buckets {
			start := f.From.Add(time.Duration(i) * f.Step)
			d.History.Buckets[i] = dashboardTimeBucket{From: start, To: start.Add(f.Step)}
		}
		d.history(snapshot.Outcomes)
	}
	if f.Selected != nil {
		s.audit(r, "audit.dashboard_devices", "ok", "owner_user_id", f.Selected.OwnerUserID, "device_id", f.Selected.DeviceID)
	} else if f.Devices {
		s.audit(r, "audit.dashboard_devices", "ok")
	}
	writeJSON(w, http.StatusOK, d.snapshot())
}

func (d *dashboardStats) registrations(f store.DashboardFilter, devices []store.DashboardRegistration, live map[string]tunnelhub.LiveInfo) {
	d.TotalDevices, d.DeviceStatsAvailable = len(devices), true
	if f.Devices {
		d.DeviceStats = &dashboardDeviceStats{Selected: f.Selected, Devices: make([]dashboardDevice, 0, d.TotalDevices)}
		if f.Step != 0 && f.Selected == nil {
			d.devices = make(map[string]*dashboardDeviceMetrics, d.TotalDevices)
		}
	}
	for _, dev := range devices {
		var status string
		switch {
		case !dev.Enabled:
			status = "disabled"
			d.DisabledDevices++
		case ownedDeviceLive(dev.Device, live[dev.ID]).Online:
			status = "online"
			d.OnlineDevices++
		default:
			status = "offline"
			d.OfflineDevices++
		}
		if !f.Devices {
			continue
		}
		row := dashboardDevice{
			DashboardDeviceScope: store.DashboardDeviceScope{DeviceID: dev.ID, OwnerUserID: dev.OwnerUserID, Generation: dev.Generation},
			OwnerDisplayName:     dev.OwnerDisplayName, Status: status,
		}
		if d.devices != nil {
			row.Metrics = &dashboardDeviceMetrics{}
			d.devices[dev.ID] = row.Metrics
		}
		d.DeviceStats.Devices = append(d.DeviceStats.Devices, row)
	}
}

func newDashboardStats(mode store.ExecutionMode, includeHub bool) dashboardStats {
	return dashboardStats{
		dashboardData: dashboardData{Tools: []dashboardTool{}, Jobs: []dashboardJob{}},
		mode:          mode, includeHub: includeHub,
		tools: make(map[string]*dashboardTool), jobs: make(map[string]*dashboardJob),
	}
}

func (d dashboardStats) snapshot() dashboardData {
	for _, tool := range d.tools {
		if tool.Calls == 0 {
			continue
		}
		d.Tools = append(d.Tools, *tool)
		d.Totals.Calls += tool.Calls
		d.Totals.OK += tool.OK
		d.Totals.NonzeroExit += tool.NonzeroExit
		d.Totals.Truncated += tool.Truncated
		d.ExceptionCalls += tool.PlatformFailure + tool.ExecutorTimeout + tool.ExecutorCancelled + tool.Unclassified + tool.Other
		d.PlatformFailureCalls += tool.PlatformFailure
	}
	d.Totals.ExceptionCalls = d.ExceptionCalls
	for _, job := range d.jobs {
		if d.mode != store.ExecutionSync && job.Completions > 0 {
			d.Jobs = append(d.Jobs, *job)
		}
	}
	slices.SortFunc(d.Tools, func(a, b dashboardTool) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(d.Jobs, func(a, b dashboardJob) int { return strings.Compare(a.Status, b.Status) })
	return d.dashboardData
}

func (d *dashboardData) liveMetrics(families []*dto.MetricFamily) {
	for _, family := range families {
		for _, m := range family.GetMetric() {
			value := m.GetGauge().GetValue()
			switch family.GetName() {
			case "remote_mcp_hub_info":
				d.Version = dashboardLabel(m, "version")
			case "remote_mcp_hub_paused":
				d.Paused = value == 1
			case "remote_mcp_agent_max_memory_ratio":
				d.MaxMemoryRatio = value
			case "remote_mcp_approvals_pending":
				switch dashboardLabel(m, "mode") {
				case "sync":
					d.PendingSync += value
				case "async":
					d.PendingAsync += value
				}
			case "remote_mcp_agent_active_calls":
				d.ActiveCalls += value
			case "remote_mcp_jobs_active":
				d.ActiveJobs += value
				if dashboardLabel(m, "status") == string(store.JobOrphaned) {
					d.OrphanedJobs += value
				}
			case "remote_mcp_agent_pending_results":
				d.PendingResults += value
			}
		}
	}
	// Async jobs waiting for a human approval are reported on the approvals card.
	d.ActiveJobs -= d.PendingAsync
}

func (d *dashboardStats) tool(name string, hub bool) *dashboardTool {
	if d.tools[name] == nil {
		d.tools[name] = &dashboardTool{Name: name, Hub: hub}
	}
	return d.tools[name]
}

func (d *dashboardStats) job(status string) *dashboardJob {
	if d.jobs[status] == nil {
		d.jobs[status] = &dashboardJob{Status: status}
	}
	return d.jobs[status]
}

func (d *dashboardStats) history(results []store.DashboardOutcome) {
	auth := make(map[string]dashboardMetrics)
	for _, row := range results {
		count := float64(row.Calls)
		source, reason := row.Source, row.Reason
		if row.Status != "" {
			outcome := telemetry.ClassifyJob(string(row.Status), row.ErrorCode)
			source, reason = outcome.Source, outcome.Reason
		}
		if registration := row.Registration; registration != nil {
			switch {
			case row.Hub:
				d.DeviceStats.HubCalls += count
			case *registration == "":
				d.DeviceStats.UnattributedCalls += count
			default:
				m := d.devices[*registration]
				var result dashboardBuckets
				m.Calls += count
				m.ExceptionCalls += result.record(source, reason, count)
				m.OK += result.OK
				m.NonzeroExit += result.NonzeroExit
				m.Truncated += float64(row.Truncated)
				m.P95MS = row.ScopeP95MS
				if row.Status == store.JobFailed {
					m.FailedJobs += count
				}
			}
			continue
		}
		if row.Status != "" {
			job := d.job(string(row.Status))
			job.Completions += count
			job.P95MS = row.StatusP95MS
		}
		tool := d.tool(row.ToolName, row.Hub)
		exceptions := tool.add(source, reason, count)
		tool.Truncated += float64(row.Truncated)
		tool.P95MS = row.ToolP95MS
		m := auth[row.AuthType]
		m.add(source, reason, count)
		m.Truncated += float64(row.Truncated)
		m.P95MS = row.AuthP95MS
		auth[row.AuthType] = m
		d.Totals.P95MS = row.ScopeP95MS
		// Retention and cleanup can erase whole intervals. No retained samples is not a measured zero.
		bucket := &d.History.Buckets[row.Bucket]
		if bucket.Calls == nil {
			bucket.Calls, bucket.ExceptionCalls = new(float64), new(float64)
		}
		*bucket.Calls += count
		*bucket.ExceptionCalls += exceptions
	}
	d.AuthStats = make([]dashboardAuth, 0, len(auth))
	for kind, metrics := range auth {
		d.AuthStats = append(d.AuthStats, dashboardAuth{AuthType: kind, dashboardMetrics: metrics})
	}
	slices.SortFunc(d.AuthStats, func(a, b dashboardAuth) int { return strings.Compare(a.AuthType, b.AuthType) })
}

func (d *dashboardStats) startupMetrics(families []*dto.MetricFamily) {
	durations := make(map[string][]*dto.Histogram)
	recordToolSample := func(m *dto.Metric, name string, hub bool) {
		if count := m.GetCounter().GetValue(); count > 0 {
			d.tool(name, hub).Truncated += count
		}
		if h := m.GetHistogram(); h.GetSampleCount() > 0 {
			durations[name] = append(durations[name], h)
		}
	}
	for _, family := range families {
		for _, m := range family.GetMetric() {
			name := dashboardLabel(m, "tool")
			count := m.GetCounter().GetValue()
			switch family.GetName() {
			case "remote_mcp_mcp_tool_calls_total":
				if !d.includeHub || name == "" || device.ValidPATAllowedTool(name) || count == 0 {
					continue
				}
				outcome := dashboardLabel(m, "outcome")
				if d.mode == store.ExecutionAsync {
					continue
				}
				tool := d.tool(name, true)
				tool.Calls += count
				switch outcome {
				case device.StatusOK:
					tool.OK += count
				case device.StatusUnavailable, device.StatusInternalError:
					tool.PlatformFailure += count
				case device.StatusToolError:
					tool.Unclassified += count
				default:
					tool.Other += count
				}
			case "remote_mcp_execution_outcomes_total":
				if name == "" || count == 0 {
					continue
				}
				source, reason := dashboardLabel(m, "source"), dashboardLabel(m, "reason")
				switch dashboardLabel(m, "mode") {
				case "sync":
					if !device.ValidPATAllowedTool(name) {
						continue
					}
					if d.mode != store.ExecutionAsync {
						d.tool(name, false).add(source, reason, count)
					}
				case "async":
					if d.mode != store.ExecutionSync {
						d.tool(name, false).add(source, reason, count)
					}
				}
			case "remote_mcp_mcp_tool_results_truncated_total", "remote_mcp_mcp_tool_call_duration_seconds":
				hub := !device.ValidPATAllowedTool(name)
				if d.mode != store.ExecutionAsync && (!hub || d.includeHub) {
					recordToolSample(m, name, hub)
				}
			case "remote_mcp_jobs_results_truncated_total", "remote_mcp_jobs_tool_duration_seconds":
				if d.mode != store.ExecutionSync {
					recordToolSample(m, name, false)
				}
			case "remote_mcp_jobs_completed_total":
				if d.mode != store.ExecutionSync && count > 0 {
					d.job(dashboardLabel(m, "status")).Completions += count
				}
			case "remote_mcp_jobs_duration_seconds":
				if d.mode != store.ExecutionSync && m.GetHistogram().GetSampleCount() > 0 {
					d.job(dashboardLabel(m, "status")).dashboardLatency = dashboardP95(m.GetHistogram())
				}
			}
		}
	}
	var overall []*dto.Histogram
	for name, tool := range d.tools {
		tool.dashboardLatency = dashboardP95(durations[name]...)
		if tool.Calls > 0 {
			overall = append(overall, durations[name]...)
		}
	}
	d.Totals.dashboardLatency = dashboardP95(overall...)
}

func dashboardLabel(metric *dto.Metric, name string) string {
	for _, label := range metric.GetLabel() {
		if label.GetName() == name {
			return label.GetValue()
		}
	}
	return ""
}

func platformFailure(source, reason string) bool {
	return source == "hub" && (reason == device.StatusUnavailable || reason == device.StatusInternalError) || source == "executor" && reason == device.StatusPanic
}

func (b *dashboardMetrics) add(source, reason string, count float64) float64 {
	b.Calls += count
	return b.record(source, reason, count)
}

// record applies the same outcome partition to all dashboard dimensions.
func (b *dashboardBuckets) record(source, reason string, count float64) float64 {
	switch {
	case source == "none" && reason == device.StatusOK:
		b.OK += count
		return 0
	case source == "command" && reason == device.StatusNonzeroExit:
		b.NonzeroExit += count
		return 0
	case source == "executor" && reason == device.StatusTimeout:
		b.ExecutorTimeout += count
	case source == "executor" && reason == device.StatusCancelled:
		b.ExecutorCancelled += count
	case platformFailure(source, reason):
		b.PlatformFailure += count
	case (source == "executor" || source == "unknown") && reason == device.StatusToolError:
		b.Unclassified += count
	default:
		b.Other += count
	}
	return count
}

func dashboardP95(histograms ...*dto.Histogram) dashboardLatency {
	var count uint64
	for _, histogram := range histograms {
		count += histogram.GetSampleCount()
	}
	if count == 0 {
		return dashboardLatency{}
	}
	// ceil(0.95 * count), without rounding large integer counts through a float.
	target := count - count/20
	var maxBucketMS float64
	// Synchronous and asynchronous tool histograms share the same bucket boundaries.
	for i, bucket := range histograms[0].GetBucket() {
		upper := bucket.GetUpperBound()
		if math.IsInf(upper, 0) || math.IsNaN(upper) {
			break
		}
		maxBucketMS = upper * 1000
		var cumulative uint64
		for _, histogram := range histograms {
			cumulative += histogram.GetBucket()[i].GetCumulativeCount()
		}
		if cumulative >= target {
			return dashboardLatency{P95UpperMS: &maxBucketMS}
		}
	}
	return dashboardLatency{P95Overflow: true, P95MaxBucketMS: &maxBucketMS}
}
