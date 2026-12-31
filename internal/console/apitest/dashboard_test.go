package apitest

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/prometheus/client_golang/prometheus"
)

type dashboardHistory struct {
	FinishedFrom, FinishedTo string
	Buckets                  []struct {
		From, To              time.Time
		Calls, ExceptionCalls *int
	}
}

type dashboardDeviceMetrics struct {
	Calls, OK, NonzeroExit, ExceptionCalls, Truncated, FailedJobs int
	P95MS                                                         *int
}

type dashboardAuthMetrics struct {
	AuthType                                                                string
	Calls, OK, NonzeroExit, PlatformFailure, Unclassified, Truncated, P95MS int
}

type dashboardDeviceIdentity struct {
	DeviceID, OwnerUserID, Generation string
}

type dashboardDevicesResponse struct {
	DeviceStatsAvailable        bool
	TotalDevices, RetentionDays int
	DeviceStats                 struct {
		Selected                    *dashboardDeviceIdentity
		UnattributedCalls, HubCalls int
		Devices                     []struct {
			dashboardDeviceIdentity
			OwnerDisplayName, Status string
			Metrics                  *dashboardDeviceMetrics
		}
	}
	History   dashboardHistory
	Totals    dashboardDeviceMetrics
	AuthStats []dashboardAuthMetrics
	Tools     []struct {
		Name         string
		Calls, P95MS int
	}
	Jobs []struct {
		Status             string
		Completions, P95MS int
	}
}

func TestDashboardDeviceSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	registry := prometheus.NewRegistry()
	online := prometheus.NewGauge(prometheus.GaugeOpts{Name: "remote_mcp_tunnel_devices_online", Help: "Connected devices."})
	registry.MustRegister(online)
	online.Set(99) // A separately sampled connection gauge cannot partition the registered devices.
	f := newFixture(t, func(cfg *console.Config) { cfg.Metrics = registry })
	testutil.NoError(t, f.db.InitializeExecutionRetention(ctx, store.ExecutionRetention{RetentionDays: 5, MaxRetainedJobs: 100}))
	token, _ := f.create(t, "alice-pc", "Alice's host")
	_, err := f.db.CreateDeviceOwned(ctx, "bob-pc", "Bob's host", f.bobID)
	testutil.NoError(t, err)
	_, err = f.db.CreateDeviceOwned(ctx, "disabled-pc", "Disabled host", f.bobID)
	testutil.NoError(t, err)
	testutil.NoError(t, f.db.SetDeviceEnabled(ctx, "disabled-pc", false))
	server := httptest.NewServer(f.manager.Handler())
	t.Cleanup(server.Close)
	f.connectDevice(t, ctx, server, token, testDeviceRegistration("alice-pc", "/workspace", "/bin/sh"))

	type counts struct{ TotalDevices, OnlineDevices, OfflineDevices, DisabledDevices int }
	check := func(query string, want counts) {
		t.Helper()
		res := f.request(http.MethodGet, "/api/admin/dashboard"+query, nil, acceptJSON)
		if got := decodeJSON[counts](t, res, http.StatusOK); got != want {
			t.Errorf("device distribution = %+v, want %+v", got, want)
		}
		testutil.Require(t, strings.Contains(res.Body.String(), `"deviceStatsAvailable":true`), "device comparison capability was not advertised")
		for _, secret := range []string{`"deviceStats":`, "alice-pc", "bob-pc", "disabled-pc", f.aliceID, f.bobID, token} {
			testutil.Require(t, !strings.Contains(res.Body.String(), secret), "device identity leaked in dashboard")
		}
	}
	check("", counts{3, 1, 1, 1})
	check("?window=7d&mode=async", counts{3, 1, 1, 1})
	check("?devices=false", counts{3, 1, 1, 1})
	const path = "/api/admin/dashboard?devices=true"
	requireStatus(t, f.request(http.MethodGet, path, nil, acceptJSON, asBob), http.StatusForbidden)
	res := f.request(http.MethodGet, path, nil, acceptJSON)
	data := decodeJSON[dashboardDevicesResponse](t, res, http.StatusOK)
	if !data.DeviceStatsAvailable || data.RetentionDays != 5 || len(data.DeviceStats.Devices) != 3 || data.DeviceStats.Selected != nil {
		t.Fatalf("startup device roster = %+v", data)
	}
	for _, row := range data.DeviceStats.Devices {
		var status, owner, name string
		switch row.DeviceID {
		case "alice-pc":
			status, owner, name = "online", f.aliceID, "alice"
		case "bob-pc":
			status, owner, name = "offline", f.bobID, "bob"
		case "disabled-pc":
			status, owner, name = "disabled", f.bobID, "bob"
		default:
			t.Fatalf("unexpected registration: %+v", row)
		}
		if row.Status != status || row.OwnerUserID != owner || row.OwnerDisplayName != name || row.Generation == "" || row.Metrics != nil {
			t.Fatalf("device row = %+v", row)
		}
	}
	for _, private := range []string{token, "/workspace", "/bin/sh", "tokenHash", "Alice's host", "Bob's host", "Disabled host", `"metrics"`} {
		testutil.Require(t, !strings.Contains(res.Body.String(), private), "startup roster exposed private fields or fabricated metrics")
	}
	testutil.Require(t, strings.Contains(f.logs.String(), "console.audit.dashboard_devices"), "missing roster access audit")
	_, err = f.db.RotateDeviceToken(ctx, "alice-pc")
	testutil.NoError(t, err)
	check("", counts{3, 0, 2, 1})
}

func TestDashboardHistoryWindowsAndModes(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Add(time.Minute)
	f := newFixture(t, func(cfg *console.Config) {
		cfg.Metrics = prometheus.NewRegistry()
		cfg.Now = func() time.Time { return now }
		cfg.StartedAt = now.Add(-time.Hour)
	})
	f.create(t, "pc", "Primary host")
	grant := f.issueGrant(t, "dashboard", true)
	testutil.NoError(t, f.db.SetToolPolicies(ctx, "pc", map[string]string{"run_command": "allow"}))
	job := createConsoleJob(t, f, grant, "pc", "run_command", "job_dashboard")
	started, err := f.db.StartJob(ctx, job.ID, job.DeviceID, 1)
	testutil.NoError(t, err)
	raw := json.RawMessage(`{"value":{"stdout":"private-output\u0000"},"meta":{"truncated":true,"exit_code":1}}`)
	_, changed, err := f.db.CompleteJob(ctx, job.ID, store.JobCompletion{
		OwnerUserID: started.OwnerUserID, DeviceID: started.DeviceID, DeviceTokenHash: started.DeviceTokenHash,
		Status: store.JobFailed, IsError: true, ErrorCode: "nonzero_exit", ExitCode: new(1), ExecMS: new(int64(9300)),
		ResultJSON: raw, ResultBytes: int64(len(raw)),
	})
	testutil.NoError(t, err)
	testutil.Require(t, changed, "job did not finish")
	createConsoleJob(t, f, grant, "pc", "search_files", "job_still_queued")
	call := store.ToolCall{
		OwnerUserID: f.bobID, AuthType: "pat", DeviceID: "bob-pc", ClientID: "private-client", ToolName: "run_command",
		CreatedAt: now.Add(-24 * time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	for i := int64(1); i <= 19; i++ {
		call.ID, call.DurationMS = fmt.Sprintf("call_%d", i), i
		call.Truncated = i == 1
		switch i {
		case 1:
			call.OutcomeSource, call.OutcomeReason = "hub", "unavailable"
		case 2:
			call.OutcomeSource, call.OutcomeReason = "command", "nonzero_exit"
		default:
			call.OutcomeSource, call.OutcomeReason = "none", "ok"
		}
		testutil.NoError(t, f.db.InsertToolCall(ctx, call))
	}
	call.ID, call.DeviceID, call.ToolName = "call_ping", "", "ping"
	testutil.NoError(t, f.db.InsertToolCall(ctx, call))
	call.ID, call.DeviceID, call.ToolName, call.CreatedAt = "call_old", "bob-pc", "read_file", now.Add(-48*time.Hour)
	call.DurationMS = 50000
	testutil.NoError(t, f.db.InsertToolCall(ctx, call))
	call.ID, call.ToolName, call.CreatedAt, call.ExpiresAt = "call_expired", "write_file", now.Add(-time.Hour), now
	testutil.NoError(t, f.db.InsertToolCall(ctx, call))

	type toolRow struct {
		Name                                                      string
		Hub                                                       bool
		Calls, OK, NonzeroExit, PlatformFailure, Truncated, P95MS int
	}
	type totals struct {
		Calls, OK, NonzeroExit, ExceptionCalls, Truncated, P95MS int
	}
	type snapshot struct {
		SampledAt, ProcessStartedAt          time.Time
		Totals                               totals
		History                              *dashboardHistory
		PlatformFailureCalls, ExceptionCalls int
		Tools                                []toolRow
		AuthStats                            []dashboardAuthMetrics
		Jobs                                 []struct {
			Status             string
			Completions, P95MS int
		}
	}
	const path = "/api/admin/dashboard"
	requireStatus(t, f.request(http.MethodGet, path+"?window=24h", nil, acceptJSON, asBob), http.StatusForbidden)
	res := f.request(http.MethodGet, path, nil, acceptJSON)
	startup := decodeJSON[snapshot](t, res, http.StatusOK)
	testutil.Require(t, res.Header().Get("Content-Type") == "application/json", "unexpected dashboard content type")
	testutil.Require(t, startup.SampledAt.Equal(now) && startup.ProcessStartedAt.Equal(now.Add(-time.Hour)), "incorrect sample timestamps")
	testutil.Require(t, len(startup.Tools) == 0 && len(startup.Jobs) == 0 && startup.Totals == (totals{}) && startup.History == nil, "startup read persisted history")
	testutil.Require(t, !strings.Contains(res.Body.String(), `"authStats":`), "startup metrics cannot distinguish auth types")
	oauth := dashboardAuthMetrics{AuthType: "oauth", Calls: 1, NonzeroExit: 1, Truncated: 1, P95MS: 9300}
	pat := dashboardAuthMetrics{AuthType: "pat", Calls: 19, OK: 17, NonzeroExit: 1, PlatformFailure: 1, Truncated: 1, P95MS: 19}
	for _, tc := range []struct {
		query                    string
		want                     toolRow
		totals                   totals
		tools, statuses, buckets int
		step                     time.Duration
		auth                     []dashboardAuthMetrics
	}{
		// The single long job is above the 95th percentile of all 20 samples.
		{"window=24h", toolRow{Name: "run_command", Calls: 20, OK: 17, NonzeroExit: 2, PlatformFailure: 1, Truncated: 2, P95MS: 19},
			totals{20, 17, 2, 1, 2, 19}, 1, 1, 24, time.Hour, []dashboardAuthMetrics{oauth, pat}},
		{"window=24h&mode=async", toolRow{Name: "run_command", Calls: 1, NonzeroExit: 1, Truncated: 1, P95MS: 9300},
			totals{1, 0, 1, 0, 1, 9300}, 1, 1, 24, time.Hour, []dashboardAuthMetrics{oauth}},
		{"window=7d&mode=sync&includeHub=true", toolRow{Name: "run_command", Calls: 19, OK: 17, NonzeroExit: 1, PlatformFailure: 1, Truncated: 1, P95MS: 19},
			totals{21, 19, 1, 1, 1, 19}, 3, 0, 7, 24 * time.Hour,
			[]dashboardAuthMetrics{{AuthType: "pat", Calls: 21, OK: 19, NonzeroExit: 1, PlatformFailure: 1, Truncated: 1, P95MS: 19}}},
	} {
		t.Run(tc.query, func(t *testing.T) {
			res := f.request(http.MethodGet, path+"?"+tc.query, nil, acceptJSON)
			data := decodeJSON[snapshot](t, res, http.StatusOK)
			if !slices.Equal(data.AuthStats, tc.auth) {
				t.Errorf("auth stats = %+v, want %+v", data.AuthStats, tc.auth)
			}
			if data.Totals != tc.totals || data.PlatformFailureCalls != tc.want.PlatformFailure || data.ExceptionCalls != tc.totals.ExceptionCalls || len(data.Tools) != tc.tools || len(data.Jobs) != tc.statuses {
				t.Fatalf("history = %+v", data)
			}
			from := now.Add(-tc.step * time.Duration(tc.buckets))
			h := data.History
			if h == nil || h.FinishedFrom != from.Format(time.RFC3339Nano) || h.FinishedTo != now.Format(time.RFC3339Nano) || len(h.Buckets) != tc.buckets {
				t.Fatalf("history window = %+v", h)
			}
			var calls, exceptions int
			for i, bucket := range h.Buckets {
				start := from.Add(time.Duration(i) * tc.step)
				if !bucket.From.Equal(start) || !bucket.To.Equal(start.Add(tc.step)) || (bucket.Calls == nil) != (bucket.ExceptionCalls == nil) {
					t.Fatalf("bucket %d = %+v", i, bucket)
				}
				if bucket.Calls != nil {
					calls += *bucket.Calls
					exceptions += *bucket.ExceptionCalls
				}
			}
			if calls != tc.totals.Calls || exceptions != tc.totals.ExceptionCalls {
				t.Errorf("time buckets sum to %d calls and %d exceptions, want %+v", calls, exceptions, tc.totals)
			}
			if len(data.Jobs) != 0 && (data.Jobs[0].Status != "failed" || data.Jobs[0].Completions != 1 || data.Jobs[0].P95MS != 9300) {
				t.Errorf("status distribution = %+v", data.Jobs)
			}
			byName := make(map[string]toolRow)
			for _, tool := range data.Tools {
				byName[tool.Name] = tool
			}
			if byName["run_command"] != tc.want || tc.tools == 3 && (!byName["ping"].Hub || byName["read_file"].Calls != 1) {
				t.Errorf("tools = %+v", data.Tools)
			}
			for _, secret := range []string{"private-output", "private-job-argument", "private-client", "bob-pc", "job_dashboard", f.bobID} {
				if strings.Contains(res.Body.String(), secret) {
					t.Fatalf("dashboard returned private metadata %q", secret)
				}
			}
		})
	}
}

func TestDashboardTimeBucketBoundaries(t *testing.T) {
	now := time.Now().UTC()
	f := newFixture(t, func(cfg *console.Config) {
		cfg.Metrics = prometheus.NewRegistry()
		cfg.Now = func() time.Time { return now }
	})
	const path = "/api/admin/dashboard?window=24h&mode=sync"
	type snapshot struct {
		Totals struct {
			Calls, ExceptionCalls int
			P95MS                 *int
		}
		History dashboardHistory
	}
	res := f.request(http.MethodGet, path, nil, acceptJSON)
	empty := decodeJSON[snapshot](t, res, http.StatusOK)
	if empty.Totals.Calls != 0 || empty.Totals.P95MS != nil || len(empty.History.Buckets) != 24 ||
		strings.Count(res.Body.String(), `"calls":null`) != 24 || strings.Count(res.Body.String(), `"exceptionCalls":null`) != 24 {
		t.Fatalf("empty intervals must be explicitly unknown: %s", res.Body)
	}
	from := now.Add(-24 * time.Hour)
	for i, at := range []time.Time{from.Add(-time.Nanosecond), from, from.Add(time.Hour - time.Nanosecond), from.Add(time.Hour), now, now.Add(time.Nanosecond)} {
		call := store.ToolCall{
			ID: fmt.Sprintf("call_edge_%d", i), OwnerUserID: f.aliceID, AuthType: "pat", DeviceID: "pc", ToolName: "run_command",
			CreatedAt: at, ExpiresAt: now.Add(time.Hour), OutcomeSource: "none", OutcomeReason: "ok",
		}
		if at.Equal(from.Add(time.Hour)) {
			call.OutcomeSource, call.OutcomeReason = "executor", "timeout"
		}
		testutil.NoError(t, f.db.InsertToolCall(t.Context(), call))
	}
	data := decodeJSON[snapshot](t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusOK)
	if data.Totals.Calls != 4 || data.Totals.ExceptionCalls != 1 || data.Totals.P95MS == nil || *data.Totals.P95MS != 0 {
		t.Fatalf("window totals = %+v", data.Totals)
	}
	for _, want := range []struct{ index, calls, exceptions int }{{0, 2, 0}, {1, 1, 1}, {23, 1, 0}} {
		b := data.History.Buckets[want.index]
		if b.Calls == nil || *b.Calls != want.calls || b.ExceptionCalls == nil || *b.ExceptionCalls != want.exceptions {
			t.Errorf("bucket %d = %+v, want %+v", want.index, b, want)
		}
	}
}

func TestDashboardFailedJobsDrillDown(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t, func(cfg *console.Config) { cfg.Metrics = prometheus.NewRegistry() })
	f.create(t, "pc", "Primary host")
	grant := f.issueGrant(t, "dashboard-audit", true)
	fail := func(id string) {
		t.Helper()
		job := createConsoleJob(t, f, grant, "pc", "search_files", id)
		started, err := f.db.StartJob(ctx, job.ID, job.DeviceID, 1)
		testutil.NoError(t, err)
		_, changed, err := f.db.CompleteJob(ctx, id, store.JobCompletion{
			OwnerUserID: started.OwnerUserID, DeviceID: started.DeviceID, DeviceTokenHash: started.DeviceTokenHash,
			Status: store.JobFailed, IsError: true, ErrorCode: "tool_error",
		})
		testutil.NoError(t, err)
		testutil.Require(t, changed, "job did not finish")
	}
	fail("job_observed")
	res := f.request(http.MethodGet, "/api/admin/dashboard?window=24h&mode=async", nil, acceptJSON)
	data := decodeJSON[struct {
		Totals  struct{ Calls, ExceptionCalls int }
		History dashboardHistory
		Jobs    []struct {
			Status      string
			Completions int
		}
	}](t, res, http.StatusOK)
	if data.Totals.Calls != 1 || data.Totals.ExceptionCalls != 1 || len(data.Jobs) != 1 || data.Jobs[0].Status != "failed" ||
		data.Jobs[0].Completions != 1 || strings.Contains(res.Body.String(), "p95Ms") {
		t.Fatalf("failure without an execution duration = %s", res.Body)
	}
	fail("job_after_snapshot")
	path := "/api/admin/audit/jobs?mode=async&page=1&status=" + data.Jobs[0].Status +
		"&finishedFrom=" + data.History.FinishedFrom + "&finishedTo=" + data.History.FinishedTo
	audit := decodeJSON[struct {
		FinishedFrom, FinishedTo string
		Total                    int
		Jobs                     []struct{ ID string }
	}](t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusOK)
	if audit.FinishedFrom != data.History.FinishedFrom || audit.FinishedTo != data.History.FinishedTo ||
		audit.Total != data.Jobs[0].Completions || len(audit.Jobs) != 1 || audit.Jobs[0].ID != "job_observed" {
		t.Errorf("audit no longer matches the dashboard snapshot: %+v", audit)
	}
}

func TestDashboardDeviceAttributionAndScopedAudit(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t, func(cfg *console.Config) { cfg.Metrics = prometheus.NewRegistry() })
	f.create(t, "pc", "Retired host")
	alice := f.issueGrant(t, "device-alice", true)
	bob := f.issueGrantFor(t, "device-bob", true, f.bobID)
	fail := func(grant store.Grant, id, device, tool, code string, ms int64) {
		t.Helper()
		job := createConsoleJob(t, f, grant, device, tool, id)
		started, err := f.db.StartJob(ctx, id, device, 1)
		testutil.NoError(t, err)
		out := json.RawMessage(`{"value":"private-output","meta":{"truncated":true}}`)
		var exitCode *int
		if code == "nonzero_exit" {
			exitCode = new(1)
		}
		_, changed, err := f.db.CompleteJob(ctx, job.ID, store.JobCompletion{
			OwnerUserID: started.OwnerUserID, DeviceID: started.DeviceID, DeviceTokenHash: started.DeviceTokenHash,
			Status: store.JobFailed, IsError: true, ErrorCode: code, ExitCode: exitCode, ExecMS: &ms, ResultJSON: out, ResultBytes: int64(len(out)),
		})
		testutil.NoError(t, err)
		testutil.Require(t, changed, "job did not finish")
	}
	retired, err := f.db.Device(ctx, "pc")
	testutil.NoError(t, err)
	fail(alice, "job_retired", "pc", "run_command", "nonzero_exit", 85000)
	testutil.NoError(t, f.db.DeleteDeviceOwned(ctx, "pc", f.aliceID))
	f.create(t, "pc", "New host")
	current, err := f.db.Device(ctx, "pc")
	testutil.NoError(t, err)
	_, err = f.db.CreateDeviceOwned(ctx, "other", "Other host", f.bobID)
	testutil.NoError(t, err)
	f.create(t, "idle", "No calls")
	testutil.NoError(t, f.db.SetDeviceEnabled(ctx, "idle", false))
	for i := 1; i <= 19; i++ {
		fail(alice, fmt.Sprintf("job_current_%d", i), "pc", "run_command", "nonzero_exit", int64(i))
	}
	fail(alice, "job_current_slow", "pc", "search_files", "tool_error", 90000)
	fail(bob, "job_other", "other", "search_files", "tool_error", 65000)
	now := time.Now().UTC()
	for _, call := range []struct {
		id, device, owner, tool string
		at, expires             time.Time
	}{
		{"old", "pc", f.aliceID, "read_file", current.CreatedAt.Add(-time.Nanosecond), now.Add(time.Hour)},
		{"other_owner", "pc", f.bobID, "read_file", now, now.Add(time.Hour)},
		{"deleted", "removed", f.aliceID, "read_file", now, now.Add(time.Hour)},
		{"mine", "pc", f.aliceID, "read_file", current.CreatedAt, now.Add(time.Hour)},
		{"foreign", "other", f.bobID, "read_file", now, now.Add(time.Hour)},
		{"hub", "", f.aliceID, "ping", now, now.Add(time.Hour)},
		{"expired", "pc", f.aliceID, "read_file", now.Add(-time.Nanosecond), now},
	} {
		testutil.NoError(t, f.db.InsertToolCall(ctx, store.ToolCall{
			ID: "call_" + call.id, OwnerUserID: call.owner, AuthType: "pat", DeviceID: call.device, ToolName: call.tool,
			DurationMS: 30, CreatedAt: call.at, ExpiresAt: call.expires, OutcomeSource: "none", OutcomeReason: "ok",
		}))
	}
	const path = "/api/admin/dashboard?devices=true&"
	get := func(query string) dashboardDevicesResponse {
		t.Helper()
		res := f.request(http.MethodGet, path+query, nil, acceptJSON)
		for _, secret := range []string{"private-output", "private-job-argument", current.TokenHash, "job_current_slow", retired.Generation, "removed"} {
			testutil.Require(t, !strings.Contains(res.Body.String(), secret), "historical or private metadata leaked in roster")
		}
		return decodeJSON[dashboardDevicesResponse](t, res, http.StatusOK)
	}
	all := get("window=7d&mode=all&includeHub=true")
	if all.TotalDevices != 3 || len(all.DeviceStats.Devices) != 3 || all.Totals.Calls != 28 ||
		all.DeviceStats.HubCalls != 1 || all.DeviceStats.UnattributedCalls != 4 || all.DeviceStats.Selected != nil {
		t.Fatalf("unexpected attribution: %+v", all)
	}
	for _, row := range all.DeviceStats.Devices {
		m := row.Metrics
		testutil.Require(t, m != nil, "history omitted registered device metrics")
		switch row.DeviceID {
		case "pc":
			if m.Calls != 21 || m.OK != 1 || m.NonzeroExit != 19 || m.ExceptionCalls != 1 || m.FailedJobs != 20 ||
				m.Truncated != 20 || m.P95MS == nil || *m.P95MS != 30 {
				t.Errorf("device totals across tools and modes = %+v", m)
			}
		case "other":
			if m.Calls != 2 || m.FailedJobs != 1 || m.ExceptionCalls != 1 || m.OK != 1 || m.P95MS == nil || *m.P95MS != 65000 {
				t.Errorf("other user's device = %+v", m)
			}
		case "idle":
			if row.Status != "disabled" || *m != (dashboardDeviceMetrics{}) {
				t.Errorf("device without calls = %+v", row)
			}
			empty := get("window=7d&device=idle&userId=" + row.OwnerUserID + "&generation=" + row.Generation)
			if empty.DeviceStats.Selected == nil || empty.DeviceStats.Selected.DeviceID != "idle" ||
				empty.AuthStats == nil || len(empty.AuthStats) != 0 ||
				empty.Totals != (dashboardDeviceMetrics{}) || len(empty.Jobs) != 0 || len(empty.Tools) != 0 || len(empty.History.Buckets) != 7 {
				t.Errorf("empty selection widened to the whole instance: %+v", empty)
			}
			for _, bucket := range empty.History.Buckets {
				testutil.Require(t, bucket.Calls == nil && bucket.ExceptionCalls == nil, "empty selection invented a measurement")
			}
		default:
			t.Fatalf("unexpected device: %+v", row)
		}
	}
	const window = "window=24h&mode=async"
	async := get(window)
	if async.Totals.Calls != 22 || async.DeviceStats.UnattributedCalls != 1 || async.DeviceStats.HubCalls != 0 {
		t.Fatalf("unexpected async device attribution: %+v", async.DeviceStats)
	}
	for _, row := range async.DeviceStats.Devices {
		if row.DeviceID == "pc" && (row.Metrics.Calls != 20 || row.Metrics.FailedJobs != 20 || row.Metrics.ExceptionCalls != 1 ||
			row.Metrics.P95MS == nil || *row.Metrics.P95MS != 19) {
			t.Fatalf("failed ranking omitted records beyond the first page: %+v", row.Metrics)
		}
	}
	scope := "&device=pc&userId=" + f.aliceID + "&generation=" + current.Generation
	selected := get(window + scope)
	if !slices.Equal(selected.AuthStats, []dashboardAuthMetrics{{AuthType: "oauth", Calls: 20, NonzeroExit: 19, Unclassified: 1, Truncated: 20, P95MS: 19}}) {
		t.Errorf("auth stats outside selected registration: %+v", selected.AuthStats)
	}
	want := dashboardDeviceIdentity{"pc", f.aliceID, current.Generation}
	if selected.DeviceStats.Selected == nil || *selected.DeviceStats.Selected != want || selected.TotalDevices != 3 ||
		len(selected.DeviceStats.Devices) != 3 || selected.DeviceStats.HubCalls != 0 || selected.DeviceStats.UnattributedCalls != 0 ||
		selected.Totals.Calls != 20 || selected.Totals.NonzeroExit != 19 || selected.Totals.ExceptionCalls != 1 ||
		selected.Totals.Truncated != 20 || selected.Totals.P95MS == nil || *selected.Totals.P95MS != 19 ||
		len(selected.Tools) != 2 || selected.Tools[0].Name != "run_command" || selected.Tools[0].Calls != 19 ||
		selected.Tools[1].Name != "search_files" || selected.Tools[1].P95MS != 90000 ||
		len(selected.Jobs) != 1 || selected.Jobs[0].Status != "failed" || selected.Jobs[0].Completions != 20 || selected.Jobs[0].P95MS != 19 {
		t.Fatalf("device history did not rescope all metrics: %+v", selected)
	}
	for _, row := range selected.DeviceStats.Devices {
		testutil.Require(t, row.Metrics == nil, "single-device response mixed global rankings and selected metrics")
	}
	last := selected.History.Buckets[23]
	if last.Calls == nil || *last.Calls != 20 || last.ExceptionCalls == nil || *last.ExceptionCalls != 1 {
		t.Fatalf("selected time bucket = %+v", last)
	}
	syncOnly := get("window=7d&mode=sync" + scope)
	if syncOnly.Totals.Calls != 1 || syncOnly.Totals.OK != 1 || len(syncOnly.Jobs) != 0 ||
		len(syncOnly.Tools) != 1 || syncOnly.Tools[0].Name != "read_file" {
		t.Fatalf("scoped sync and registration cutoff = %+v", syncOnly)
	}
	auditPath := "/api/admin/audit/jobs?mode=async&page=1&status=failed" + scope +
		"&finishedFrom=" + selected.History.FinishedFrom + "&finishedTo=" + selected.History.FinishedTo
	type page struct {
		Total int
		Jobs  []struct{ ID string }
	}
	audit := decodeJSON[page](t, f.request(http.MethodGet, auditPath, nil, acceptJSON), http.StatusOK)
	if audit.Total != selected.Jobs[0].Completions || len(audit.Jobs) != 20 {
		t.Fatalf("audit totals differ from device ranking: %+v", audit)
	}
	for _, job := range audit.Jobs {
		testutil.Require(t, strings.HasPrefix(job.ID, "job_current_"), "wrong device generation entered audit")
	}
	filtered := decodeJSON[page](t, f.request(http.MethodGet, auditPath+"&q=search_files", nil, acceptJSON), http.StatusOK)
	testutil.Require(t, filtered.Total == 1 && filtered.Jobs[0].ID == "job_current_slow", "scoped search widened the audit")
	requireStatus(t, f.request(http.MethodGet, path+window+scope, nil, acceptJSON, asBob), http.StatusForbidden)
	for _, stale := range []string{
		strings.Replace(scope, f.aliceID, f.bobID, 1), strings.Replace(scope, current.Generation, retired.Generation, 1),
		strings.Replace(scope, "device=pc", "device=missing", 1),
	} {
		res := f.request(http.MethodGet, path+window+stale, nil, acceptJSON)
		problem := decodeJSON[struct{ Code string }](t, res, http.StatusConflict)
		testutil.Require(t, problem.Code == "device_changed" && !strings.Contains(res.Body.String(), current.Generation), "stale selection exposed replacement data")
	}
}
