package apitest

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
)

type consoleJobsStub struct {
	job         store.Job
	owner       string
	pending     []toolpolicy.ApprovalItem
	countErr    error
	view        jobs.View
	cursor      jobs.ProgressCursor
	decisionBy  string
	decision    bool
	cancelled   string
	invalidated [][2]string
	snapshots   [][]store.Job
}

func (s *consoleJobsStub) UserGet(_ context.Context, owner, id string, cursor jobs.ProgressCursor, _ bool) (jobs.View, error) {
	if id != s.job.ID || owner == "" || s.owner != "" && owner != s.owner {
		return jobs.View{}, jobs.ErrNotFound
	}
	s.cursor = cursor
	return s.view, nil
}
func (s *consoleJobsStub) UserCancelForActor(_ context.Context, actor store.Actor, id string) (store.Job, error) {
	owner := actor.UserID
	if owner == "" || s.owner != "" && owner != s.owner || id != s.job.ID {
		return store.Job{}, jobs.ErrNotFound
	}
	s.cancelled = id
	job := s.job
	job.Status = store.JobCancelled
	return job, nil
}
func (s *consoleJobsStub) PendingForUser(_ context.Context, owner string) ([]toolpolicy.ApprovalItem, error) {
	if owner == "" || s.owner != "" && owner != s.owner {
		return nil, nil
	}
	return s.pending, nil
}
func (s *consoleJobsStub) PendingCountForUser(_ context.Context, owner string) (int, error) {
	if owner == "" || s.owner != "" && owner != s.owner {
		return 0, nil
	}
	return len(s.pending), s.countErr
}
func (s *consoleJobsStub) InvalidateSnapshots(_ context.Context, jobs []store.Job) error {
	s.snapshots = append(s.snapshots, jobs)
	return nil
}
func (s *consoleJobsStub) RecheckPolicies(context.Context, string, map[string]string) error {
	return nil
}
func (s *consoleJobsStub) ListPendingAudit(context.Context) ([]toolpolicy.ApprovalItem, error) {
	return s.pending, nil
}
func (s *consoleJobsStub) ResolveApproval(ctx context.Context, user, id string, approve bool, source device.ApprovalSource) error {
	_, err := s.ResolveApprovalForActor(ctx, store.Actor{UserID: user}, id, approve, source)
	return err
}
func (s *consoleJobsStub) ResolveApprovalForActor(_ context.Context, actor store.Actor, id string, approve bool, source device.ApprovalSource) (toolpolicy.ApprovalItem, error) {
	user := actor.UserID
	if id != s.job.ID || len(s.pending) == 0 || user == "" || s.owner != "" && user != s.owner {
		return toolpolicy.ApprovalItem{}, store.ErrNotFound
	}
	if source != device.ApprovalHuman {
		return toolpolicy.ApprovalItem{}, store.ErrInvalid
	}
	item := s.pending[0]
	s.decisionBy, s.decision = user, approve
	s.pending = nil
	return item, nil
}
func (s *consoleJobsStub) Invalidate(_ context.Context, grant, device string) error {
	s.invalidated = append(s.invalidated, [2]string{grant, device})
	return nil
}
func (s *consoleJobsStub) InvalidateGrantDevices(_ context.Context, grant string, _ func(string) bool) error {
	s.invalidated = append(s.invalidated, [2]string{grant, "scoped"})
	return nil
}
func (s *consoleJobsStub) Wake() {}

type consoleTestJobs interface {
	console.JobService
	toolpolicy.AsyncApprovalStore
}

func attachJobs(t *testing.T, f *fixture, svc consoleTestJobs) *eventstream.Broker {
	t.Helper()
	services := asConsoleServices(f.manager, f.queue)
	services.Jobs = svc
	services.Approvals = toolpolicy.NewApprovalHub(f.queue, svc)
	events := eventstream.NewBroker(eventstream.Hooks{})
	t.Cleanup(events.Close)
	h, err := console.New(console.Config{
		Origin: origin, AgentURL: "wss://agent.example.test/agent/connect",
		Assets: fstest.MapFS{}, DebugLogs: f.debug, AuthMode: config.ConsoleAuthModeProxyHeader, Events: events,
		PasswordLimiter: testPasswordLimiter(),
	}, f.db, services, slog.New(slog.NewJSONHandler(f.logs, nil)))
	testutil.NoError(t, err)
	f.handler = h
	return events
}

func sampleConsoleJob() store.Job {
	expires := time.Now().Add(time.Minute)
	return store.Job{
		ID: "job_console", DeviceID: "pc", ToolName: "run_command", Status: store.JobPendingApproval,
		GrantID: "family", ClientID: "client", CreatedAt: time.Now(), ApprovalExpiresAt: &expires,
		TimeoutSeconds: 600, ArgsJSON: json.RawMessage(`{"command":"argument-private-marker"}`),
		ResultJSON: json.RawMessage(`{"output":"result-private-marker"}`), DeviceTokenHash: "credential-private-marker",
		TraceParent: "trace-private-marker",
	}
}

func jobApproval(job store.Job) toolpolicy.ApprovalItem {
	return toolpolicy.ApprovalItem{ID: job.ID, OwnerUserID: job.OwnerUserID, Mode: "async", DeviceID: job.DeviceID,
		ToolName: job.ToolName, ClientID: job.ClientID, GrantID: job.GrantID, Args: job.ArgsJSON, ExpiresAt: *job.ApprovalExpiresAt}
}

func TestPersonalJobsProtectOutput(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	job := sampleConsoleJob()
	createConsoleJob(t, f, f.issueGrant(t, "personal-list", true), "pc", "search_files", job.ID)
	job.OwnerUserID = f.aliceID
	job.ApprovalSource = device.ApprovalHuman
	stub := &consoleJobsStub{job: job, view: jobs.View{
		Job: job, Events: []jobs.Event{{Seq: 123, Stream: "stdout", Chunk: "event-private-marker"}},
		LastSeq: 123, StreamGeneration: "current-generation",
	}}
	attachJobs(t, f, stub)

	for _, path := range []string{"/jobs", "/api/jobs", "/api/jobs/job_console?since_seq=0"} {
		response := f.request(http.MethodGet, path, nil, func(r *http.Request) { r.Header.Del("Remote-User") })
		requireStatus(t, response, http.StatusForbidden)
		testutil.Require(t, !strings.Contains(response.Body.String(), "private-marker"), "unauthenticated response contained a job payload")
	}
	list := f.request(http.MethodGet, "/api/jobs?status=running,queued", nil, acceptJSON)
	requireStatus(t, list, http.StatusOK)
	testutil.Require(t, strings.Contains(list.Body.String(), job.ID), "multi-status list omitted queued job")
	for _, secret := range []string{"private-job-argument", "argument-private-marker", "result-private-marker", "credential-private-marker", "trace-private-marker", `"subject"`} {
		testutil.Requiref(t, !strings.Contains(list.Body.String(), secret), "job list leaked %s", secret)
	}
	response := f.request(http.MethodGet, "/api/jobs/job_console?since_seq=41&stream_generation=older-generation", nil, acceptJSON)
	data := decodeJSON[struct {
		Job              struct{ ID, OwnerUserID, OwnerDisplayName, ApprovalSource string }
		Events           []jobs.Event
		LastSeq          int64
		StreamGeneration string
		Result           json.RawMessage
	}](t, response, http.StatusOK)
	if data.Job.ID != job.ID || data.Job.OwnerUserID != f.aliceID || data.Job.OwnerDisplayName != "alice" ||
		data.Job.ApprovalSource != "human" || stub.cursor != (jobs.ProgressCursor{Seq: 41, Generation: "older-generation"}) ||
		data.LastSeq != 123 || data.StreamGeneration != "current-generation" || len(data.Events) != 1 ||
		!strings.Contains(string(data.Result), "result-private-marker") {
		t.Fatalf("job detail was incomplete: %+v", data)
	}
	for _, secret := range []string{"argument-private-marker", "credential-private-marker", "trace-private-marker"} {
		testutil.Requiref(t, !strings.Contains(response.Body.String(), secret), "job detail leaked %s", secret)
	}
	for _, path := range []string{"/api/jobs/job_console?since_seq=-1", "/api/jobs/job_console?since_seq=1&since_seq=2",
		"/api/jobs/job_console?stream_generation=" + strings.Repeat("a", 129), "/api/jobs/job_console?stream_generation=&stream_generation=bad", "/api/jobs?limit=101",
		"/api/jobs?status=running,unknown", "/api/jobs?status=running,", "/api/jobs?status=running&status=queued"} {
		requireStatus(t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusBadRequest)
	}
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/job_missing", nil, acceptJSON), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPost, "/api/jobs/job_console/cancel", struct{}{}, func(r *http.Request) { r.Header.Del("Origin") }), http.StatusForbidden)
	testutil.Require(t, stub.cancelled == "", "forbidden cancellation reached the service")
	cancel := decodeJSON[struct {
		Job        struct{ ID, Status string }
		NoticeCode string
	}](t, f.json(http.MethodPost, "/api/jobs/job_console/cancel", struct{}{}), http.StatusOK)
	if stub.cancelled != job.ID || cancel.Job.ID != job.ID || cancel.Job.Status != "cancelled" || cancel.NoticeCode != "job_cancelled" {
		t.Fatal("cancellation did not reach the service")
	}
	for _, secret := range []string{"argument-private-marker", "result-private-marker", "event-private-marker", "credential-private-marker"} {
		testutil.Requiref(t, !strings.Contains(f.logs.String(), secret), "audit log leaked %s", secret)
	}
}

func createConsoleJob(t *testing.T, f *fixture, grant store.Grant, deviceID, tool, id string) store.Job {
	t.Helper()
	ctx := t.Context()
	d, err := f.db.DeviceOwned(ctx, deviceID, grant.UserID)
	testutil.NoError(t, err)
	job, _, err := f.db.CreateJob(ctx, store.Job{
		ID: id, DeviceID: deviceID, ToolName: tool, OwnerUserID: grant.UserID, DeviceTokenHash: d.TokenHash,
		GrantID: grant.GrantID, ClientID: grant.ClientID, UserEpoch: grant.UserEpoch, TokenEpoch: grant.Epoch,
		AuthType: "oauth", ArgsJSON: json.RawMessage(`{"path":"workspace/src","pattern":"*.go","content":"private-job-argument"}`), TimeoutSeconds: 30,
	}, store.JobCreateOptions{QueueTTL: time.Minute, RetentionTTL: time.Hour,
		MaxPending: 10, MaxActive: 10, MaxArgsBytes: 4096, MaxQueuedArgumentBytes: 4096,
		MaxPendingPerUser: 10, MaxActivePerUser: 10, MaxQueuedArgumentBytesPerUser: 4096})
	testutil.NoError(t, err)
	return job
}

func TestJobListCursorOnPersonalAndAuditRoutes(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	attachJobs(t, f, jobs.NewService(f.db, nil, jobs.Config{}))
	grant := f.issueGrant(t, "list-jobs", true)
	older := createConsoleJob(t, f, grant, "pc", "search_files", "job_a")
	newer := createConsoleJob(t, f, grant, "pc", "search_files", "job_b")
	type page struct {
		Jobs       []struct{ ID string }
		NextCursor string
	}
	for _, path := range []string{"/api/jobs?limit=1", "/api/admin/audit/jobs?limit=1&userId=" + f.aliceID} {
		path += "&device=pc&status=queued"
		first := decodeJSON[page](t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusOK)
		testutil.Requiref(t, len(first.Jobs) == 1 && first.Jobs[0].ID == newer.ID && first.NextCursor != "", "%s first page: %+v", path, first)
		last := decodeJSON[page](t, f.request(http.MethodGet, path+"&cursor="+first.NextCursor, nil, acceptJSON), http.StatusOK)
		testutil.Requiref(t, len(last.Jobs) == 1 && last.Jobs[0].ID == older.ID && last.NextCursor == "", "%s last page: %+v", path, last)
		requireStatus(t, f.request(http.MethodGet, path+"&cursor=bad", nil, acceptJSON), http.StatusBadRequest)
	}
}

func TestExecutionHistoryModesAndOwnerScope(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.create(t, "pc", "Primary host")
	svc := jobs.NewService(f.db, nil, jobs.Config{})
	attachJobs(t, f, svc)
	grant := f.issueGrant(t, "execution-records", true)
	job := createConsoleJob(t, f, grant, "pc", "search_files", "job_tied")
	call := store.ToolCall{
		ID: "call_tied", OwnerUserID: f.aliceID, DeviceID: "pc", ToolName: "run_command",
		TargetSummary: "go test ./...",
		AuthType:      "oauth", ClientID: grant.ClientID, GrantID: grant.GrantID, RequestID: "tied",
		OutcomeSource: "command", OutcomeReason: "nonzero_exit", ExitCode: new(7),
		DurationMS: 89, Truncated: true, Redacted: true,
		ResultJSON: json.RawMessage(`{"value":{"device":"pc","stdout":"sync-result-marker\n","stderr":"fail\n","exit_code":7},"meta":{"exit_code":7,"truncated":true}}`),
		CreatedAt:  job.CreatedAt, ExpiresAt: job.ExpiresAt,
	}
	hub := store.ToolCall{
		ID: "call_hub", OwnerUserID: f.aliceID, ToolName: "list_devices", AuthType: "oauth",
		ClientID: grant.ClientID, GrantID: grant.GrantID, RequestID: "hub", OutcomeSource: "none", OutcomeReason: "ok",
		ResultJSON: json.RawMessage(`{"value":{"devices":[{"id":"pc"}]}}`),
		CreatedAt:  job.CreatedAt.Add(time.Nanosecond), ExpiresAt: job.ExpiresAt,
	}
	foreign := store.ToolCall{
		ID: "call_bob", OwnerUserID: f.bobID, DeviceID: "other", ToolName: "read_file",
		AuthType: "pat", ClientID: "pat:pat_bob", GrantID: "pat:bob", RequestID: "bob",
		IsError: true, OutcomeSource: "request", OutcomeReason: "cancelled", ErrorCode: "cancelled",
		CreatedAt: job.CreatedAt.Add(-time.Nanosecond), ExpiresAt: job.ExpiresAt,
	}
	expired := call
	expired.ID, expired.RequestID = "call_expired", "expired"
	expired.CreatedAt, expired.ExpiresAt = job.CreatedAt.Add(-2*time.Hour), job.CreatedAt.Add(-time.Hour)
	for _, item := range []store.ToolCall{call, hub, foreign, expired} {
		testutil.NoError(t, f.db.InsertToolCall(ctx, item))
	}
	type row struct {
		ID, Mode, Status, AuthType, RequestID, ClientName, OwnerDisplayName string
		TargetSummary                                                       string
		OutcomeSource, OutcomeReason, ErrorCode                             string
		ExitCode, DurationMS                                                int
		Truncated, Redacted, IsError                                        bool
	}
	type page struct {
		Jobs       []row
		NextCursor string
		Page       int
		Total      *int
	}
	read := func(path string, options ...func(*http.Request)) page {
		t.Helper()
		resp := f.request(http.MethodGet, path, nil, append(options, acceptJSON)...)
		data := decodeJSON[page](t, resp, http.StatusOK)
		for _, field := range []string{"private-job-argument", "must-not-display-client-secret", "sync-result-marker", job.DeviceTokenHash, `"result"`, `"arguments"`, `"events"`} {
			testutil.Requiref(t, !strings.Contains(resp.Body.String(), field), "%s leaked %q", path, field)
		}
		return data
	}
	for _, path := range []string{"/api/jobs?", "/api/admin/audit/jobs?userId=" + f.aliceID + "&"} {
		isAudit := strings.HasPrefix(path, "/api/admin/audit/")
		defaults := read(path + "limit=10")
		testutil.Require(t, defaults.Page == 0 && defaults.Total == nil, "cursor API returned numbered metadata")
		wantAsyncTarget := "*.go in workspace/src"
		if isAudit {
			wantAsyncTarget = ""
		}
		if len(defaults.Jobs) != 1 || defaults.Jobs[0].ID != job.ID || defaults.Jobs[0].Mode != "async" || defaults.Jobs[0].TargetSummary != wantAsyncTarget {
			t.Fatalf("%s default list = %+v", path, defaults)
		}
		sync := read(path + "mode=sync")
		wantSyncTarget := call.TargetSummary
		if isAudit {
			wantSyncTarget = ""
		}
		want := row{ID: call.ID, Mode: "sync", Status: "failed", AuthType: "oauth", RequestID: "tied",
			ClientName: "Trusted <connector>", OwnerDisplayName: "alice", TargetSummary: wantSyncTarget,
			OutcomeSource: "command", OutcomeReason: "nonzero_exit", ExitCode: 7, DurationMS: 89, Truncated: true, Redacted: true}
		if len(sync.Jobs) != 1 || sync.Jobs[0] != want {
			t.Fatalf("%s sync list = %+v", path, sync)
		}
		filtered := read(path + "mode=all&includeHub=true&device=pc&status=failed")
		if len(filtered.Jobs) != 1 || filtered.Jobs[0] != want {
			t.Fatalf("%s filtered list = %+v", path, filtered)
		}
		mixed := path + "mode=all&includeHub=true&limit=1"
		cursor := ""
		for i, id := range []string{hub.ID, job.ID, call.ID} {
			result := read(mixed + cursor)
			if len(result.Jobs) != 1 || result.Jobs[0].ID != id || (result.NextCursor == "") != (i == 2) {
				t.Fatalf("%s page %d = %+v", path, i, result)
			}
			cursor = "&cursor=" + result.NextCursor
		}
		for _, query := range []string{"mode=unknown", "mode=all&mode=sync", "mode=sync&includeHub=yes", "mode=all&cursor=1:call_", "mode=sync&cursor=1:job_old"} {
			requireStatus(t, f.request(http.MethodGet, path+query, nil, acceptJSON), http.StatusBadRequest)
		}
		for _, query := range []string{
			"page=0", "page=-1", "page=1.5", "page=1&page=2", "page=1&limit=30", "page=1&cursor=1:job_old",
			"page=1&sort=created", "page=1&anchor=bogus", "page=1&anchor=job_%00", "page=1&q=%FF",
			"page=1&q=%00", "page=1&q=" + strings.Repeat("a", 129), "cursor=1:job_old&q=hidden",
		} {
			requireStatus(t, f.request(http.MethodGet, path+query, nil, acceptJSON), http.StatusBadRequest)
		}
		for _, c := range []struct {
			filter          string
			personal, audit int
		}{
			{"&q=Trusted", 2, 2},
			{"&q=trusted&includeHub=true", 3, 3},
			{"&q=NONZERO_EXIT&device=pc&status=failed", 1, 1},
			{"&q=call_tied&status=queued", 0, 0},
			{"&q=go+test", 1, 0},
			{"&q=workspace", 1, 0},
			{"&q=sync-result-marker", 0, 0},
			{"&q=private-job-argument", 0, 0},
			{"&q=call_expired", 0, 0},
			{"&q=call_bob&anchor=call_bob", 0, 0},
		} {
			want := c.personal
			if isAudit {
				want = c.audit
			}
			result := read(path + "mode=all&page=1&sort=created_desc" + c.filter)
			if result.Page != 1 || result.Total == nil || *result.Total != want ||
				result.Jobs == nil || len(result.Jobs) != want || result.NextCursor != "" {
				t.Fatalf("%s%s page/count mismatch: %+v", path, c.filter, result)
			}
			for _, item := range result.Jobs {
				if item.OwnerDisplayName != "alice" || isAudit && item.TargetSummary != "" {
					t.Fatalf("%s%s exceeded requested scope: %+v", path, c.filter, item)
				}
			}
		}
	}
	mixed := read("/api/admin/audit/jobs?mode=all")
	if len(mixed.Jobs) != 3 || mixed.Jobs[2].ID != foreign.ID || mixed.Jobs[2].OwnerDisplayName != "bob" ||
		mixed.Jobs[2].Status != "cancelled" || !mixed.Jobs[2].IsError || mixed.Jobs[2].ErrorCode != "cancelled" {
		t.Fatalf("unexpected cross-account audit: %+v", mixed)
	}
	bob := read("/api/jobs?mode=all&includeHub=true", asBob)
	testutil.Requiref(t, len(bob.Jobs) == 1 && bob.Jobs[0].ID == foreign.ID, "foreign entries in personal history: %+v", bob)
	type callDetail struct {
		Call   row
		Result json.RawMessage
	}
	readCall := func(id string, options ...func(*http.Request)) callDetail {
		t.Helper()
		resp := f.request(http.MethodGet, "/api/jobs/calls/"+id, nil, append(options, acceptJSON)...)
		return decodeJSON[callDetail](t, resp, http.StatusOK)
	}
	deviceDetail := readCall(call.ID)
	testutil.Requiref(t, deviceDetail.Call.ID == call.ID && deviceDetail.Call.TargetSummary == call.TargetSummary &&
		strings.Contains(string(deviceDetail.Result), "sync-result-marker"),
		"sync call detail = %+v", deviceDetail)
	hubDetail := readCall(hub.ID)
	testutil.Requiref(t, hubDetail.Call.ID == hub.ID && strings.Contains(string(hubDetail.Result), `"devices"`),
		"hub call detail = %+v", hubDetail)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/calls/"+call.ID, nil, acceptJSON, asBob), http.StatusNotFound)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/calls/"+expired.ID, nil, acceptJSON), http.StatusNotFound)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/calls/call_missing", nil, acceptJSON), http.StatusNotFound)
	for _, path := range []string{
		"/api/jobs/calls/job_old", "/api/jobs/calls/call_", "/api/jobs/calls/" + call.ID + "?includeHub=true",
		"/api/jobs?mode=sync&call=" + call.ID, "/api/jobs?mode=all&call=" + call.ID,
		"/api/admin/audit/jobs?mode=sync&call=" + call.ID,
	} {
		requireStatus(t, f.request(http.MethodGet, path, nil, acceptJSON), http.StatusBadRequest)
	}
	requireStatus(t, f.request(http.MethodGet, "/api/admin/audit/jobs?mode=all", nil, acceptJSON, asBob), http.StatusForbidden)
	const auditSearch = "/api/admin/audit/jobs?mode=all&page=1&q=call_tied&anchor=call_tied"
	testutil.NoError(t, f.db.SetUserRole(ctx, f.bobID, "admin"))
	auditPage := read(auditSearch, asBob)
	testutil.Require(t, len(auditPage.Jobs) == 1 && auditPage.Jobs[0].TargetSummary == "", "admin cannot read scoped metadata")
	testutil.NoError(t, f.db.SetUserRole(ctx, f.bobID, "user"))
	requireStatus(t, f.request(http.MethodGet, auditSearch, nil, acceptJSON, asBob), http.StatusForbidden)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs?mode=all&userId="+f.bobID, nil, acceptJSON), http.StatusBadRequest)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/"+call.ID, nil, acceptJSON), http.StatusBadRequest)
	requireStatus(t, f.json(http.MethodPost, "/api/jobs/"+call.ID+"/cancel", struct{}{}), http.StatusBadRequest)

	mcp := device.WithCallInfo(ctx, device.CallInfo{
		OwnerUserID: f.aliceID, AuthType: "oauth", ClientID: grant.ClientID, GrantID: grant.GrantID,
		UserEpoch: grant.UserEpoch, TokenEpoch: grant.Epoch, DeviceScope: device.AllDevicesScope(),
	})
	mcpPage, err := svc.List(mcp, jobs.Filter{Limit: 10})
	testutil.NoError(t, err)
	testutil.Requiref(t, len(mcpPage.Jobs) == 1 && mcpPage.Jobs[0].Job.ID == job.ID, "MCP list included calls: %+v", mcpPage)
	if _, err := svc.Get(mcp, call.ID, 0, false); !errors.Is(err, jobs.ErrNotFound) {
		t.Fatalf("MCP get returned %v for a synchronous call", err)
	}
}

func TestAuditJobCompletionWindowContract(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.create(t, "pc", "Primary host")
	attachJobs(t, f, jobs.NewService(f.db, nil, jobs.Config{}))
	job := createConsoleJob(t, f, f.issueGrant(t, "audit-window", true), "pc", "search_files", "job_audit_window")
	started, err := f.db.StartJob(ctx, job.ID, job.DeviceID, 1)
	testutil.NoError(t, err)
	output := json.RawMessage(`{"output":"private-result"}`)
	done, changed, err := f.db.CompleteJob(ctx, job.ID, store.JobCompletion{
		OwnerUserID: started.OwnerUserID, DeviceID: started.DeviceID, DeviceTokenHash: started.DeviceTokenHash,
		Status: store.JobFailed, IsError: true, ErrorCode: "tool_error", ResultJSON: output, ResultBytes: int64(len(output)),
	})
	testutil.NoError(t, err)
	testutil.Require(t, changed, "job did not finish")
	const route = "/api/admin/audit/jobs?"
	const page = "mode=async&page=1"
	from := done.FinishedAt.Add(-time.Nanosecond).UTC().Format(time.RFC3339Nano)
	to := done.FinishedAt.UTC().Format(time.RFC3339Nano)
	window := "&finishedFrom=" + from + "&finishedTo=" + to
	type result struct {
		FinishedFrom, FinishedTo string
		Total, Page              int
		Jobs                     []struct{ ID string }
	}
	for _, tc := range []struct {
		query string
		count int
	}{
		{"", 1},
		{"&sort=finished_desc", 1},
		{"&sort=finished_asc", 1},
		{"&includeHub=false&device=pc&status=failed,denied&userId=" + f.aliceID + "&q=search_files", 1},
		{"&status=cancelled", 0},
		{"&userId=" + f.bobID + "&anchor=" + job.ID, 0},
		{"&q=workspace", 0},
		{"&q=private-result", 0},
	} {
		res := f.request(http.MethodGet, route+page+window+tc.query, nil, acceptJSON)
		data := decodeJSON[result](t, res, http.StatusOK)
		if data.FinishedFrom != from || data.FinishedTo != to || data.Total != tc.count || data.Page != 1 ||
			len(data.Jobs) != tc.count || tc.count == 1 && data.Jobs[0].ID != job.ID {
			t.Fatalf("completion window %s: %+v", tc.query, data)
		}
		for _, private := range []string{"targetSummary", "workspace", "private-job-argument", "private-result"} {
			testutil.Requiref(t, !strings.Contains(res.Body.String(), private), "audit response leaked %s", private)
		}
	}
	const millisecondWindow = "&finishedFrom=2000-01-01T00:00:00.000Z&finishedTo=2000-01-02T00:00:00.000Z"
	empty := decodeJSON[result](t, f.request(http.MethodGet, route+page+millisecondWindow, nil, acceptJSON), http.StatusOK)
	testutil.Require(t, empty.Total == 0 && "&finishedFrom="+empty.FinishedFrom+"&finishedTo="+empty.FinishedTo == millisecondWindow,
		"empty page did not echo the exact requested timestamps")
	plain := f.request(http.MethodGet, route+page, nil, acceptJSON)
	requireStatus(t, plain, http.StatusOK)
	testutil.Require(t, !strings.Contains(plain.Body.String(), "finishedFrom") && !strings.Contains(plain.Body.String(), "finishedTo"),
		"unbounded response should omit the completion window")
	requireStatus(t, f.request(http.MethodGet, route+page+window, nil, acceptJSON, asBob), http.StatusForbidden)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs?"+page+window, nil, acceptJSON), http.StatusBadRequest)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs?"+page+"&sort=finished_desc", nil, acceptJSON), http.StatusBadRequest)
	for _, query := range []string{
		page + "&sort=finished_desc", page + "&sort=finished_asc", page + window + "&sort=finished",
		"page=1" + window, "mode=async" + window, "mode=sync&page=1" + window, "mode=all&page=1" + window,
		page + window + "&cursor=1:job_a", page + window + "&includeHub=true", page + window + "&status=running,failed",
		page + "&finishedFrom=" + from, page + "&finishedTo=" + to, page + window + "&finishedTo=" + to,
		page + "&finishedFrom=" + to + "&finishedTo=" + from, page + "&finishedFrom=" + to + "&finishedTo=" + to,
		page + "&finishedFrom=2025-02-29T00:00:00Z&finishedTo=" + to,
		page + "&finishedFrom=2025-01-01T00:00:00.0000000001Z&finishedTo=" + to,
		page + "&finishedFrom=2025-01-01T00:00:00&finishedTo=" + to,
		page + "&finishedFrom=2025-01-01T00:00:00%2B01:00&finishedTo=" + to,
		page + "&finishedFrom=" + from + "&finishedTo=3000-01-01T00:00:00Z",
		page + "&from=" + from + "&to=" + to,
	} {
		requireStatus(t, f.request(http.MethodGet, route+query, nil, acceptJSON), http.StatusBadRequest)
	}
}

func TestAuditCompletionWindowRequiresCurrentDeviceRegistration(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	f.create(t, "pc", "Primary host")
	svc := jobs.NewService(f.db, nil, jobs.Config{})
	attachJobs(t, f, svc)
	device, err := f.db.DeviceOwned(ctx, "pc", f.aliceID)
	testutil.NoError(t, err)
	job := createConsoleJob(t, f, f.issueGrant(t, "audit-registration", true), "pc", "search_files", "job_registration")
	finished, err := svc.UserCancel(ctx, f.aliceID, job.ID)
	testutil.NoError(t, err)
	const route = "/api/admin/audit/jobs?"
	const page = "mode=async&page=1&status=cancelled"
	window := "&finishedFrom=" + device.CreatedAt.Add(-time.Minute).UTC().Format(time.RFC3339Nano) +
		"&finishedTo=" + finished.FinishedAt.UTC().Format(time.RFC3339Nano)
	scope := "&device=pc&userId=" + f.aliceID
	registration := scope + "&generation=" + device.Generation
	read := func(query, generation string, count int) {
		t.Helper()
		resp := f.request(http.MethodGet, route+page+window+query, nil, acceptJSON)
		data := decodeJSON[struct {
			Generation string
			Total      int
			Jobs       []struct{ ID string }
		}](t, resp, http.StatusOK)
		if data.Generation != generation || data.Total != count || len(data.Jobs) != count || count == 1 && data.Jobs[0].ID != job.ID {
			t.Fatalf("registration scope %q: %+v", query, data)
		}
	}
	expiredLink := func(query string) {
		t.Helper()
		resp := f.request(http.MethodGet, route+page+window+query, nil, acceptJSON)
		requireProblemCode(t, resp.Code, http.StatusConflict, resp.Body.Bytes(), "device_changed")
	}
	read(registration, device.Generation, 1)
	read(registration+"&q=workspace", device.Generation, 0)
	expiredLink("&device=pc&userId=" + f.bobID + "&generation=" + device.Generation)
	requireStatus(t, f.request(http.MethodGet, route+page+window+registration, nil, acceptJSON, asBob), http.StatusForbidden)
	requireStatus(t, f.request(http.MethodGet, "/api/jobs?"+page+"&generation="+device.Generation, nil, acceptJSON), http.StatusBadRequest)
	for _, query := range []string{
		page + registration, page + window + "&generation=abc&device=pc",
		page + window + "&generation=abc&userId=" + f.aliceID,
		page + window + registration + "&generation=abc", page + window + scope + "&generation=",
		page + window + scope + "&generation=%00", page + window + scope + "&generation=*",
		page + window + scope + "&generation=" + strings.Repeat("a", 129),
		page + window + "&device=pc&userId=%20&generation=abc",
	} {
		requireStatus(t, f.request(http.MethodGet, route+query, nil, acceptJSON), http.StatusBadRequest)
	}
	testutil.NoError(t, f.db.DeleteDeviceOwned(ctx, device.ID, f.aliceID))
	expiredLink(registration)
	_, err = f.db.CreateDeviceOwned(ctx, device.ID, "Recreated", f.aliceID)
	testutil.NoError(t, err)
	recreated, err := f.db.DeviceOwned(ctx, device.ID, f.aliceID)
	testutil.NoError(t, err)
	expiredLink(registration)
	read(scope+"&generation="+recreated.Generation, recreated.Generation, 0)
	read(scope, "", 1)
	testutil.NoError(t, f.db.DeleteDeviceOwned(ctx, device.ID, f.aliceID))
	_, err = f.db.CreateDeviceOwned(ctx, device.ID, "New owner", f.bobID)
	testutil.NoError(t, err)
	expiredLink(scope + "&generation=" + recreated.Generation)
}

func TestCancelJobReturnsCompletedOutcome(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	attachJobs(t, f, jobs.NewService(f.db, nil, jobs.Config{}))
	grant := f.issueGrant(t, "cancel-status", true)
	ctx := t.Context()
	job := createConsoleJob(t, f, grant, "pc", "search_files", "job_cancel_succeeded")
	started, err := f.db.StartJob(ctx, job.ID, job.DeviceID, 1)
	testutil.NoError(t, err)
	result := json.RawMessage(`{"output":"private-finished-result"}`)
	finished, changed, err := f.db.CompleteJob(ctx, job.ID, store.JobCompletion{
		OwnerUserID: started.OwnerUserID, DeviceID: started.DeviceID, DeviceTokenHash: started.DeviceTokenHash,
		Status: store.JobSucceeded, ResultJSON: result, ResultBytes: int64(len(result)),
	})
	if err != nil || !changed || finished.Status != store.JobSucceeded {
		t.Fatalf("complete job: status=%s changed=%v err=%v", finished.Status, changed, err)
	}
	response := f.json(http.MethodPost, "/api/jobs/"+job.ID+"/cancel", struct{}{})
	data := decodeJSON[struct {
		Job        struct{ ID, Status string }
		NoticeCode string
	}](t, response, http.StatusOK)
	if data.Job.ID != job.ID || data.Job.Status != "succeeded" || data.NoticeCode != "job_already_finished" {
		t.Fatalf("cancel completed job: %+v", data)
	}
	testutil.Require(t, !strings.Contains(response.Body.String(), "private-finished-result"), "cancel response leaked the job result")
	current, err := f.db.GetJob(ctx, job.ID, false)
	if err != nil || current.Status != store.JobSucceeded || current.Revision != finished.Revision {
		t.Fatalf("cancellation changed completed job: status=%s revision=%d err=%v", current.Status, current.Revision, err)
	}
}

func TestJobStatusListAndConsoleActorTransaction(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	attachJobs(t, f, jobs.NewService(f.db, nil, jobs.Config{}))
	grant := f.issueGrant(t, "actor-jobs", true)
	testutil.NoError(t, f.db.SetToolPolicies(t.Context(), "pc", map[string]string{"read_file": "ask"}))
	pending := createConsoleJob(t, f, grant, "pc", "read_file", "job_pending_for_actor")
	queued := createConsoleJob(t, f, grant, "pc", "search_files", "job_queued_for_actor")
	type jobList struct {
		Jobs []struct{ ID, Status string }
	}
	list := decodeJSON[jobList](t, f.request(http.MethodGet, "/api/jobs?status=queued,pending_approval", nil), http.StatusOK)
	if len(list.Jobs) != 2 || list.Jobs[0].ID != queued.ID || list.Jobs[0].Status != "queued" ||
		list.Jobs[1].ID != pending.ID || list.Jobs[1].Status != "pending_approval" {
		t.Fatalf("union filter returned %+v", list.Jobs)
	}
	limited := decodeJSON[jobList](t, f.request(http.MethodGet, "/api/jobs?status=queued,pending_approval&limit=1", nil), http.StatusOK)
	if len(limited.Jobs) != 1 || limited.Jobs[0].ID != queued.ID {
		t.Fatalf("limit did not apply to the combined results: %+v", limited.Jobs)
	}
	for _, tc := range []struct {
		name, path, body string
		job              store.Job
	}{
		{"approve", "/api/approvals/" + pending.ID + "/resolve", `{"decision":"approve"}`, pending},
		{"cancel", "/api/jobs/" + queued.ID + "/cancel", `{}`, queued},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &pausedJSONReader{reader: strings.NewReader(tc.body), started: make(chan struct{}), release: make(chan struct{})}
			req := httptest.NewRequest(http.MethodPost, origin+tc.path, body)
			req.RemoteAddr = "127.0.0.1:12345"
			req.Header.Set("Remote-User", "alice")
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); f.handler.ServeHTTP(rec, req) }()
			select {
			case <-body.started:
			case <-done:
				t.Fatalf("request ended before JSON read: %d %s", rec.Code, rec.Body.String())
			case <-time.After(5 * time.Second):
				close(body.release)
				<-done
				t.Fatal("request did not start JSON read")
			}
			err := f.db.SetUserProxyUsername(t.Context(), f.aliceID, "alice-renamed")
			close(body.release)
			<-done
			testutil.NoError(t, err)
			requireStatus(t, rec, http.StatusForbidden)
			job, err := f.db.GetJob(t.Context(), tc.job.ID, false)
			if err != nil || job.Status != tc.job.Status || job.Revision != tc.job.Revision {
				t.Fatalf("stale actor changed job: status=%s revision=%d (%v)", job.Status, job.Revision, err)
			}
			testutil.NoError(t, f.db.SetUserProxyUsername(t.Context(), f.aliceID, "alice"))
			response := f.json(http.MethodPost, tc.path, json.RawMessage(tc.body), func(r *http.Request) {
				r.Header.Del("X-Console-Reauth-Confirm")
			})
			requireStatus(t, response, http.StatusOK)
			job, err = f.db.GetJob(t.Context(), tc.job.ID, false)
			if err != nil || job.Revision == tc.job.Revision || job.Status == tc.job.Status {
				t.Fatalf("valid L2 actor did not update job: status=%s revision=%d (%v)", job.Status, job.Revision, err)
			}
		})
	}
}

func TestJobsPersonalViewIsScopedForAdmins(t *testing.T) {
	f := newFixture(t)
	job := sampleConsoleJob()
	_, err := f.db.CreateDeviceOwned(t.Context(), "pc", "Bob's device", f.bobID)
	testutil.NoError(t, err)
	createConsoleJob(t, f, f.issueGrantFor(t, "bob-list", true, f.bobID), "pc", "search_files", job.ID)
	job.OwnerUserID = f.bobID
	stub := &consoleJobsStub{owner: f.bobID, job: job, view: jobs.View{Job: job}, pending: []toolpolicy.ApprovalItem{jobApproval(job)}}
	attachJobs(t, f, stub)

	list := f.request(http.MethodGet, "/api/jobs", nil, acceptJSON)
	requireStatus(t, list, http.StatusOK)
	testutil.Require(t, !strings.Contains(list.Body.String(), job.ID), "administrator's personal list contained another user's job")
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/"+job.ID, nil, acceptJSON), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPost, "/api/jobs/"+job.ID+"/cancel", struct{}{}), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+job.ID+"/resolve", map[string]string{"decision": "approve"}), http.StatusNotFound)
	testutil.Require(t, stub.cancelled == "", "foreign job cancellation reached the service")
	bobList := f.request(http.MethodGet, "/api/jobs", nil, acceptJSON, asBob)
	requireStatus(t, bobList, http.StatusOK)
	testutil.Require(t, strings.Contains(bobList.Body.String(), job.ID), "owner did not see the job")
	requireStatus(t, f.request(http.MethodGet, "/api/jobs/"+job.ID, nil, acceptJSON, asBob), http.StatusOK)
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+job.ID+"/resolve", map[string]string{"decision": "approve"}, asBob), http.StatusOK)
	requireStatus(t, f.json(http.MethodPost, "/api/jobs/"+job.ID+"/cancel", struct{}{}, asBob), http.StatusOK)
	testutil.Require(t, stub.cancelled == job.ID, "owner could not cancel the job")
}

func TestAsyncApprovalsAreAggregatedAndResolved(t *testing.T) {
	f, _, call, _ := pendingCommand(t, "family", "sync-private-marker")
	job := sampleConsoleJob()
	job.OwnerUserID = f.aliceID
	stub := &consoleJobsStub{job: job, pending: []toolpolicy.ApprovalItem{jobApproval(job)}}
	attachJobs(t, f, stub)

	response := f.request(http.MethodGet, "/api/approvals", nil, acceptJSON)
	data := decodeJSON[struct {
		Approvals []struct{ ID, Mode, Arguments string }
	}](t, response, http.StatusOK)
	testutil.Requiref(t, len(data.Approvals) == 2, "expected both approval modes: %+v", data)
	modes := map[string]bool{}
	for _, approval := range data.Approvals {
		modes[approval.Mode] = true
	}
	if !modes["sync"] || !modes["async"] || !strings.Contains(response.Body.String(), "argument-private-marker") {
		t.Fatal("approval response omitted a mode or async argument preview")
	}
	session := decodeJSON[struct{ PendingApprovalCount int }](t, f.request(http.MethodGet, "/api/session", nil, acceptJSON), http.StatusOK)
	if session.PendingApprovalCount != 2 {
		t.Fatalf("pending count = %d, want 2", session.PendingApprovalCount)
	}
	stub.countErr = errors.New("private count error")
	failedSession := f.request(http.MethodGet, "/api/session", nil, acceptJSON)
	requireStatus(t, failedSession, http.StatusServiceUnavailable)
	testutil.Require(t, !strings.Contains(failedSession.Body.String(), "private count error"), "session exposed the approval count error")
	stub.countErr = nil
	decision := map[string]string{"decision": "approve"}
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/job_console/resolve", decision, func(r *http.Request) { r.Header.Del("Origin") }), http.StatusForbidden)
	testutil.Require(t, stub.decisionBy == "", "forbidden approval reached the service")
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/job_console/resolve", decision), http.StatusOK)
	testutil.Require(t, stub.decisionBy == f.aliceID && stub.decision, "decision did not preserve the administrator identity")
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/job_console/resolve", decision), http.StatusNotFound)
	call.cancel()
	awaitCall(t, call, true)
	if strings.Contains(f.logs.String(), "argument-private-marker") || strings.Contains(f.logs.String(), "sync-private-marker") {
		t.Fatal("audit log contained approval parameters")
	}
}

func TestGrantAndMaintenanceInvalidateJobs(t *testing.T) {
	for _, action := range []string{"grant", "pause", "revoke-all"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t)
			grant := f.issueGrant(t, "family", true)
			f.create(t, "pc", "Test device")
			job := createConsoleJob(t, f, grant, "pc", "read_file", "job_affected")
			stub := &consoleJobsStub{}
			attachJobs(t, f, stub)
			switch action {
			case "grant":
				requireStatus(t, f.json(http.MethodDelete, "/api/grants/"+grant.GrantID, nil), http.StatusOK)
			case "pause":
				requireStatus(t, f.json(http.MethodPut, "/api/admin/maintenance/paused", map[string]bool{"paused": true}), http.StatusOK)
			case "revoke-all":
				requireStatus(t, f.json(http.MethodPost, "/api/admin/maintenance/revoke-all", struct{}{}, confirmReauth), http.StatusOK)
			}
			if action == "grant" {
				want := [2]string{grant.GrantID, ""}
				if len(stub.invalidated) != 1 || stub.invalidated[0] != want {
					t.Fatalf("invalidations = %v, want %v", stub.invalidated, want)
				}
			} else if len(stub.snapshots) != 1 || len(stub.snapshots[0]) != 1 || stub.snapshots[0][0].ID != job.ID {
				t.Fatalf("invalidation snapshot = %+v, want %s", stub.snapshots, job.ID)
			}
			if action == "pause" {
				requireStatus(t, f.json(http.MethodPut, "/api/admin/maintenance/paused", map[string]bool{"paused": false}), http.StatusOK)
				testutil.Require(t, len(stub.snapshots) == 1, "resume invalidated jobs")
			}
		})
	}
}

type maintenanceResponse struct {
	Paused, DebugAvailable, DebugEnabled bool
	DebugUntil                           *time.Time
}

func TestMaintenanceClearsPendingAndPersistsState(t *testing.T) {
	for _, action := range []string{"pause", "revoke-all"} {
		t.Run(action, func(t *testing.T) {
			f, grant, call, _ := pendingCommand(t, "family", "maintenance-private-marker")
			before := decodeJSON[maintenanceResponse](t, f.request(http.MethodGet, "/api/admin/maintenance", nil, acceptJSON), http.StatusOK)
			testutil.Requiref(t, !before.Paused && before.DebugAvailable && !before.DebugEnabled, "unexpected initial maintenance state: %+v", before)
			if action == "revoke-all" {
				requireStatus(t, f.json(http.MethodPost, "/api/admin/maintenance/revoke-all", struct{}{}, confirmReauth), http.StatusOK)
			} else {
				requireStatus(t, f.json(http.MethodPut, "/api/admin/maintenance/paused", map[string]bool{"paused": true}), http.StatusOK)
			}
			awaitCall(t, call, true)
			waitPending(t, f.queue, 0)
			testutil.Require(t, f.next.calls.Load() == 0, "maintenance allowed a pending command to execute")
			if action == "pause" {
				if paused, err := f.db.Paused(context.Background()); err != nil || !paused {
					t.Fatalf("pause did not persist: %v (%v)", paused, err)
				}
				paused := decodeJSON[maintenanceResponse](t, f.request(http.MethodGet, "/api/admin/maintenance", nil, acceptJSON), http.StatusOK)
				testutil.Require(t, paused.Paused, "maintenance API did not report the paused state")
				requireStatus(t, f.json(http.MethodPut, "/api/admin/maintenance/paused", map[string]bool{"paused": false}), http.StatusOK)
				if paused, err := f.db.Paused(context.Background()); err != nil || paused {
					t.Fatalf("resume did not persist: %v (%v)", paused, err)
				}
			} else if _, err := f.db.AuthenticateOAuthAccess(context.Background(), grant.Epoch, grant.UserID, grant.UserEpoch, grant.ClientID, grant.GrantID); err == nil {
				t.Fatal("global console revocation did not invalidate the grant")
			}
			testutil.Require(t, !strings.Contains(f.logs.String(), "maintenance-private-marker"), "maintenance audit leaked queued parameters")
		})
	}
}

func TestMaintenanceLogLevelPreservesPendingApprovals(t *testing.T) {
	f, _, call, _ := pendingCommand(t, "family", "debug-private-marker")

	change := decodeJSON[maintenanceResponse](t, f.json(http.MethodPut, "/api/admin/maintenance/log-level", map[string]string{"level": "debug"}), http.StatusOK)
	debug := decodeJSON[maintenanceResponse](t, f.request(http.MethodGet, "/api/admin/maintenance", nil, acceptJSON), http.StatusOK)
	if f.debug.Level() != slog.LevelDebug || !debug.DebugAvailable || !debug.DebugEnabled ||
		!change.DebugEnabled || change.DebugUntil == nil || debug.DebugUntil == nil || !debug.DebugUntil.Equal(*change.DebugUntil) {
		t.Fatalf("log level or API did not switch to DEBUG: %+v", debug)
	}
	requireStatus(t, f.json(http.MethodPut, "/api/admin/maintenance/log-level", map[string]string{"level": "info"}), http.StatusOK)
	info := decodeJSON[maintenanceResponse](t, f.request(http.MethodGet, "/api/admin/maintenance", nil, acceptJSON), http.StatusOK)
	if f.debug.Level() != slog.LevelInfo || !info.DebugAvailable || info.DebugEnabled || info.DebugUntil != nil {
		t.Fatalf("log level or API did not return to INFO: %+v", info)
	}
	waitPending(t, f.queue, 1)
	call.cancel()
	awaitCall(t, call, true)

	logs := f.logs.String()
	if strings.Count(logs, `"audit_type":"console.maintenance.log_level"`) != 2 ||
		!strings.Contains(logs, `"log_level":"DEBUG"`) || !strings.Contains(logs, `"log_level":"INFO"`) ||
		strings.Contains(logs, "debug-private-marker") {
		t.Fatalf("unexpected log-level audit: %s", logs)
	}
}

func TestSessionGrantsApprovalsAndJobsExposeMCPURLAndClientNames(t *testing.T) {
	f := newFixture(t, func(cfg *console.Config) {
		cfg.PublicURL = "https://mcp.example.test"
	})
	ctx := t.Context()

	testutil.NoError(t, f.db.SyncStatic(ctx, []store.Client{{
		ID: "claude-client", Name: "Claude Desktop",
		AuthMethod: "none", RedirectURIs: []string{"https://claude.ai/api/mcp/auth_callback"},
		GrantTypes: []string{"authorization_code"}, Static: true,
	}}))
	alice, err := f.db.UserByID(ctx, f.aliceID)
	testutil.NoError(t, err)
	pat, _, err := f.db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: "CI Runner Token", OwnerUserID: alice.ID, ExpectedUserEpoch: alice.TokenEpoch,
		DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)

	sess := decodeJSON[struct{ MCPURL string }](t, f.request(http.MethodGet, "/api/session", nil, acceptJSON), http.StatusOK)
	testutil.Requiref(t, sess.MCPURL == "https://mcp.example.test/mcp", "session mcpUrl = %q", sess.MCPURL)

	grants := decodeJSON[struct{ MCPURL string }](t, f.request(http.MethodGet, "/api/grants", nil, acceptJSON), http.StatusOK)
	testutil.Requiref(t, grants.MCPURL == "https://mcp.example.test/mcp", "grants mcpUrl = %q", grants.MCPURL)

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	f.create(t, "pc", "Primary host")
	d, err := f.db.DeviceOwned(ctx, "pc", alice.ID)
	testutil.NoError(t, err)
	job, _, err := f.db.CreateJob(ctx, store.Job{
		OwnerUserID: alice.ID, DeviceID: d.ID, DeviceTokenHash: d.TokenHash, ToolName: "search_files",
		AuthType: "pat", GrantID: pat.GrantID, ClientID: store.PATClientPrefix + pat.ID,
		TokenEpoch: pat.Epoch, UserEpoch: pat.UserEpoch, TimeoutSeconds: 60,
	}, store.JobCreateOptions{QueueTTL: time.Minute, RetentionTTL: time.Hour,
		MaxPending: 10, MaxActive: 10, MaxArgsBytes: 4096, MaxQueuedArgumentBytes: 4096,
		MaxPendingPerUser: 10, MaxActivePerUser: 10, MaxQueuedArgumentBytesPerUser: 4096})
	testutil.NoError(t, err)
	_, err = f.db.StartJob(ctx, job.ID, job.DeviceID, 1)
	testutil.NoError(t, err)
	_, changed, err := f.db.CompleteJob(ctx, job.ID, store.JobCompletion{
		OwnerUserID: alice.ID, DeviceID: d.ID, DeviceTokenHash: d.TokenHash,
		Status: store.JobSucceeded, ExecMS: new(int64(420)),
	})
	testutil.NoError(t, err)
	testutil.Require(t, changed, "PAT job was not completed")
	stub := &consoleJobsStub{
		owner: f.aliceID,
		pending: []toolpolicy.ApprovalItem{{
			ID: "job_BBBBBBBBBBBBBBBBBBBBBBBBBB", Mode: "async", OwnerUserID: f.aliceID,
			GrantID: "grant-1", ClientID: "claude-client", DeviceID: "pc", ToolName: "run_command",
			Args: json.RawMessage(`{"command":"ls"}`), ExpiresAt: now.Add(5 * time.Minute),
		}},
	}
	attachJobs(t, f, stub)

	approvals := decodeJSON[struct {
		Approvals []struct{ ClientID, ClientName string }
	}](t, f.request(http.MethodGet, "/api/approvals", nil, acceptJSON), http.StatusOK)
	if len(approvals.Approvals) != 1 || approvals.Approvals[0].ClientName != "Claude Desktop" {
		t.Fatalf("unexpected approvals clientName: %+v", approvals.Approvals)
	}

	jobList := decodeJSON[struct {
		Jobs []struct {
			ClientID   string
			ClientName string
			ExecMS     *int64
		}
	}](t, f.request(http.MethodGet, "/api/jobs", nil, acceptJSON), http.StatusOK)
	if len(jobList.Jobs) != 1 || jobList.Jobs[0].ClientName != "CI Runner Token" || jobList.Jobs[0].ExecMS == nil || *jobList.Jobs[0].ExecMS != 420 {
		t.Fatalf("unexpected jobs projection: %+v", jobList.Jobs)
	}
}
