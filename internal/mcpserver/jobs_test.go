package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
)

type fakeJobs struct {
	maxBytes int
	view     jobs.View
	err      error
	submits  int
	key      string
	target   device.ResolvedTarget
	tool     string
	args     json.RawMessage
	grant    string
	cursor   jobs.ProgressCursor
	include  bool
	wait     int
	timeout  int
	lines    bool
	filter   jobs.Filter
	next     string
}

func (f *fakeJobs) MaxArgsBytes() int      { return f.maxBytes }
func (f *fakeJobs) MaxTimeoutSeconds() int { return limits.JobMaxTimeoutSeconds }
func (f *fakeJobs) SubmitWithOptions(ctx context.Context, target device.ResolvedTarget, tool string, args json.RawMessage, opts jobs.SubmitOptions) (jobs.View, error) {
	f.submits++
	f.timeout, f.wait = opts.TimeoutSeconds, opts.WaitSeconds
	f.key = opts.IdempotencyKey
	f.target, f.tool, f.args = target, tool, bytes.Clone(args)
	f.grant = device.CallInfoFrom(ctx).GrantID
	return f.view, f.err
}
func (f *fakeJobs) GetForMCP(_ context.Context, _ string, opts jobs.GetOptions, filterLines func(string) bool) (jobs.View, error) {
	f.cursor, f.include, f.wait = opts.Cursor, opts.IncludeResult, opts.WaitSeconds
	f.lines = filterLines(f.view.Job.DeviceID)
	return f.view, f.err
}
func (f *fakeJobs) List(_ context.Context, filter jobs.Filter) (jobs.Page, error) {
	f.filter = filter
	return jobs.Page{Jobs: []jobs.View{f.view}, NextCursor: f.next}, f.err
}
func (f *fakeJobs) Cancel(context.Context, string) (store.Job, error) { return f.view.Job, f.err }

func jobClient(t *testing.T, service *fakeJobs, router *testRouter, identity oauth.Identity) (*mcp.ClientSession, *bytes.Buffer) {
	t.Helper()
	if identity.DeviceScope.Mode == "" {
		identity.DeviceScope = device.AllDevicesScope()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	db := storetest.Open(t)
	var logs bytes.Buffer
	s := &server{db: db, router: router, resolver: device.NewResolver(router), jobs: service,
		reviewRedactor: config.BuiltinReviewRedactor(), log: slog.New(slog.NewJSONHandler(&logs, nil))}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	p.AddReceivingMiddleware(s.toolMiddleware)
	// Additional properties intentionally remain permitted to test the explicit
	// nested-device prohibition independently of a restrictive built-in schema.
	schema := map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}}
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "read_file", InputSchema: schema}, true, nil))
	testutil.NoError(t, s.addJobTools(p))
	state := &requestState{httpContext: ctx, identity: identity}
	cs := newTestMCP(t, p, context.WithValue(ctx, requestStateKey{}, state), ctx)
	return cs, &logs
}

func callJob(t *testing.T, cs *mcp.ClientSession, name string, args any) *mcp.CallToolResult {
	t.Helper()
	result, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	testutil.Requiref(t, err == nil, "%s: %v", name, err)
	return result
}

func structuredJobJSON(t *testing.T, result *mcp.CallToolResult) []byte {
	t.Helper()
	b, err := json.Marshal(result.StructuredContent)
	testutil.NoError(t, err)
	return b
}

func commandJobClient(t *testing.T, allowedTools, deniedTools []string) (*mcp.ClientSession, *store.Store) {
	t.Helper()
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "tester", DisplayName: "Tester", PasswordHash: "test"})
	testutil.NoError(t, err)
	const deviceID = "pc"
	if _, err := db.CreateDeviceOwned(ctx, deviceID, "test host", owner.ID); err != nil {
		t.Fatal(err)
	}
	row, err := db.Device(ctx, deviceID)
	testutil.NoError(t, err)
	_, pat, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{Name: "test token", OwnerUserID: owner.ID,
		ExpectedUserEpoch: owner.TokenEpoch, DeviceScope: device.AllDevicesScope(), AllowedTools: allowedTools})
	testutil.NoError(t, err)
	logger := slog.New(slog.DiscardHandler)
	router := &testRouter{devices: []device.Info{{ID: deviceID, OwnerUserID: owner.ID, Online: true, Deny: deniedTools}}}
	catalog := commandTestCatalog{record: device.DeviceRecord{Info: router.devices[0], TokenHash: row.TokenHash, Epoch: 1}}
	handler, err := New("https://mcp.example.test", nil, oauth.NewPATOnly(db), db, catalog, router,
		terminal.Tools(), logger, nil, WithJobs(jobs.NewService(db, nil, jobs.Config{Logger: logger})))
	testutil.NoError(t, err)
	return newHTTPTestMCP(t, handler, pat, "2026-07-28"), db
}

func TestSubmitJobAttributesOnlyToolPolicyDenials(t *testing.T) {
	session, db := commandJobClient(t, []string{"run_command", "session_list"}, []string{"session_list"})
	testutil.NoError(t, db.SetToolPolicies(t.Context(), "pc", map[string]string{"run_command": "deny"}))
	for _, tc := range []struct {
		reason, args, source string
	}{
		{"policy_deny", `{"tool":"run_command","arguments":{"command":"pwd"}}`, "policy"},
		{"agent_disabled", `{"tool":"session_list","arguments":{}}`, "policy"},
		{"pat_scope", `{"tool":"session_start","arguments":{"name":"dev"}}`, ""},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			result := callJob(t, session, "submit_job", json.RawMessage(tc.args))
			raw := structuredJobJSON(t, result)
			var fields map[string]string
			testutil.NoError(t, json.Unmarshal(raw, &fields))
			source, present := fields["approval_source"]
			if _, leaked := fields["reason_code"]; !result.IsError || fields["status"] != "denied" || leaked ||
				present != (tc.source != "") || source != tc.source {
				t.Fatalf("submit_job failure = %s, want approval_source %q and no reason_code", raw, tc.source)
			}
		})
	}
}

func TestMCPCommandTimeoutsForSynchronousCallsAndJobs(t *testing.T) {
	ctx := t.Context()
	session, db := commandJobClient(t, nil, nil)
	if got := session.InitializeResult().Instructions; !strings.Contains(got, "submit_job") || !strings.Contains(got, "15 seconds") {
		t.Fatalf("command guidance missing from handshake: %s", got)
	}
	tools, err := session.ListTools(ctx, nil)
	testutil.NoError(t, err)
	listed := make(map[string]*mcp.Tool)
	for _, tool := range tools.Tools {
		listed[tool.Name] = tool
	}
	for name, terms := range map[string][]string{
		"run_command": {"20 seconds", "45 seconds", "submit_job", "command_timeout", "RPC", "stdout", "stderr", "stdin", "bash -euo pipefail -c"},
		"submit_job":  {"timeout_seconds", "wait_seconds", "approval", "job.result", "include_result=false"},
		"get_job":     {"wait_seconds", "since_seq", "stream_generation"},
		"cancel_job":  {"cleanup", "side effects"},
	} {
		if listed[name] == nil {
			t.Fatalf("%s missing from tools/list", name)
		}
		for _, term := range terms {
			if !strings.Contains(listed[name].Description, term) {
				t.Errorf("%s description missing %q: %s", name, term, listed[name].Description)
			}
		}
	}
	schema, err := json.Marshal(listed["submit_job"].InputSchema)
	if err != nil || !bytes.Contains(schema, []byte("arguments.timeout_seconds accepts 1 to 7200 seconds")) {
		t.Fatalf("submit_job argument description missing async limits: %s (%v)", schema, err)
	}
	for _, timeout := range []int{45, 46, 7200, 7201} {
		t.Run(fmt.Sprintf("timeout_%d", timeout), func(t *testing.T) {
			args := map[string]any{"command": "true", "timeout_seconds": timeout}
			synchronous := callJob(t, session, "run_command", args)
			if synchronous.IsError != (timeout > 45) {
				t.Fatalf("synchronous result = %s", structuredJobJSON(t, synchronous))
			}
			async := callJob(t, session, "submit_job", map[string]any{
				"tool": "run_command", "arguments": args, "timeout_seconds": 7200,
			})
			if async.IsError != (timeout > 7200) {
				t.Fatalf("asynchronous result = %s", structuredJobJSON(t, async))
			}
			if async.IsError {
				return
			}
			var saved mcpJobViewEnvelope
			if err := json.Unmarshal(structuredJobJSON(t, async), &saved); err != nil || saved.Job.Status != store.JobQueued {
				t.Fatalf("unexpected queued job %+v: %v", saved.Job, err)
			}
			// Claim only the record. No execution service is running in this test.
			job, err := db.StartJob(ctx, saved.Job.JobID, "pc", 8)
			testutil.NoError(t, err)
			var persisted struct {
				Timeout int `json:"timeout_seconds"`
			}
			if err := json.Unmarshal(job.ArgsJSON, &persisted); err != nil || job.TimeoutSeconds != 7200 || persisted.Timeout != timeout {
				t.Fatalf("persisted outer timeout %d, command arguments %s, error %v", job.TimeoutSeconds, job.ArgsJSON, err)
			}
		})
	}
}

type commandTestCatalog struct{ record device.DeviceRecord }

func (c commandTestCatalog) ListOwnedRecords(_ context.Context, owner string) ([]device.DeviceRecord, error) {
	if c.record.Info.OwnerUserID == owner {
		return []device.DeviceRecord{c.record}, nil
	}
	return nil, nil
}

func (c commandTestCatalog) GetDevice(_ context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	return c.record, c.record.Info.OwnerUserID == owner && c.record.Info.ID == id, nil
}

func TestJobSubmitValidatesSchemaAndAuthoritativeRouting(t *testing.T) {
	f := &fakeJobs{maxBytes: 1024, view: jobs.View{Job: store.Job{ID: "job_test", ArgsShapeJSON: json.RawMessage(`{}`)}}}
	cs, logs := jobClient(t, f, &testRouter{devices: []device.Info{{ID: "pc"}, {ID: "nas"}}}, oauth.Identity{GrantID: "grant-a"})
	result := callJob(t, cs, "submit_job", map[string]any{"device": "nas", "tool": "read_file", "arguments": map[string]any{"path": "sensitive-path"}, "idempotency_key": "retry-42"})
	testutil.Require(t, f.key == "retry-42", "idempotency key was not forwarded")
	if result.IsError || f.submits != 1 || f.target.DeviceID != "nas" || f.target.OwnerUserID != "test-user" || f.tool != "read_file" || f.grant != "grant-a" || strings.Contains(string(f.args), "device") {
		t.Fatalf("invalid submission: result=%+v calls=%d target=%+v tool=%q grant=%q args=%s", result, f.submits, f.target, f.tool, f.grant, f.args)
	}
	cases := []map[string]any{
		{"device": "nas", "tool": "read_file", "arguments": map[string]any{"path": "x"}, "idempotency_key": ""},
		{"device": "nas", "tool": "read_file", "arguments": map[string]any{"path": "x"}, "idempotency_key": strings.Repeat("x", 129)},
		{"device": "nas", "tool": "read_file", "arguments": map[string]any{"path": "x", "device": "pc"}},
		{"device": "nas", "tool": "read_file", "arguments": map[string]any{"path": 3}},
		{"device": "nas", "tool": "ping", "arguments": map[string]any{}},
		{"device": "secret-device", "tool": "ping", "arguments": map[string]any{}},
		{"tool": "read_file", "arguments": map[string]any{"path": "x"}},
		{"device": "missing", "tool": "read_file", "arguments": map[string]any{"path": "x"}},
		{"device": "nas", "tool": "read_file", "arguments": map[string]any{"path": strings.Repeat("x", 1025)}},
	}
	for _, args := range cases {
		if got := callJob(t, cs, "submit_job", args); !got.IsError {
			t.Fatalf("accepted invalid request: %+v", args)
		}
	}
	duplicate := json.RawMessage(`{"device":"nas","tool":"read_file","arguments":{"path":"x","\u0070ath":"y"}}`)
	if got := callJob(t, cs, "submit_job", duplicate); !got.IsError {
		t.Fatal("accepted duplicate nested tool arguments")
	}
	if f.submits != 1 {
		t.Fatalf("invalid request reached service: %d calls", f.submits)
	}
	if strings.Contains(logs.String(), "sensitive-path") || strings.Contains(logs.String(), "missing") || strings.Contains(logs.String(), "secret-device") || strings.Contains(logs.String(), "retry-42") {
		t.Fatalf("audit leaked unverified values: %s", logs)
	}
}

func TestMCPRoutesApplyPATScopeAndAllowOfflineJobs(t *testing.T) {
	f := &fakeJobs{maxBytes: 1024}
	router := &testRouter{devices: []device.Info{{ID: "pc"}, {ID: "nas", Online: true}}}
	identity := oauth.Identity{AuthType: "pat", GrantID: "pat:grant", DeviceScope: device.SelectedDevicesScope("pc")}
	cs, logs := jobClient(t, f, router, identity)

	read := callJob(t, cs, "read_file", json.RawMessage(`{"device":"nas","path":"sample"}`))
	submit := callJob(t, cs, "submit_job", json.RawMessage(`{"device":"nas","tool":"read_file","arguments":{"path":"sample"}}`))
	readJSON, submitJSON := structuredJobJSON(t, read), structuredJobJSON(t, submit)
	if !read.IsError || !submit.IsError || !bytes.Equal(readJSON, submitJSON) ||
		!bytes.Contains(submitJSON, []byte(`"status":"denied"`)) || bytes.Contains(submitJSON, []byte("nas")) || f.submits != 0 {
		t.Fatalf("PAT denial diverged or disclosed the device: read=%s submit=%s", readJSON, submitJSON)
	}
	if strings.Count(logs.String(), `"device_id":"nas"`) != 2 || strings.Count(logs.String(), `"error_code":"denied"`) != 2 {
		t.Fatalf("owned PAT denial is missing from audit: %s", logs)
	}

	read = callJob(t, cs, "read_file", json.RawMessage(`{"device":"pc","path":"sample"}`))
	if !read.IsError || !bytes.Contains(structuredJobJSON(t, read), []byte(`"status":"offline"`)) {
		t.Fatalf("synchronous route accepted an offline device: %+v", read)
	}
	submit = callJob(t, cs, "submit_job", json.RawMessage(`{"tool":"read_file","arguments":{"path":"sample"}}`))
	if submit.IsError || f.submits != 1 || f.target.DeviceID != "pc" ||
		f.target.Generation != 0 || f.target.TokenHash != "test-token-hash" {
		t.Fatalf("offline target did not reach jobs with its credential fence: %+v", f.target)
	}
	router.mu.Lock()
	defer router.mu.Unlock()
	if router.getCalls != 3 || router.listCalls != 2 || router.target != "" {
		t.Fatalf("unexpected routing work: get=%d list=%d dispatch=%q", router.getCalls, router.listCalls, router.target)
	}
}

func TestJobToolsExposeOnlyPublicJobFields(t *testing.T) {
	now := time.Now().UTC()
	code, exec := 0, int64(17)
	f := &fakeJobs{maxBytes: 1024, view: jobs.View{Job: store.Job{
		ID: "job_test", DeviceID: "pc", ToolName: "read_file", ArgsBytes: 11, ArgsShapeJSON: json.RawMessage(`{"fields":1}`),
		ArgsJSON: json.RawMessage(`{"secret":"value"}`), ArgsTruncated: true,
		GrantID: "private-grant", ClientID: "private-client", OwnerUserID: "private-owner", AuthType: "pat", TokenEpoch: 7, UserEpoch: 5,
		RequestID: "private-request", DeviceTokenHash: "private-hash", DispatchClaimID: "private-claim", TraceParent: "private-trace", ApprovedBy: "private-approver",
		ApprovalSource: device.ApprovalHuman, ApprovalExpiresAt: &now, ApprovedAt: &now, QueuedAt: &now, QueuedExpiresAt: &now, TimeoutSeconds: 15,
		Status: store.JobSucceeded, ResultJSON: json.RawMessage(`{"value":{"content":"finished"}}`), ResultBytes: 32, ErrorCode: "sample-code", ExitCode: &code, ExecMS: &exec,
		OrphanedAt: &now, CreatedAt: now, StartedAt: &now, FinishedAt: &now, ExpiresAt: now, Revision: 3,
	}, Events: []jobs.Event{{Seq: 3, Stream: "stdout", Chunk: "progress"}}, LastSeq: 3}}
	cs, logs := jobClient(t, f, &testRouter{devices: []device.Info{{ID: "pc"}}}, oauth.Identity{GrantID: "grant-a"})
	for _, tc := range []struct {
		name       string
		args       map[string]any
		withResult bool
	}{
		{"submit_job", map[string]any{"tool": "read_file", "arguments": map[string]any{"path": "public"}}, true},
		{"get_job", map[string]any{"job_id": "job_test"}, true},
		{"list_jobs", map[string]any{}, false},
		{"cancel_job", map[string]any{"job_id": "job_test"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := callJob(t, cs, tc.name, tc.args)
			testutil.Requiref(t, !result.IsError, "unexpected error: %+v", result)
			var envelope struct {
				Job  map[string]json.RawMessage   `json:"job"`
				Jobs []map[string]json.RawMessage `json:"jobs"`
			}
			testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, result), &envelope))
			job := envelope.Job
			if tc.name == "list_jobs" {
				testutil.Requiref(t, len(envelope.Jobs) == 1, "invalid list result: %+v", envelope)
				job = envelope.Jobs[0]
			}
			want := strings.Fields(`job_id device_id tool_name args_shape args_bytes status approval_expires_at approval_source approved_at
				queued_at queued_expires_at timeout_seconds is_error error_code exit_code exec_ms result_bytes orphaned_at created_at
				started_at finished_at expires_at revision`)
			if tc.withResult {
				want = append(want, "result")
			}
			slices.Sort(want)
			if got := slices.Sorted(maps.Keys(job)); !slices.Equal(got, want) {
				t.Fatalf("job fields got %v, want %v", got, want)
			}
			if string(job["job_id"]) != `"job_test"` || string(job["approval_source"]) != `"human"` || string(job["args_shape"]) != `{"fields":1}` {
				t.Fatalf("incorrectly projected job: %v", job)
			}
		})
	}
	testutil.Require(t, strings.Contains(logs.String(), `"approval_source":"human"`), "MCP tool audit omitted the job's approval source")
}

func TestSubmitJobOmitsProgressOnlyForCompleteOutput(t *testing.T) {
	events := []jobs.Event{{Seq: 1, Stream: "stdout", Chunk: "out"}, {Seq: 2, Stream: "stderr", Chunk: "err"}}
	service := &fakeJobs{maxBytes: 1024, view: jobs.View{Events: events, LastSeq: 2, StreamGeneration: "gen"}}
	router := &testRouter{devices: []device.Info{{ID: "pc", OwnerUserID: "test-user", Online: true}}}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "c1", GrantID: "g1", AuthType: "pat", DeviceScope: device.AllDevicesScope()}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, &store.Store{}, router, router,
		terminal.Tools(), slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")

	for _, tc := range []struct {
		name       string
		status     store.JobStatus
		code       string
		result     json.RawMessage
		wantEvents []jobs.Event
	}{
		{"success", store.JobSucceeded, "", json.RawMessage(`{"value":{"stdout":"out","stderr":"err"},"meta":{"exit_code":0}}`), []jobs.Event{}},
		{"nonzero exit", store.JobFailed, device.StatusNonzeroExit, json.RawMessage(`{"value":{"stdout":"out","stderr":"err"},"is_error":true,"meta":{"exit_code":1}}`), []jobs.Event{}},
		{"running", store.JobRunning, "", nil, events},
		{"cancelled", store.JobCancelled, device.StatusCancelled, nil, events},
		{"summary only", store.JobSucceeded, "", nil, events},
		{"unavailable", store.JobFailed, device.StatusResultUnavailable, json.RawMessage(`{"value":{"error":"result unavailable"},"is_error":true}`), events},
		{"truncated", store.JobSucceeded, "", json.RawMessage(`{"value":{"stdout":"out","truncated":true},"meta":{"truncated":true}}`), events},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service.view.Job = store.Job{ID: "job_test", DeviceID: "pc", ToolName: device.ToolRunCommand,
				Status: tc.status, ErrorCode: tc.code, StartedAt: new(time.Now()), ResultJSON: tc.result}
			submitted := callJob(t, session, "submit_job", map[string]any{
				"tool": "run_command", "arguments": map[string]string{"command": "example"}, "wait_seconds": 5,
			})
			var got mcpJobViewEnvelope
			testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, submitted), &got))
			if submitted.IsError || got.Job.Status != tc.status || (got.Job.Result == nil) != (tc.result == nil) ||
				got.Events == nil || !slices.Equal(got.Events, tc.wantEvents) || got.EventsTruncated || got.LastSeq != 2 || got.StreamGeneration != "gen" {
				t.Fatalf("unexpected submission: %s", structuredJobJSON(t, submitted))
			}
			if len(tc.wantEvents) != 0 {
				return
			}
			if !bytes.Contains(got.Job.Result, []byte(`"stdout":"out"`)) || !bytes.Contains(got.Job.Result, []byte(`"stderr":"err"`)) {
				t.Fatalf("missing command output: %s", got.Job.Result)
			}
			poll := callJob(t, session, "get_job", map[string]any{"job_id": got.Job.JobID})
			var replay mcpJobViewEnvelope
			testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, poll), &replay))
			if poll.IsError || !slices.Equal(replay.Events, events) || !bytes.Equal(got.Job.Result, replay.Job.Result) {
				t.Fatalf("get_job lost progress or changed the result: %s", structuredJobJSON(t, poll))
			}
		})
	}
}

func TestJobGetListCancelAndImage(t *testing.T) {
	image := []byte{0x89, 'P', 'N', 'G'}
	encoded, _ := json.Marshal(device.Result{Value: map[string]any{"mime_type": "image/png"}, Image: &device.Image{Data: image, MIMEType: "image/png"}})
	f := &fakeJobs{maxBytes: 1024, view: jobs.View{Job: store.Job{ID: "job_test", ArgsShapeJSON: json.RawMessage(`{}`), ArgsJSON: json.RawMessage(`{"secret":"value"}`), ResultJSON: encoded}}}
	cs, _ := jobClient(t, f, &testRouter{devices: []device.Info{{ID: "pc"}}}, oauth.Identity{GrantID: "grant-a"})
	got := callJob(t, cs, "get_job", map[string]any{"job_id": "job_test", "since_seq": 7, "include_result": false})
	if got.IsError || f.cursor != (jobs.ProgressCursor{Seq: 7}) || f.include || bytes.Contains(structuredJobJSON(t, got), []byte(`"result"`)) || len(got.Content) != 1 {
		t.Fatalf("result omitted incorrectly: %+v", got)
	}
	f.view.StreamGeneration = "current"
	got = callJob(t, cs, "get_job", map[string]any{"job_id": "job_test", "since_seq": 8, "stream_generation": "previous"})
	if f.cursor != (jobs.ProgressCursor{Seq: 8, Generation: "previous"}) || !bytes.Contains(structuredJobJSON(t, got), []byte(`"stream_generation":"current"`)) {
		t.Fatalf("progress cursor was lost: %+v", got)
	}
	testutil.Requiref(t, !got.IsError && f.include && len(got.Content) == 2, "image result: %+v", got)
	block, ok := got.Content[1].(*mcp.ImageContent)
	if !ok || block.MIMEType != "image/png" || !bytes.Equal(block.Data, image) {
		t.Fatalf("wrong image block: %+v", got.Content[1])
	}
	testutil.Require(t, !bytes.Contains(structuredJobJSON(t, got), []byte(`"data"`)), "image bytes duplicated in structured content")
	got = callJob(t, cs, "list_jobs", map[string]any{})
	if got.IsError || f.filter.Limit != 20 || bytes.Contains(structuredJobJSON(t, got), []byte(`"result"`)) || bytes.Contains(structuredJobJSON(t, got), []byte("secret")) {
		t.Fatalf("invalid job listing: %+v", got)
	}
	f.next = "23:job_test"
	got = callJob(t, cs, "list_jobs", map[string]any{"limit": 100, "device": "pc", "status": "running", "cursor": "42:job_newer"})
	if got.IsError || f.filter.Limit != 100 || f.filter.DeviceID != "pc" || f.filter.Status != store.JobRunning ||
		f.filter.Cursor != "42:job_newer" || !bytes.Contains(structuredJobJSON(t, got), []byte(`"next_cursor":"23:job_test"`)) {
		t.Fatalf("invalid filter: %+v", f.filter)
	}
	if got = callJob(t, cs, "list_jobs", map[string]any{"limit": 101}); !got.IsError {
		t.Fatal("accepted excessive limit")
	}
	got = callJob(t, cs, "cancel_job", map[string]any{"job_id": "job_test"})
	testutil.Requiref(t, !got.IsError && !bytes.Contains(structuredJobJSON(t, got), []byte(`"result"`)), "invalid cancellation response: %+v", got)
	f.err = jobs.ErrNotFound
	missing := callJob(t, cs, "get_job", map[string]any{"job_id": "missing"})
	f.err = jobs.ErrUnauthorized
	unauthorized := callJob(t, cs, "get_job", map[string]any{"job_id": "other-grant"})
	if !missing.IsError || !unauthorized.IsError || !bytes.Equal(structuredJobJSON(t, missing), structuredJobJSON(t, unauthorized)) {
		t.Fatal("missing and unauthorized jobs must be indistinguishable")
	}
}

func TestGetJobWaitAndRunningActivity(t *testing.T) {
	started := time.Now().UTC().Add(-2 * time.Second)
	f := &fakeJobs{maxBytes: 1024, view: jobs.View{Job: store.Job{
		ID: "job_test", DeviceID: "pc", Status: store.JobRunning, StartedAt: &started,
	}}}
	cs, _ := jobClient(t, f, &testRouter{}, oauth.Identity{GrantID: "grant-a"})
	for _, wait := range []any{-1, 61, 0.5, nil} {
		got := callJob(t, cs, "get_job", map[string]any{"job_id": "job_test", "wait_seconds": wait})
		if !got.IsError {
			t.Fatalf("accepted wait_seconds=%v", wait)
		}
	}
	got := callJob(t, cs, "get_job", map[string]any{"job_id": "job_test"})
	raw := structuredJobJSON(t, got)
	if got.IsError || f.wait != 0 || bytes.Contains(raw, []byte("last_output_at")) {
		t.Fatalf("poll without output: %s", raw)
	}
	f.view.LastOutputAt = started.Add(time.Second)
	got = callJob(t, cs, "get_job", map[string]any{"job_id": "job_test", "wait_seconds": 60, "since_seq": 17, "stream_generation": "gen"})
	if got.IsError || f.wait != 60 || f.cursor != (jobs.ProgressCursor{Seq: 17, Generation: "gen"}) {
		t.Fatalf("poll lost wait or cursor: %s", structuredJobJSON(t, got))
	}
	var detail mcpJobViewEnvelope
	testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, got), &detail))
	var list struct{ Jobs []mcpJobView }
	testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, callJob(t, cs, "list_jobs", map[string]any{})), &list))
	for _, job := range []mcpJobView{detail.Job, list.Jobs[0]} {
		if job.ElapsedMS == nil || *job.ElapsedMS < 2000 || !job.LastOutputAt.Equal(f.view.LastOutputAt) || job.ExecMS != nil {
			t.Fatalf("running activity: %+v", job)
		}
	}
}

func TestJobResultResponseBudgetPreservesUsableText(t *testing.T) {
	value, err := json.Marshal(device.Result{Value: map[string]any{"exit_code": 1, "content": strings.Repeat("x", limits.ToolResultBytes-512)}, IsError: true})
	testutil.NoError(t, err)
	view := jobs.View{Job: store.Job{ID: "job_test", ArgsShapeJSON: json.RawMessage(`{}`), ResultJSON: value}, Events: []jobs.Event{{Seq: 1, Stream: "stdout", Chunk: "progress"}}}
	result := jobViewResult(view, jobViewOptions{})
	if result.IsError || !jobResultFits(result) {
		t.Fatalf("could not return bounded result: %+v", result.IsError)
	}
	b, err := json.Marshal(result.Value)
	testutil.NoError(t, err)
	if !bytes.Contains(b, []byte(`"truncated":true`)) || !bytes.Contains(b, []byte(`"exit_code":1`)) || !bytes.Contains(b, []byte(`"is_error":true`)) {
		t.Fatal("bounded result lost its truncation or metadata")
	}
}

func TestJobResultResponseBudgetAccountsForEscapedTextAndKeys(t *testing.T) {
	pattern := "<&\n\b\f\x00\u2028\u2029界🙂"
	encodedPattern, err := json.Marshal(pattern)
	testutil.NoError(t, err)
	content := strings.Repeat(pattern, (limits.ToolResultBytes-512)/(len(encodedPattern)-2))
	const count = int64(9007199254740993)
	encoded, err := json.Marshal(device.Result{Value: map[string]any{"<content>": content, "count": count}})
	testutil.NoError(t, err)
	result := jobViewResult(jobs.View{Job: store.Job{ID: "job_test", ResultJSON: encoded}}, jobViewOptions{})
	testutil.Require(t, !result.IsError && jobResultFits(result), "could not return bounded result")
	view := result.Value.(mcpJobViewEnvelope)
	var final struct {
		Value struct {
			Content   string `json:"<content>"`
			Count     int64  `json:"count"`
			Truncated bool   `json:"truncated"`
		} `json:"value"`
	}
	testutil.NoError(t, json.Unmarshal(view.Job.Result, &final))
	preview := final.Value.Content
	if !final.Value.Truncated || final.Value.Count != count || !utf8.ValidString(preview) ||
		len(preview) == 0 || len(preview) >= len(content) || !strings.HasPrefix(content, preview) {
		t.Fatalf("invalid preview, bytes=%d count=%d truncated=%v", len(preview), final.Value.Count, final.Value.Truncated)
	}
	_, size := utf8.DecodeRuneInString(content[len(preview):])
	final.Value.Content = content[:len(preview)+size]
	var fields map[string]json.RawMessage
	testutil.NoError(t, json.Unmarshal(view.Job.Result, &fields))
	fields["value"], err = json.Marshal(final.Value)
	testutil.NoError(t, err)
	view.Job.Result, err = json.Marshal(fields)
	testutil.NoError(t, err)
	result.Value = view
	testutil.Require(t, !jobResultFits(result), "preview could fit another rune")
}

func TestJobResultResponseBudgetTrimsArrayByElement(t *testing.T) {
	item := strings.Repeat("x", (jobResultBudget+512)/4)
	const count = int64(9007199254740993)
	encoded, err := json.Marshal(device.Result{Value: map[string]any{"matches": []any{count, item, item, item, item}}})
	testutil.NoError(t, err)
	result := jobViewResult(jobs.View{Job: store.Job{ID: "job_test", ResultJSON: encoded}}, jobViewOptions{})
	testutil.Require(t, !result.IsError && jobResultFits(result), "could not return bounded array result")
	var final struct {
		Meta  device.ResultMeta `json:"meta"`
		Value struct {
			Matches   []json.RawMessage `json:"matches"`
			Truncated bool              `json:"truncated"`
		} `json:"value"`
	}
	testutil.NoError(t, json.Unmarshal(result.Value.(mcpJobViewEnvelope).Job.Result, &final))
	if !final.Meta.Truncated || !final.Value.Truncated || len(final.Value.Matches) != 4 {
		t.Fatalf("array did not retain its fitting prefix: got %d items, truncated=%v", len(final.Value.Matches), final.Value.Truncated)
	}
	var first int64
	if err := json.Unmarshal(final.Value.Matches[0], &first); err != nil || first != count {
		t.Fatalf("lost exact integer: %d, %v", first, err)
	}
}

func TestJobResultResponseBudgetMarksOmittedImage(t *testing.T) {
	image := &device.Image{Data: bytes.Repeat([]byte{'x'}, jobResultBudget*3/4+64), MIMEType: "image/png"}
	encoded, err := json.Marshal(device.Result{Value: map[string]any{"path": "image.png"}, Image: image})
	testutil.NoError(t, err)
	result := jobViewResult(jobs.View{Job: store.Job{ID: "job_test", ResultJSON: encoded}}, jobViewOptions{})
	testutil.Require(t, !result.IsError && result.Image == nil && jobResultFits(result), "could not return bounded image result")
	var final device.Result
	testutil.NoError(t, json.Unmarshal(result.Value.(mcpJobViewEnvelope).Job.Result, &final))
	if final.Image != nil || final.Meta == nil || !final.Meta.Truncated || final.Value.(map[string]any)["image_omitted"] != true {
		t.Fatalf("image omission metadata is incomplete: %+v", final)
	}
}

func TestJobResultResponseBudgetRejectsOversizedMetadata(t *testing.T) {
	view := jobs.View{Job: store.Job{
		ID: "job_test", ArgsShapeJSON: json.RawMessage(`{"content":"` + strings.Repeat("x", jobResultBudget) + `"}`),
		ResultJSON: json.RawMessage(`{"value":{"content":"output"},"is_error":true,"meta":{"status":"result_too_large","truncated":true}}`),
	}}
	result := jobViewResult(view, jobViewOptions{})
	if !result.IsError || result.Meta == nil || result.Meta.Status != "result_too_large" || !result.Meta.Truncated || !jobResultFits(result) {
		t.Fatal("oversized metadata did not yield a bounded MCP error")
	}
}

func TestJobFailureDoesNotExposeRawErrors(t *testing.T) {
	result := jobFailure(errors.New("private path and token"))
	b, _ := json.Marshal(result)
	testutil.Require(t, result.IsError && !bytes.Contains(b, []byte("private")), "raw job error leaked")
}

type terminalJobRunner struct {
	*fakeJobs
	host *terminal.Host
}

func (r *terminalJobRunner) SubmitWithOptions(ctx context.Context, target device.ResolvedTarget, tool string, args json.RawMessage, opts jobs.SubmitOptions) (jobs.View, error) {
	_, _ = r.fakeJobs.SubmitWithOptions(ctx, target, tool, args, opts)
	timeout := opts.TimeoutSeconds
	if timeout == 0 {
		timeout = 60
	}
	res := r.host.Execute(ctx, device.ExecRequest{
		Name:    tool,
		Args:    args,
		Timeout: time.Duration(timeout) * time.Second,
	})
	encoded, err := json.Marshal(res)
	if err != nil {
		return jobs.View{}, err
	}
	shape, _ := json.Marshal(limits.ArgumentShape(args))
	status := store.JobSucceeded
	if res.IsError {
		status = store.JobFailed
	}
	r.view = jobs.View{Job: store.Job{
		ID:            "job_stdin_test",
		DeviceID:      target.DeviceID,
		ToolName:      tool,
		ArgsBytes:     int64(len(args)),
		ArgsShapeJSON: shape,
		Status:        status,
		ResultJSON:    encoded,
	}}
	return r.view, nil
}

type terminalCallRouter struct {
	*testRouter
	host *terminal.Host
}

func (r *terminalCallRouter) Call(ctx context.Context, _ device.ResolvedTarget, req device.ExecRequest) device.CallResult {
	return device.CallResult{Result: r.host.Execute(ctx, req), CallStats: device.CallStats{ReceivedReply: true}}
}

func TestSubmitJobRunCommandStdinAndAuditPrivacy(t *testing.T) {
	host, err := terminal.New(t.Context(), terminal.Config{Workspace: t.TempDir()}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Skipf("terminal host unavailable: %v", err)
	}
	t.Cleanup(func() { _ = host.Close() })

	var logs bytes.Buffer
	registry := prometheus.NewRegistry()
	metrics := NewToolMetrics(registry)
	catalog := &testRouter{devices: []device.Info{{ID: "pc", OwnerUserID: "test-user", Online: true}}}
	caller := &terminalCallRouter{testRouter: catalog, host: host}
	runner := &terminalJobRunner{fakeJobs: &fakeJobs{maxBytes: limits.JobArgumentsBytes}, host: host}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "c1", GrantID: "g1", AuthType: "pat", DeviceScope: device.AllDevicesScope()}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, &store.Store{}, catalog, caller,
		terminal.Tools(), slog.New(slog.NewJSONHandler(&logs, nil)), metrics, WithJobs(runner))
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")

	const secretStdin = "SUPER_SECRET_STDIN_PAYLOAD_9941"
	echoStdinCmd := "cat"
	if strings.HasSuffix(strings.ToLower(host.Shell()), "pwsh.exe") {
		echoStdinCmd = "[Console]::Write([Console]::In.ReadToEnd())"
	}

	syncRes := callJob(t, session, "run_command", map[string]any{
		"command": echoStdinCmd,
		"stdin":   secretStdin,
	})
	if syncRes.IsError || !bytes.Contains(structuredJobJSON(t, syncRes), []byte(secretStdin)) {
		t.Fatalf("sync run_command with stdin failed: %s", structuredJobJSON(t, syncRes))
	}

	if invalid := callJob(t, session, "submit_job", json.RawMessage(`{"tool":"run_command","arguments":{"command":"true","stdin":null}}`)); !invalid.IsError || runner.submits != 0 {
		t.Fatalf("null stdin accepted in submit_job: submits=%d result=%s", runner.submits, structuredJobJSON(t, invalid))
	}

	asyncRes := callJob(t, session, "submit_job", map[string]any{
		"tool":            "run_command",
		"timeout_seconds": 120,
		"wait_seconds":    5,
		"arguments": map[string]any{
			"command": echoStdinCmd,
			"stdin":   secretStdin,
		},
	})
	if asyncRes.IsError {
		t.Fatalf("async submit_job failed: %s", structuredJobJSON(t, asyncRes))
	}
	var envelope mcpJobViewEnvelope
	testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, asyncRes), &envelope))
	if envelope.Job.Status != store.JobSucceeded || !bytes.Contains(envelope.Job.Result, []byte(secretStdin)) {
		t.Fatalf("async job result missing stdin output: %+v", envelope.Job)
	}
	if bytes.Contains(envelope.Job.ArgsShape, []byte(secretStdin)) || bytes.Contains(envelope.Job.ArgsShape, []byte("stdin")) {
		t.Fatalf("mcpJobView.ArgsShape leaked stdin or field names: %s", envelope.Job.ArgsShape)
	}
	if strings.Contains(logs.String(), secretStdin) || strings.Contains(logs.String(), `"stdin"`) {
		t.Fatalf("audit logs leaked stdin content or key: %s", logs.String())
	}
	families, err := registry.Gather()
	testutil.NoError(t, err)
	encodedMetrics, err := json.Marshal(families)
	testutil.NoError(t, err)
	if bytes.Contains(encodedMetrics, []byte(secretStdin)) || bytes.Contains(encodedMetrics, []byte("stdin")) {
		t.Fatalf("metrics leaked stdin content or key: %s", encodedMetrics)
	}
}
