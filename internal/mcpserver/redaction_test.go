package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type outputRouter struct {
	*testRouter
	result device.Result
}

func (r *outputRouter) Call(ctx context.Context, target device.ResolvedTarget, req device.ExecRequest) device.CallResult {
	r.testRouter.Call(ctx, target, req)
	return device.CallResult{Result: r.result}
}

func TestOutputRedactionAcrossMCPResponses(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "fixture"})
	testutil.NoError(t, err)
	actor := store.Actor{UserID: admin.ID, SessionHash: "session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	identity := oauth.Identity{UserID: admin.ID, UserEpoch: admin.TokenEpoch, ClientID: "test", GrantID: "grant"}
	info := device.Info{ID: "pc", OwnerUserID: admin.ID, Online: true, Description: "host 8.8.8.8", AllowedRoots: []string{"/srv/corp-123"}}
	const content = `{"content":"13800138000 127.0.0.1 8.8.8.8","matches":[{"text":"corp-123"}],"stdout":"TOKEN=unsafe","stderr":"corp-123","session_token":{"data":"private"},"count":9007199254740993}`
	router := &outputRouter{testRouter: &testRouter{devices: []device.Info{info}}, result: device.Result{Value: json.RawMessage(content)}}
	stored := `{"value":` + content + `,"is_error":true,"meta":{"exit_code":1}}`
	service := &fakeJobs{maxBytes: 1024, view: jobs.View{
		Job:     store.Job{ID: "job_1", DeviceID: "pc", Status: store.JobFailed, ResultJSON: json.RawMessage(stored)},
		Events:  []jobs.Event{{Seq: 1, Stream: "stdout", Chunk: "13800"}, {Seq: 2, Stream: "stdout", Chunk: "138000\n"}},
		LastSeq: 2, StreamGeneration: "gen",
	}}
	tools := []device.Tool{{Name: "read_file", InputSchema: device.ObjectSchema(map[string]any{"path": device.StringProperty("path")}, "path")}}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router, tools, slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	cs := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")
	args := map[string]any{"path": "corp-123"}
	read := func() *mcp.CallToolResult { return callJob(t, cs, "read_file", args) }
	if !bytes.Contains(structuredJobJSON(t, read()), []byte("13800138000")) {
		t.Fatal("output changed before opt-in")
	}
	cfg, cfgRev := db.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{{Pattern: `corp-\d+`, Exceptions: []string{}}}
	cfgRev, err = db.SetOutputRedactionForActor(ctx, cfgRev, cfg, actor)
	testutil.NoError(t, err)
	check := func(result *mcp.CallToolResult) string {
		t.Helper()
		text := result.Content[0].(*mcp.TextContent).Text
		for _, body := range []string{text, string(structuredJobJSON(t, result))} {
			var marker struct{ Redacted bool }
			testutil.NoError(t, json.Unmarshal([]byte(body), &marker))
			if !marker.Redacted {
				t.Fatalf("missing top-level redaction flag: %s", body)
			}
			for _, sensitive := range []string{"13800138000", "8.8.8.8", "corp-123", "unsafe", "private"} {
				if strings.Contains(body, sensitive) {
					t.Fatalf("MCP response leaked %q: %s", sensitive, body)
				}
			}
			if !strings.Contains(body, "[redacted]") {
				t.Fatalf("missing replacement: %s", body)
			}
		}
		return text
	}
	check(callJob(t, cs, "list_devices", map[string]any{}))
	check(callJob(t, cs, "get_device_context", map[string]any{"device": "pc"}))
	check(callJob(t, cs, "read_file", map[string]any{"path": "sample", "device": "missing"}))
	for _, result := range []*mcp.CallToolResult{
		read(),
		callJob(t, cs, "submit_job", map[string]any{"tool": "read_file", "arguments": args}),
		callJob(t, cs, "get_job", map[string]any{"job_id": "job_1", "since_seq": 1, "stream_generation": "gen"}),
	} {
		text := check(result)
		if result.IsError || !strings.Contains(text, "127.0.0.1") || !strings.Contains(text, "9007199254740993") {
			t.Fatalf("lost result metadata: %s", text)
		}
	}
	if got := check(callJob(t, cs, "get_job", map[string]any{"job_id": "job_1", "since_seq": 1, "include_result": false})); !strings.Contains(got, `"chunk":"[redacted]\n"`) || !strings.Contains(got, `"last_seq":2`) || strings.Contains(got, `"result":`) || !service.lines {
		t.Fatalf("get_job did not filter across cursor: %s", got)
	}
	if !bytes.Contains(router.args, []byte("corp-123")) || !bytes.Contains(service.args, []byte("corp-123")) || string(service.view.Job.ResultJSON) != stored || service.view.Events[0].Chunk != "13800" || info.AllowedRoots[0] != "/srv/corp-123" {
		t.Fatal("redaction changed an execution request or shared result")
	}
	router.result.Value = json.RawMessage(`{"content":"[redacted]","password":"[redacted]","token":[],"secret":{},"config":{"password":null,"secret":false,"api_key":true,"credential_interval_min":20}}`)
	unchanged := structuredJobJSON(t, read())
	for _, field := range []string{`"token":[]`, `"secret":{}`, `"password":null`, `"secret":false`, `"api_key":true`, `"credential_interval_min":20`} {
		if bytes.Contains(unchanged, []byte(`"redacted":`)) || !bytes.Contains(unchanged, []byte(field)) {
			t.Fatalf("unchanged output was flagged or rewritten: %s", unchanged)
		}
	}
	router.result.Value = json.RawMessage(`{"password":"false","secret":"null","token":1234}`)
	if got := structuredJobJSON(t, read()); bytes.Count(got, []byte(`"[redacted]"`)) != 3 || !bytes.Contains(got, []byte(`"redacted":true`)) {
		t.Fatalf("quoted literals or numeric credentials were exposed: %s", got)
	}
	router.result.Value = json.RawMessage(content)
	service.view.Events = []jobs.Event{{Seq: 1, Stream: "stdout", Chunk: "TOKEN=unsafe\n"}, {Seq: 2, Stream: "stdout", Chunk: "safe\n"}}
	suffix := structuredJobJSON(t, callJob(t, cs, "get_job", map[string]any{"job_id": "job_1", "since_seq": 1, "include_result": false}))
	if bytes.Contains(suffix, []byte(`"redacted":`)) || !bytes.Contains(suffix, []byte(`"chunk":"safe\n"`)) {
		t.Fatalf("skipped progress affected the flag: %s", suffix)
	}
	check(callJob(t, cs, "get_job", map[string]any{"job_id": "job_1", "since_seq": 2}))
	const source = `{"path":"Example.cs","content":"class TicketRowCell : IVirtualizedGridCell\nstring starToken = \"★\" + term;","stdout":"password: MyPw"}`
	router.result.Value = json.RawMessage(source)
	service.view.Job.ToolName = "read_file"
	service.view.Job.ResultJSON = json.RawMessage(`{"value":` + source + `}`)
	for _, result := range []*mcp.CallToolResult{read(), callJob(t, cs, "get_job", map[string]any{"job_id": "job_1"})} {
		body := check(result)
		if !strings.Contains(body, "IVirtualizedGridCell") || !strings.Contains(body, "★") || strings.Contains(body, "MyPw") {
			t.Fatalf("source exception must be confined to file content: %s", body)
		}
	}
	router.result.Value = json.RawMessage(`{"path":"config.yaml","content":"- password: MyPw\n  user: alice\n"}`)
	if got := check(read()); strings.Contains(got, "MyPw") {
		t.Fatalf("YAML value leaked: %s", got)
	}
	router.result.Value = json.RawMessage(content)
	service.view.Events = []jobs.Event{
		{Seq: 1, Stream: "stdout", Chunk: "- password: My"},
		{Seq: 2, Stream: "stdout", Chunk: "Pw\n  user: alice\nvar tok"},
		{Seq: 3, Stream: "stdout", Chunk: "en = \"unsafe\";\n"},
	}
	service.view.LastSeq = 3
	got := check(callJob(t, cs, "get_job", map[string]any{"job_id": "job_1", "since_seq": 1, "include_result": false}))
	if !strings.Contains(got, `- password: [redacted]\n`) || !strings.Contains(got, `var token = \"[redacted]\";\n`) {
		t.Fatalf("split credential lines projected incorrectly: %s", got)
	}
	const page = `{"file_revision":"` + testFileRevision + `","content":"13800138000"}`
	router.result.Value = json.RawMessage(page)
	service.view = jobs.View{Job: store.Job{
		ID: "job_1", DeviceID: "pc", ToolName: "read_file", Status: store.JobSucceeded,
		ResultJSON: json.RawMessage(`{"value":` + page + `}`),
	}}
	poll := func() *mcp.CallToolResult { return callJob(t, cs, "get_job", map[string]any{"job_id": "job_1"}) }
	for _, result := range []*mcp.CallToolResult{read(), poll()} {
		if body := check(result); !strings.Contains(body, testFileRevision) {
			t.Fatalf("content redaction discarded an intact revision: %s", body)
		}
	}
	// A partial regex match must withhold the entire token on both MCP paths.
	cfg.Rules = append(cfg.Rules, config.OutputRule{Pattern: `^r1\.AAA`, Exceptions: []string{}})
	cfgRev, err = db.SetOutputRedactionForActor(ctx, cfgRev, cfg, actor)
	testutil.NoError(t, err)
	for _, result := range []*mcp.CallToolResult{read(), callJob(t, cs, "submit_job", map[string]any{"tool": "read_file", "arguments": args}), poll()} {
		body := check(result)
		if result.IsError || strings.Contains(body, `"file_revision"`) || !strings.Contains(body, `"revision_unavailable":true`) {
			t.Fatalf("rewritten revision presented as usable: %s", body)
		}
	}
	cfg.Enabled = false
	_, err = db.SetOutputRedactionForActor(ctx, cfgRev, cfg, actor)
	testutil.NoError(t, err)
	for _, result := range []*mcp.CallToolResult{read(), poll()} {
		body := structuredJobJSON(t, result)
		if !bytes.Contains(body, []byte("13800138000")) || !bytes.Contains(body, []byte(testFileRevision)) || bytes.Contains(body, []byte("revision_unavailable")) {
			t.Fatalf("live disable did not restore original output: %s", body)
		}
	}
}

func TestFileReceiptsSurviveOutputRedaction(t *testing.T) {
	r, err := config.NewOutputRedactor(config.OutputRedactionConfig{Rules: []config.OutputRule{{Pattern: "^(file_|execution_).*"}}})
	testutil.NoError(t, err)
	for _, code := range []string{"file_changed", "file_exists", "file_published_unsynced", "execution_outcome_unknown", "file_private"} {
		result := device.StatusFailure(code, "file_private")
		got, changed := projectToolOutput(result, r, device.ToolWriteFile)
		fields := got.Value.(map[string]any)
		want := code
		if code == "file_private" {
			want = "[redacted]"
		}
		if !changed || !got.IsError || fields["status"] != want || fields["error"] != "[redacted]" {
			t.Fatalf("projected %s receipt: %+v", code, fields)
		}
	}
}

func TestRedactedResponseBudget(t *testing.T) {
	r, err := config.NewOutputRedactor(config.OutputRedactionConfig{})
	testutil.NoError(t, err)
	// A sensitive key grows by nine bytes. Only the new marker takes the
	// synchronous response past the limit.
	value := map[string]any{"password": "x", "content": ""}
	original := device.Result{Value: value}
	empty, err := json.Marshal(original)
	testutil.NoError(t, err)
	value["content"] = strings.Repeat("x", redactedResultBudget-len(empty)-9)
	encoded, err := json.Marshal(original)
	testutil.NoError(t, err)
	result, changed := projectToolOutput(original, r, "read_file")
	frame, err := json.Marshal(device.WithDevice(result, strings.Repeat("x", 32)))
	testutil.NoError(t, err)
	if !changed || len(frame) > limits.ToolResultBytes || result.IsError || result.Meta == nil || !result.Meta.Truncated ||
		!bytes.Contains(frame, []byte(`"redacted":true`)) || !bytes.Contains(frame, []byte(`"password":"[redacted]"`)) {
		t.Fatalf("bounded tool result lost its redaction flag or exceeded the limit (%d bytes)", len(frame))
	}
	view := jobs.View{Job: store.Job{ID: "job_test", ResultJSON: encoded}}
	result = jobViewResult(view, jobViewOptions{redactor: r})
	envelope := result.Value.(mcpJobViewEnvelope)
	if !jobResultFits(result) || !envelope.Redacted || !bytes.Contains(envelope.Job.Result, []byte(`"redacted":true`)) {
		t.Fatal("bounded job result lost its redaction flag or exceeded the limit")
	}
}

func TestSearchRedactionTruncatesAtMatchBoundary(t *testing.T) {
	r, err := config.NewOutputRedactor(config.OutputRedactionConfig{})
	testutil.NoError(t, err)
	// The last match fits until its short values expand into redaction markers.
	tail := strings.Repeat("<", (limits.TextOutputBytes-10*1024)/6) + strings.Repeat(" secret=x", 1024)
	const source = `var ticket = new Row(password: "x");`
	original := device.Result{Value: map[string]any{"truncated": false, "matches": []any{
		map[string]any{"path": "Row.cs", "line": 7, "text": source},
		map[string]any{"path": "Config.yaml", "line": 8, "text": tail},
	}}}
	raw, err := json.Marshal(original)
	testutil.NoError(t, err)
	testutil.Require(t, len(raw) <= limits.TextOutputBytes, "original search exceeded the executor budget")
	projected, _ := projectToolOutput(original, r, "search_content")
	sync, err := json.Marshal(projected)
	testutil.NoError(t, err)
	view := jobs.View{Job: store.Job{ID: "job_test", ToolName: "search_content", ResultJSON: raw}}
	reply := jobViewResult(view, jobViewOptions{redactor: r})
	job := reply.Value.(mcpJobViewEnvelope)
	testutil.Require(t, len(sync) <= redactedResultBudget && jobResultFits(reply) && job.Redacted, "invalid bounded search response")
	for _, body := range [][]byte{sync, job.Job.Result} {
		var result struct {
			Value struct {
				Truncated, Redacted bool
				Matches             []struct {
					Path, Text string
					Line       int
				}
			}
		}
		testutil.NoError(t, json.Unmarshal(body, &result))
		got := result.Value
		if !got.Truncated || !got.Redacted || len(got.Matches) != 1 || got.Matches[0].Line != 7 ||
			got.Matches[0].Path != "Row.cs" || got.Matches[0].Text != source {
			t.Fatalf("invalid bounded search: %s", body[:min(512, len(body))])
		}
	}
}

func TestReadFileCursorAfterRedactionTruncatesPage(t *testing.T) {
	r, err := config.NewOutputRedactor(config.OutputRedactionConfig{Rules: []config.OutputRule{{Pattern: `^r1\.`}}})
	testutil.NoError(t, err)
	// The page fits with JSON escaping until the short tokens expand to markers.
	const lines = 6000
	content := strings.Repeat("token=x "+strings.Repeat("<", 231)+"\n", lines)
	original := device.Result{Value: map[string]any{
		"path": "sample.txt", "content": content, "file_bytes": len(content), "truncated": false,
		"start_line": 1, "end_line": lines, "total_lines": lines, "file_revision": testFileRevision,
	}}
	raw, err := json.Marshal(original)
	testutil.NoError(t, err)
	testutil.Require(t, len(raw) < limits.TextOutputBytes, "original page exceeds the executor budget")
	for _, route := range []string{"sync", "job"} {
		t.Run(route, func(t *testing.T) {
			var encoded []byte
			if route == "job" {
				view := jobs.View{Job: store.Job{ID: "job_test", ToolName: "read_file", ResultJSON: raw}}
				reply := jobViewResult(view, jobViewOptions{redactor: r})
				envelope := reply.Value.(mcpJobViewEnvelope)
				testutil.Require(t, jobResultFits(reply) && envelope.Redacted, "invalid projected job")
				encoded = envelope.Job.Result
			} else {
				reply, _ := projectToolOutput(original, r, "read_file")
				encoded, err = json.Marshal(reply)
				testutil.NoError(t, err)
				testutil.Require(t, len(encoded) <= redactedResultBudget, "oversized synchronous reply")
			}
			var result struct {
				Value struct {
					Content             string
					Truncated, Redacted bool
					End                 int  `json:"end_line"`
					Total               int  `json:"total_lines"`
					FileBytes           int  `json:"file_bytes"`
					RevisionUnavailable bool `json:"revision_unavailable"`
				}
			}
			testutil.NoError(t, json.Unmarshal(encoded, &result))
			page := result.Value
			returned := 1 + strings.Count(strings.TrimSuffix(page.Content, "\n"), "\n")
			if !page.Truncated || !page.Redacted || !page.RevisionUnavailable || strings.Contains(page.Content, "token=x") ||
				page.FileBytes != len(content) || page.Total != lines || page.End != returned || returned >= lines || returned < 2 {
				t.Fatalf("invalid redacted page: returned=%d end=%d total=%d bytes=%d truncated=%t redacted=%t", returned, page.End, page.Total, page.FileBytes, page.Truncated, page.Redacted)
			}
		})
	}
}

func TestRedactProgressAcrossPolls(t *testing.T) {
	r, err := config.NewOutputRedactor(config.OutputRedactionConfig{Phones: true, PublicIPs: true})
	testutil.NoError(t, err)
	view := jobs.View{Job: store.Job{Status: store.JobRunning}, LastSeq: 2, Events: []jobs.Event{
		{Seq: 1, Stream: "stdout", Chunk: "ok\nTOKEN=first"}, {Seq: 2, Stream: "stderr", Chunk: "warn 8.8."},
	}}
	first := view
	changed := redactProgress(&first, jobs.ProgressCursor{}, r)
	if changed || len(first.Events) != 1 || first.Events[0].Chunk != "ok\n" {
		t.Fatalf("partial line exposed: %+v", first.Events)
	}
	view.Events = append(view.Events, jobs.Event{Seq: 3, Stream: "stderr", Chunk: "8.8\n"}, jobs.Event{Seq: 4, Stream: "stdout", Chunk: "second\nafter\n"})
	view.LastSeq = 4
	next := view
	changed = redactProgress(&next, jobs.ProgressCursor{Seq: first.LastSeq}, r)
	if !changed || len(next.Events) != 2 || next.Events[0].Chunk != "warn [redacted]\n" || next.Events[1].Chunk != "TOKEN=[redacted]\nafter\n" || next.Events[1].Seq != 4 {
		t.Fatalf("broken cross-cursor projection: %+v", next.Events)
	}
	view.EventsTruncated = true
	redactProgress(&view, jobs.ProgressCursor{}, r)
	if len(view.Events) != 0 || !view.EventsTruncated || view.LastSeq != 4 {
		t.Fatalf("untrusted stream gap: %+v", view)
	}
}

func TestMCPDeviceRedactionScope(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "fixture"})
	testutil.NoError(t, err)
	actor := store.Actor{UserID: admin.ID, SessionHash: "session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	identity := oauth.Identity{UserID: admin.ID, UserEpoch: admin.TokenEpoch, ClientID: "test", GrantID: "grant"}
	const text = "shared alpha-42 beta-42"
	router := &outputRouter{testRouter: &testRouter{}, result: device.Result{Value: map[string]string{"content": text, "device": "beta"}}}
	for _, id := range []string{"alpha", "beta"} {
		_, err := db.CreateDeviceOwned(ctx, id, text, admin.ID)
		testutil.NoError(t, err)
		row, err := db.Device(ctx, id)
		testutil.NoError(t, err)
		snap, err := db.DeviceOutputRedactionSnapshot(ctx, id, admin.ID)
		testutil.NoError(t, err)
		cfg := snap.Settings
		cfg.Enabled = true
		cfg.Rules = []config.OutputRule{{Name: id, Pattern: id + `-\d+`, Exceptions: []string{}}}
		_, err = db.SetDeviceOutputRedactionForActor(ctx, store.DeviceRef{ID: id, Generation: row.Generation}, snap.Revision, cfg, actor)
		testutil.NoError(t, err)
		router.devices = append(router.devices, device.Info{ID: id, OwnerUserID: admin.ID, Online: true, Description: text, Workspace: "/" + text, AllowedRoots: []string{"/" + text}})
	}
	service := &fakeJobs{maxBytes: 1024, view: jobs.View{
		Job:    store.Job{ID: "job_1", OwnerUserID: admin.ID, DeviceID: "alpha", Status: store.JobSucceeded, ResultJSON: json.RawMessage(`{"value":{"content":"` + text + `"}}`)},
		Events: []jobs.Event{{Seq: 1, Stream: "stdout", Chunk: "alpha-"}, {Seq: 2, Stream: "stdout", Chunk: "42 beta-42\n"}}, LastSeq: 2, StreamGeneration: "gen",
	}}
	tools := []device.Tool{
		{Name: "read_file", InputSchema: device.ObjectSchema(map[string]any{})},
		{Name: "search_content", InputSchema: device.ObjectSchema(map[string]any{})},
		{Name: "run_command", InputSchema: device.ObjectSchema(map[string]any{})},
	}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router, tools, slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	cs := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")
	check := func(result *mcp.CallToolResult, want, forbidden string) {
		t.Helper()
		for _, body := range []string{result.Content[0].(*mcp.TextContent).Text, string(structuredJobJSON(t, result))} {
			if !strings.Contains(body, want) || strings.Contains(body, forbidden) {
				t.Fatalf("want %q without %q, got: %s", want, forbidden, body)
			}
		}
	}
	poll := func() *mcp.CallToolResult {
		return callJob(t, cs, "get_job", map[string]any{"job_id": "job_1", "since_seq": 1})
	}
	check(poll(), `"chunk":"[redacted] beta-42\n"`, "alpha-42")
	if !service.lines {
		t.Fatal("missing device-specific progress prefix")
	}
	service.view.Job.DeviceID = "unconfigured"
	check(poll(), text, "[redacted]")
	if service.lines || service.cursor.Seq != 1 {
		t.Fatal("an unrelated device changed the requested cursor")
	}
	service.view.Job.DeviceID = "alpha"
	global, globalRev := db.GlobalOutputRedactionSnapshot()
	global.Enabled = true
	global.Rules = []config.OutputRule{{Pattern: `shared|^masked\.cs$|^internal-[0-9]+$`, Exceptions: []string{}}}
	_, err = db.SetOutputRedactionForActor(ctx, globalRev, global, actor)
	testutil.NoError(t, err)
	alpha, beta := "[redacted] [redacted] beta-42", "[redacted] alpha-42 [redacted]"
	check(callJob(t, cs, "read_file", map[string]any{"device": "alpha"}), alpha, "alpha-42")
	check(callJob(t, cs, "read_file", map[string]any{"device": "beta"}), beta, "beta-42")
	check(callJob(t, cs, "submit_job", map[string]any{"device": "alpha", "tool": "read_file", "arguments": map[string]any{}}), alpha, "alpha-42")
	check(poll(), alpha, "alpha-42")
	for _, call := range []string{"list_devices", "read_file"} {
		result := callJob(t, cs, call, map[string]any{})
		check(result, alpha, "shared")
		check(result, beta, "shared")
	}

	search := func(value string) []*mcp.CallToolResult {
		t.Helper()
		router.result.Value = json.RawMessage(value)
		service.view.Job.ToolName = "search_content"
		service.view.Job.ResultJSON = json.RawMessage(`{"value":` + value + `}`)
		return []*mcp.CallToolResult{
			callJob(t, cs, "search_content", map[string]any{"device": "alpha"}),
			callJob(t, cs, "submit_job", map[string]any{"device": "alpha", "tool": "search_content", "arguments": map[string]any{}}),
			poll(),
		}
	}
	service.view.Events = nil
	for _, result := range search(`{"matches":[{"path":"Row.csx","line":7,"text":"var token = before;"}]}`) {
		check(result, "var token = before;", `"redacted":`)
	}
	check(callJob(t, cs, "run_command", map[string]any{"device": "alpha"}), "var token = [redacted];", "before")

	const window = `{"matches":[
		{"path":"masked.cs","line":3,"before":["","var token = shared;"],"text":"match","after":["var password = alpha-42;"]},
		{"path":"key.pem","line":2,"before":["-----BEGIN PRIVATE KEY-----"],"text":"key-body","after":["key-tail","-----END PRIVATE KEY-----"]},
		{"path":"key.pem","line":3,"before":["key-body"],"text":"key-tail","after":["-----END PRIVATE KEY-----"]},
		{"path":"key.pem","line":20,"before":["public"],"text":"safe hit","after":["public"]},
		{"path":"config.sh","line":1,"text":"match","after":["PASSWORD=opaque"]},
		{"path":"source.go","line":2,"before":["internal-1"],"text":"internal-2","after":["internal-3"]}
	]}`
	for _, result := range search(window) {
		check(result, `"before":["","var token = [redacted];"]`, "shared")
		check(result, `"after":["var password = [redacted];"]`, "alpha-42")
		check(result, `"text":"[redacted]"`, "key-body")
		check(result, `"after":["PASSWORD=[redacted]"]`, "opaque")
		check(result, `"redacted":true`, "key-tail")
		check(result, `"text":"safe hit"`, "internal-")
	}

	const mixed = `{"path":"Root.cs","text":"token=root","matches":[
		{"path":"masked.cs","text":"var token = new Row(shared, alpha-42);","other":"token=other"},
		{"text":"token=missing"},
		[{"path":"Nested.cs","text":"token=nested"}]
	],"unrelated":{"matches":[{"path":"Other.cs","text":"token=unrelated"}]}}`
	service.view.Events = []jobs.Event{{Seq: 2, Stream: "stdout", Chunk: "var token = progress;\n"}}
	for i, result := range search(mixed) {
		for _, body := range []string{result.Content[0].(*mcp.TextContent).Text, string(structuredJobJSON(t, result))} {
			var marker struct{ Redacted bool }
			testutil.NoError(t, json.Unmarshal([]byte(body), &marker))
			if !marker.Redacted || !strings.Contains(body, "var token = new Row([redacted], [redacted]);") ||
				strings.Contains(body, "masked.cs") || strings.Count(body, "token=[redacted]") != 5 ||
				i > 0 && !strings.Contains(body, "var token = [redacted];") {
				t.Fatalf("source context escaped the direct match or bypassed a policy: %s", body)
			}
		}
	}

	service.view.Job.ToolName = device.ToolRunCommand
	service.view.Job.ResultJSON = json.RawMessage(`{"value":{"stdout":"alpha-42"}}`)
	service.view.Events = []jobs.Event{{Seq: 2, Stream: "stdout", Chunk: "alpha-42"}}
	submitted := callJob(t, cs, "submit_job", map[string]any{"device": "alpha", "tool": "run_command", "arguments": map[string]any{}})
	check(submitted, `"stdout":"[redacted]"`, "alpha-42")
	check(submitted, `"events":[]`, `"chunk":`)
	check(submitted, `"last_seq":3`, "alpha-42")
	check(poll(), `"chunk":"[redacted]"`, "alpha-42")
}

func TestMCPOutputRedactionPreservesBenignIdentifiersAndMetadata(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "fixture"})
	testutil.NoError(t, err)
	actor := store.Actor{UserID: admin.ID, SessionHash: "session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	identity := oauth.Identity{UserID: admin.ID, UserEpoch: admin.TokenEpoch, ClientID: "test", GrantID: "grant"}

	cfg, cfgRev := db.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	_, err = db.SetOutputRedactionForActor(ctx, cfgRev, cfg, actor)
	testutil.NoError(t, err)

	const payload = `{
		"key":"value",
		"sort_key":"name",
		"author":"alice",
		"auth_mode":"oidc",
		"max_tokens":4096,
		"token_count":42,
		"api_key":"secret-api-value",
		"private_key":"secret-private-value",
		"stdout":"composer@2.4::IComposer/default bluetooth.audio@2.1::IBluetoothAudioProvidersFactory/default std::bad_alloc .divider::before $1::bigint 1.2.3.4.5 192.0.2.1 198.51.100.7 203.0.113.9 2001:db8::a zygisk-12345678901234567890 task-20260401-redaction-fix.md pjsk-12345678901234567890 sk-readme-documentation-guide -rw-r--r-- 1 root root 1456789 1970-01-01 08:00 microdroid_initrd_debuggable.img",
		"stderr":"Authorization: Bearer live-secret sk-proj-abc_def-0123456789 2001:4860:4860::8888 2606:4700:4700::1111 ::ffff:8.8.4.4"
	}`
	info := device.Info{ID: "pc", OwnerUserID: admin.ID, Online: true}
	router := &outputRouter{testRouter: &testRouter{devices: []device.Info{info}}, result: device.Result{Value: json.RawMessage(payload)}}
	tools := []device.Tool{{Name: "run_command", InputSchema: device.ObjectSchema(map[string]any{})}}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router, tools, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	cs := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")

	res := callJob(t, cs, "run_command", map[string]any{})
	body := string(structuredJobJSON(t, res))
	for _, preserved := range []string{
		`"key":"value"`, `"sort_key":"name"`, `"author":"alice"`, `"auth_mode":"oidc"`,
		`"max_tokens":4096`, `"token_count":42`,
		"composer@2.4::IComposer/default",
		"bluetooth.audio@2.1::IBluetoothAudioProvidersFactory/default",
		"std::bad_alloc", ".divider::before", "$1::bigint", "1.2.3.4.5",
		"192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::a",
		"zygisk-12345678901234567890", "task-20260401-redaction-fix.md",
		"pjsk-12345678901234567890", "sk-readme-documentation-guide",
		"1456789 1970-01-01 08:00 microdroid_initrd_debuggable.img",
	} {
		if !strings.Contains(body, preserved) {
			t.Errorf("MCP output over-redacted %q: %s", preserved, body)
		}
	}
	for _, secret := range []string{
		"secret-api-value", "secret-private-value", "live-secret",
		"sk-proj-abc_def-0123456789", "2001:4860:4860::8888", "2606:4700:4700::1111", "::ffff:8.8.4.4",
	} {
		if strings.Contains(body, secret) {
			t.Errorf("MCP output leaked secret %q: %s", secret, body)
		}
	}
}

func TestReadFileLineNumbersRedactionPreservesPrefixes(t *testing.T) {
	r, err := config.NewOutputRedactor(config.OutputRedactionConfig{
		Enabled: true,
		Rules: []config.OutputRule{
			{Name: "line-start", Pattern: `(?m)^ANCHORED_ENTRY=\S+`, Exceptions: []string{}},
			{Name: "first-line-caret", Pattern: `^FIRST_LINE_ENTRY=\S+`, Exceptions: []string{}},
		},
	})
	testutil.NoError(t, err)
	yamlResult := device.Result{Value: map[string]any{
		"path": "config.yaml", "content": "1│password: MyPw\n2│user: alice\n",
		"file_bytes": 33, "truncated": false, "start_line": 1, "end_line": 2, "total_lines": 2,
	}}
	projected, changed := projectToolOutput(yamlResult, r, "read_file")
	fields := projected.Value.(map[string]any)
	if !changed || fields["content"] != "1│password: [redacted]\n2│user: alice\n" || fields["redacted"] != true {
		t.Fatalf("unexpected numbered YAML redaction: changed=%v value=%+v", changed, fields)
	}
	pyResult := device.Result{Value: map[string]any{
		"path": "test_sample.py", "content": "10│secret_arg = \"dummy\"\n11│token = \"x\"\n",
		"file_bytes": 41, "truncated": false, "start_line": 10, "end_line": 11, "total_lines": 11,
	}}
	projected, changed = projectToolOutput(pyResult, r, "read_file")
	fields = projected.Value.(map[string]any)
	if changed || fields["content"] != "10│secret_arg = \"dummy\"\n11│token = \"x\"\n" {
		t.Fatalf("numbered source read was unexpectedly redacted: changed=%v value=%+v", changed, fields)
	}

	// Regression: a quoted sensitive switch case in Markdown followed by a numbered
	// code line must not mistake the next line's number prefix for a JSON number value.
	mdContent := "82│switch client.AuthMethod {\n83│case \"client_secret_basic\", \"client_secret_post\":\n84│\tgrant, err = renew()\n"
	mdResult := device.Result{Value: map[string]any{
		"path": "notes.md", "content": mdContent,
		"file_bytes": len(mdContent), "truncated": false, "start_line": 82, "end_line": 84, "total_lines": 84,
	}}
	projected, changed = projectToolOutput(mdResult, r, "read_file")
	fields = projected.Value.(map[string]any)
	if changed || fields["content"] != mdContent {
		t.Fatalf("numbered Markdown case label corrupted next line prefix: changed=%v content=%q", changed, fields["content"])
	}

	// Line-start anchors (^ and (?m)^) must match the underlying file content even when numbered.
	anchoredResult := device.Result{Value: map[string]any{
		"path": "notes.txt", "content": "10│FIRST_LINE_ENTRY=alpha\n11│ANCHORED_ENTRY=beta\n",
		"file_bytes": 43, "truncated": false, "start_line": 10, "end_line": 11, "total_lines": 11,
	}}
	projected, changed = projectToolOutput(anchoredResult, r, "read_file")
	fields = projected.Value.(map[string]any)
	if !changed || fields["content"] != "10│[redacted]\n11│[redacted]\n" {
		t.Fatalf("numbered read bypassed line-start anchors: changed=%v content=%q", changed, fields["content"])
	}

	// Multiline PEM redaction keeps surviving line numbers aligned while still applying line-start anchors.
	pemInput := "1│header\n2│-----BEGIN" + " PRIVATE KEY-----\n3│body-line\n4│-----END" + " PRIVATE KEY-----\n5│FIRST_LINE_ENTRY=gamma\n"
	pemResult := device.Result{Value: map[string]any{
		"path": "bundle.txt", "content": pemInput,
		"file_bytes": len(pemInput), "truncated": false, "start_line": 1, "end_line": 5, "total_lines": 5,
	}}
	projected, changed = projectToolOutput(pemResult, r, "read_file")
	fields = projected.Value.(map[string]any)
	if !changed || fields["content"] != "1│header\n2│[redacted]\n5│[redacted]\n" {
		t.Fatalf("numbered multiline PEM redaction misaligned lines: changed=%v content=%q", changed, fields["content"])
	}
}
