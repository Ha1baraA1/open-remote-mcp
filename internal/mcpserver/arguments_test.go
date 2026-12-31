package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const testFileRevision = "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestMCPToolArguments(t *testing.T) {
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}, {ID: "other", Online: true}}}
	service := &fakeJobs{maxBytes: 1 << 20}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "test", GrantID: "grant", DeviceScope: device.SelectedDevicesScope("pc")}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, storetest.Open(t), router, router,
		append(executor.Tools(), terminal.Tools()...), slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2025-11-25")
	call := func(tool, args string) {
		t.Helper()
		result := callJob(t, session, tool, json.RawMessage(args))
		if result.IsError {
			t.Fatalf("%s failed: %s", tool, structuredJobJSON(t, result))
		}
	}
	for _, tc := range []struct {
		tool, args, want string
	}{
		{"run_command", `{"command":"printf 45.0","timeout_seconds":45.0}`, `{"command":"printf 45.0","timeout_seconds":45}`},
		{"run_command", `{"de\u0076ice":"pc","command":"true","timeout_seconds":4.5e1}`, `{"command":"true","timeout_seconds":45}`},
		{"run_command", `{"command":"true","env":{"EMPTY":"","device":"other"}}`, `{"command":"true","env":{"EMPTY":"","device":"other"}}`},
		{"session_start", `{"name":"a","env":{"TASK":"one"}}`, `{"name":"a","env":{"TASK":"one"}}`},
		{"write_file", `{"path":"a","content":"","if_absent":true,"mode":"0700"}`, `{"path":"a","content":"","if_absent":true,"mode":"0700"}`},
		{"read_file", `{"path":"a","start_line":0.001e3,"end_line":20.00}`, `{"path":"a","start_line":1,"end_line":20}`},
		{"read_file", `{"path":"a","tail_lines":5e1,"line_numbers":true,"allow_lossy":true}`, `{"path":"a","tail_lines":50,"line_numbers":true,"allow_lossy":true}`},
		{"read_image", `{"path":"a","max_dimension":20480e-1}`, `{"path":"a","max_dimension":2048}`},
		{"session_read", `{"name":"a","lines":1E+03}`, `{"name":"a","lines":1000}`},
		{"list_directory", `{"path":"a","depth":5.00,"max_entries":1e3}`, `{"path":"a","depth":5,"max_entries":1000}`},
		{"search_files", `{"path":"a","pattern":"*","max_results":2e2}`, `{"path":"a","pattern":"*","max_results":200}`},
		{"search_content", `{"path":"a","pattern":"x","max_results":1.0,"context_lines":5.0}`, `{"path":"a","pattern":"x","max_results":1,"context_lines":5}`},
	} {
		call(tc.tool, tc.args)
		var got, want map[string]json.RawMessage
		testutil.NoError(t, json.Unmarshal(router.args, &got))
		testutil.NoError(t, json.Unmarshal([]byte(tc.want), &want))
		if router.target != "pc" || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s forwarded %s to %q, want %s", tc.tool, router.args, router.target, tc.want)
		}
	}
	call("submit_job", `{"device":"pc","tool":"run_command","arguments":{"timeout_seconds":6.0e1,"command":"true"},"timeout_seconds":7.2e3,"wait_seconds":6e1}`)
	if service.target.DeviceID != "pc" || service.timeout != 7200 || service.wait != 60 || !bytes.Contains(service.args, []byte(`"timeout_seconds":60`)) {
		t.Fatalf("job timeout=%d wait=%d arguments=%s", service.timeout, service.wait, service.args)
	}
	call("submit_job", `{"tool":"read_file","arguments":{"path":"a","start_line":1.0},"idempotency_key":"read-retry"}`)
	if service.wait != 0 || service.key != "read-retry" || string(service.args) != `{"path":"a","start_line":1}` {
		t.Fatalf("implicit route wait=%d key=%q arguments=%s", service.wait, service.key, service.args)
	}
	for _, tc := range []struct {
		raw string
		seq int64
	}{
		{"1.79758481256102e+15", 1797584812561020}, {"1797584812561020.0", 1797584812561020},
		{"9007199254740993.0", 9007199254740993}, {"92233720368547758070e-1", math.MaxInt64},
		{"-0.000e+99999999999999999999", 0}, {"1" + strings.Repeat("0", 65536) + "e-65536", 1},
	} {
		call("get_job", `{"job_id":"j","stream_generation":"gen","wait_seconds":2.5e1,"since_seq":`+tc.raw+`}`)
		if service.cursor.Seq != tc.seq || service.cursor.Generation != "gen" || service.wait != 25 {
			t.Fatalf("get_job cursor=%+v wait=%d, want seq=%d", service.cursor, service.wait, tc.seq)
		}
	}
	call("list_jobs", `{"device":"pc","limit":1e2}`)
	if service.filter.Limit != 100 || service.filter.DeviceID != "pc" {
		t.Fatalf("lost native device filter: %+v", service.filter)
	}

	lookups := router.getCalls + router.listCalls
	var oversizedEnv []string
	for i := range 33 {
		oversizedEnv = append(oversizedEnv, fmt.Sprintf(`"K%d":""`, i))
	}
	for _, tc := range []struct {
		tool, args, message, forbid string
	}{
		{"run_command", `{"command":"x","env":{` + strings.Join(oversizedEnv, ",") + `}}`, "env must have at most 32 properties", ""},
		{"run_command", `{"command":"x","env":{"a-b":"secret-val"}}`, `env contains invalid property name \"a-b\"`, "secret-val"},
		{"run_command", `{"command":"x","env":{"A":"x","\u0041":"y"}}`, "duplicate", ""},
		{"run_capability", `{"capability":"logs","arguments":{` + strings.Join(oversizedEnv[:17], ",") + `}}`, "arguments must have at most 16 properties", ""},
		{"submit_job", `{"tool":"run_capability","arguments":{"capability":"logs","arguments":{` + strings.Join(oversizedEnv[:17], ",") + `}}}`, "arguments must have at most 16 properties", ""},
		{"run_capability", `{"capability":"logs","arguments":{"pod":"x","\u0070od":"y"}}`, "duplicate", ""},
		{"submit_job", `{"tool":"run_capability","arguments":{"capability":"logs","arguments":{"pod":"x","\u0070od":"y"}}}`, "duplicate", ""},
		{"run_capability", `{"capability":"logs","arguments":null}`, "arguments must be a JSON object", ""},
		{"submit_job", `{"tool":"run_capability","arguments":{"capability":"logs","arguments":[]}}`, "arguments must be a JSON object", ""},
		{"session_start", `{"name":"a","env":null}`, "env must be an object", ""},
		{"session_start", `{"name":"a","env":{"a-b":"secret-val"},"cwd":"."}`, `env contains invalid property name \"a-b\"`, "secret-val"},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","env":{"A":null}}}`, "arguments.env.* must be a string", ""},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","env":{` + strings.Join(oversizedEnv, ",") + `}}}`, "arguments.env must have at most 32 properties", ""},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","env":{"a-b":"secret-val"}}}`, `arguments.env contains invalid property name \"a-b\"`, "secret-val"},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","step_id":"secret-val","alpha_extra":1}}`, `unexpected field \"arguments.alpha_extra\"`, "secret-val"},
		{"submit_job", `{"tool":"run_command","arguments":{}}`, `missing required field \"arguments.command\"`, ""},
		{"read_file", `{"path":"a","for_edit":true}`, `unexpected field \"for_edit\"`, ""},
		{"write_file", `{"path":"a","content":""}`, "if_revision", ""},
		{"write_file", `{"path":"a","content":"","if_absent":false}`, "if_absent", ""},
		{"write_file", `{"path":"a","content":"","if_absent":true,"if_revision":"` + testFileRevision + `"}`, "if_revision", testFileRevision},
		{"submit_job", `{"tool":"write_file","arguments":{"path":"a","content":"","if_revision":null}}`, "arguments.if_revision", ""},
		{"submit_job", `{"tool":"write_file","arguments":{"path":"a","content":"","if_revision":"r1.invalid"}}`, "arguments.if_revision", "r1.invalid"},
		{"edit_file", `{"path":"a","old_text":"x","new_text":"y"}`, "if_revision", ""},
		{"submit_job", `{"tool":"edit_file","arguments":{"path":"a","edits":[{"old_text":"x","new_text":"y","if_revision":"` + testFileRevision + `"}]}}`, "arguments.edits[0].if_revision", testFileRevision},
		{"submit_job", `{"tool":"write_file","arguments":{"path":"f","content":"","if_absent":true,"mode":"0777"}}`, `arguments.mode must be one of \"0600\", \"0644\", \"0700\", \"0755\"`, "0777"},
		{"submit_job", `{"tool":"edit_file","arguments":{"path":"f","if_revision":"` + testFileRevision + `","edits":[{"old_text":"a","new_text":"b"}],"old_text":"secret-val"}}`, `unexpected field \"arguments.old_text\"`, "secret-val"},
		{"submit_job", `{"tool":"edit_file","arguments":{"path":"f","if_revision":"` + testFileRevision + `"}}`, `missing required fields \"arguments.end_line\", \"arguments.expected_end_prefix\", \"arguments.expected_start_prefix\", \"arguments.new_text\", \"arguments.start_line\"`, ""},
		{"submit_job", `{"tool":"edit_file","arguments":{"path":"f","if_revision":"` + testFileRevision + `","old_text":"a"}}`, `missing required field \"arguments.new_text\"`, ""},
		{"write_file", `{"path":"f","content":"","if_absent":true,"mode":"0777"}`, `mode must be one of \"0600\", \"0644\", \"0700\", \"0755\"`, "0777"},
		{"write_file", `{"path":"f","content":"","if_absent":true,"mode":644}`, "mode must be a string", ""},
		{"search_content", `{"path":".","pattern":"x","context_lines":6}`, "context_lines is out of range [0, 5]", ""},
		{"search_content", `{"path":".","pattern":"x","context_lines":null}`, "context_lines must be an integer", ""},
		{"read_file", `{"path":"a","line_numbers":null}`, "line_numbers must be a boolean", ""},
		{"read_file", `{"path":"a","line_numbers":"true"}`, "line_numbers must be a boolean", ""},
		{"read_file", `{"path":"a","allow_lossy":null}`, "allow_lossy must be a boolean", ""},
		{"read_file", `{"path":"a","allow_lossy":"true"}`, "allow_lossy must be a boolean", ""},
		{"read_file", `{"path":"a","tail_lines":0}`, "tail_lines is out of range [1, 10000]", ""},
		{"read_file", `{"path":"a","tail_lines":10001}`, "tail_lines is out of range [1, 10000]", ""},
		{"read_file", `{"path":"a","tail_lines":null}`, "tail_lines must be an integer in [1, 10000]", ""},
		{"read_file", `{"path":"a","tail_lines":10,"start_line":1}`, `unexpected field \"start_line\"`, ""},
		{"read_file", `{"path":"a","tail_lines":10,"end_line":20}`, `unexpected field \"end_line\"`, ""},
		{"submit_job", `{"tool":"read_file","arguments":{"path":"a","tail_lines":10,"start_line":1}}`, `unexpected field \"arguments.start_line\"`, ""},
		{"run_command", `{"command":"x","timeout_seconds":45.00000000000000001}`, "timeout_seconds must be an integer in [1, 45]", ""},
		{"run_command", `{"command":"x","timeout_seconds":60.0}`, "timeout_seconds is out of range [1, 45]", ""},
		{"read_file", `{"path":"x","start_line":1e-99999999999999999999}`, "start_line must be an integer in [1, 1000000]", ""},
		{"read_file", `{"path":"x","end_line":"1"}`, "end_line must be an integer in [1, 1000000]", ""},
		{"run_command", `{"command":"x","timeout_seconds":null}`, "timeout_seconds must be an integer in [1, 45]", ""},
		{"run_command", `{"command":"x","timeout_seconds":[]}`, "timeout_seconds must be an integer in [1, 45]", ""},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","timeout_seconds":60.5}}`, "arguments.timeout_seconds must be an integer in [1, 7200]", ""},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x"},"wait_seconds":61.0}`, "wait_seconds is out of range [0, 60]", ""},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x"},"idempotency_key":"bad secret value"}`, "idempotency_key has an invalid format", "bad secret value"},
		{"get_job", `{"job_id":"j","since_seq":9223372036854775808}`, "since_seq is out of range [0, 9223372036854775807]", ""},
		{"get_job", `{"job_id":"j","since_seq":-1}`, "since_seq is out of range [0, 9223372036854775807]", ""},
		{"get_job", `{"job_id":"j","since_seq":1.79758481256102001e15}`, "since_seq must be an integer", ""},
		{"get_job", `{"job_id":"j","since_seq":1e99999999999999999999}`, "since_seq is out of range", ""},
		{"get_job", `{"job_id":"j","since_seq":1.0,"since_\u0073eq":2}`, "duplicate", ""},
		{"submit_job", `{"tool":"read_file","arguments":{"path":"x","start_line":2e0,"start_\u006cine":1}}`, "duplicate", ""},
		{"submit_job", `{"tool":"read_file","arguments":{"path":"x","start_line":2e0,"device":"other"}}`, "outside job arguments", ""},
		{"submit_job", `{"tool":"read_file","arguments":{"path":"x"},"original_args_json":{},"idempotency_key":"read-retry"}`, `unexpected field \"original_args_json\"`, ""},
		{"submit_job", `{"tool":"edit_file","arguments":{"path":"f","if_revision":"` + testFileRevision + `","edits":[{"old_text":"a","new_text":"b","extra":1}]}}`, `unexpected field \"arguments.edits[0].extra\"`, ""},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","bad\nkey":1}}`, `unexpected field \"arguments.bad\\nkey\"`, "\n"},
		{"submit_job", `{"tool":"run_command","arguments":{"command":"x","` + strings.Repeat("k", 80) + `":1}}`, `unexpected field \"arguments.` + strings.Repeat("k", 64) + `...\"`, strings.Repeat("k", 65)},
		{"read_file", `{"device":"` + strings.Repeat("d", 33) + `","path":"x","start_line":1.0}`, "device must be at most 32 characters", strings.Repeat("d", 33)},
	} {
		got := callJob(t, session, tc.tool, json.RawMessage(tc.args))
		raw := structuredJobJSON(t, got)
		if !got.IsError || !bytes.Contains(raw, []byte(tc.message)) {
			t.Errorf("%s: want %q, got %s", tc.tool, tc.message, raw)
		}
		if tc.forbid != "" && bytes.Contains(raw, []byte(tc.forbid)) {
			t.Errorf("%s echoed forbidden text %q in %s", tc.tool, tc.forbid, raw)
		}
	}
	if router.getCalls+router.listCalls != lookups || service.submits != 2 {
		t.Fatal("invalid arguments reached routing or job submission")
	}
	for _, tool := range []string{"read_file", "submit_job"} {
		fields := `"path":"x","start_line":1.0`
		if tool == "submit_job" {
			fields = `"tool":"read_file","arguments":{` + fields + `}`
		}
		got := callJob(t, session, tool, json.RawMessage(fmt.Sprintf(`{"device":"other",%s}`, fields)))
		if !got.IsError || !bytes.Contains(structuredJobJSON(t, got), []byte(`"status":"denied"`)) || service.submits != 2 {
			t.Fatalf("%s lost device scope: %s", tool, structuredJobJSON(t, got))
		}
	}
}

func TestMCPJobConfiguredLimits(t *testing.T) {
	db := storetest.Open(t)
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "test", GrantID: "grant"}
	const atLimit = `{"path":"x","start_line":1e6}`
	service := jobs.NewService(db, nil, jobs.Config{MaxArgsBytes: len(atLimit), MaxTimeoutSeconds: 90})
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router,
		executor.Tools(), slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)

	// Inspect the published numbers directly, before a client can round them.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer test-bearer")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"maximum":9223372036854775807`) || !strings.Contains(w.Body.String(), `"maximum":90,`) {
		t.Fatalf("tools/list has incorrect job limits: HTTP %d %s", w.Code, w.Body)
	}

	session := newHTTPTestMCP(t, handler, "test-bearer", "2025-11-25")
	for _, tc := range []struct{ args, want string }{
		{`{"tool":"read_file","arguments":{"path":"x"},"timeout_seconds":9.1e1}`, "timeout_seconds is out of range [1, 90]"},
		{`{"tool":"read_file","arguments":{"path":"x","start_line":1.000}}`, "job arguments exceed the size limit"},
		{`{"tool":"read_file","arguments":` + atLimit + `}`, "job arguments exceed the size limit"},
	} {
		result := callJob(t, session, "submit_job", json.RawMessage(tc.args))
		if !result.IsError || !bytes.Contains(structuredJobJSON(t, result), []byte(tc.want)) {
			t.Errorf("submit_job: want %q, got %s", tc.want, structuredJobJSON(t, result))
		}
	}
	if router.getCalls+router.listCalls != 0 {
		t.Fatal("oversized job reached device lookup")
	}
}

func TestMCPExactNumbersInComposedSchemas(t *testing.T) {
	integer := map[string]any{"type": "integer", "minimum": 1, "maximum": 45}
	schema := device.ObjectSchema(map[string]any{
		"ref":   map[string]any{"$ref": "#/$defs/bound"},
		"all":   map[string]any{"allOf": []any{integer}},
		"union": map[string]any{"type": []string{"integer", "null"}},
		"big":   map[string]any{"type": "integer", "minimum": int64(9007199254740993), "maximum": int64(9007199254740995)},
		"ratio": map[string]any{"type": "number", "maximum": 1.5},
	})
	schema["$defs"] = map[string]any{"bound": integer}
	schema["patternProperties"] = map[string]any{"^p$": integer}
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	service := &fakeJobs{maxBytes: 1 << 20}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "test", GrantID: "grant"}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, storetest.Open(t), router, router,
		[]device.Tool{{Name: "read_file", InputSchema: schema}}, slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2025-11-25")
	for _, tool := range []string{"read_file", "submit_job"} {
		call := func(body string) *mcp.CallToolResult {
			t.Helper()
			if tool == "submit_job" {
				body = `{"tool":"read_file","arguments":` + body + `}`
			}
			return callJob(t, session, tool, json.RawMessage(body))
		}
		for _, tc := range []struct{ key, raw, want string }{
			{"p", "4.5e1", "45"}, {"ref", "45.0", "45"}, {"all", "2e0", "2"}, {"union", "1.0", "1"},
			{"big", "9007199254740993.0", "9007199254740993"}, {"big", "9007199254740995", "9007199254740995"},
			{"ratio", "1.5", "1.5"}, {"union", "null", "null"},
		} {
			got := call(fmt.Sprintf(`{"%s":%s}`, tc.key, tc.raw))
			out := router.args
			if tool == "submit_job" {
				out = service.args
			}
			if got.IsError || string(out) != fmt.Sprintf(`{"%s":%s}`, tc.key, tc.want) {
				t.Errorf("%s %s=%s: result=%s, forwarded %s", tool, tc.key, tc.raw, structuredJobJSON(t, got), out)
			}
		}
		lookups, submits := router.listCalls, service.submits
		for _, body := range []string{
			`{"p":45.0000000000000001}`, `{"ref":45.0000000000000001}`, `{"all":1.0000000000000001}`,
			`{"union":2.0000000000000001}`, `{"big":9007199254740992}`, `{"big":9007199254740996}`,
			`{"ratio":1.500000000000000001}`, `{"ratio":1e-99999999999999999999}`,
		} {
			if !call(body).IsError {
				t.Errorf("%s accepted %s", tool, body)
			}
		}
		if router.listCalls != lookups || service.submits != submits {
			t.Errorf("%s routed invalid numbers", tool)
		}
	}
}

func TestMCPToolSchemaDoesNotLoadExternalFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "schema.json")
	testutil.NoError(t, os.WriteFile(path, []byte(`{"type":"integer"}`), 0600))
	ref := url.URL{Scheme: "file", Path: filepath.ToSlash(path)}
	schema := device.ObjectSchema(map[string]any{"limit": map[string]any{"$ref": ref.String()}})
	raw, err := json.Marshal(schema)
	testutil.NoError(t, err)
	if _, err := resolveSchema(raw); err == nil {
		t.Fatal("compiled a tool with an external file reference")
	}
}

func TestDecodeArgumentObjectMatchesJSON(t *testing.T) {
	large := strings.Repeat("a", largeArgumentStringBytes)
	largeUTF8 := strings.Repeat("中文abc", largeArgumentStringBytes/4)
	largeMultiline := strings.Repeat(`line \"quoted\" 中文\n`, largeArgumentStringBytes/16)
	cases := []string{
		" \r\t{\n\"count\" \t:\n3,\"text\":\"}\"}\r\n",
		`{"content":"` + large + `","path":"test","count":3,"nested":{"x":[true,null,2]}}`,
		`{"content":"` + largeUTF8 + `","path":"utf8.txt"}`,
		`{"content":"` + largeMultiline + `","path":"main.go"}`,
		`{"content":"` + large + `\uD800","path":"surrogate.txt"}`,
		`{"content":"` + large + `","other":"quote\" and \uD800","café":"value"}`,
		"{\"content\":\"" + large + "\",\"invalid-\xff\":\"value\"}",
		"{\"content\":\"" + large + "\xff\"}",
		`{"content":"` + large + `","number":1e1000}`,
		`{"content":"` + large + `","nested":{"n":1e1000}}`,
		`{"\ud83d\udc08":true,"nested":{"x":7,"y":8}}`,
	}
	for i, input := range cases {
		raw := json.RawMessage(input)
		fields, scanErr := scanObjectFields(raw, nil, "")
		if scanErr != nil {
			t.Errorf("case %d failed to scan: %v", i, scanErr)
			continue
		}
		got, _, gotErr := decodeArgumentObject(fields, &jsonschema.Schema{}, "")
		var want map[string]any
		wantErr := json.Unmarshal(raw, &want)
		if (gotErr == nil) != (wantErr == nil) {
			t.Errorf("case %d differs from encoding/json: got error %v, want error %v", i, gotErr, wantErr)
			continue
		}
		if gotErr != nil {
			continue
		}
		gotJSON, err := json.Marshal(got)
		testutil.NoError(t, err)
		wantJSON, err := json.Marshal(want)
		testutil.NoError(t, err)
		if !bytes.Equal(gotJSON, wantJSON) {
			t.Errorf("case %d differs from encoding/json: got %s, want %s", i, gotJSON, wantJSON)
		}
	}
}

func TestScanObjectFieldsRejectsDuplicateKeys(t *testing.T) {
	for _, raw := range []string{
		`{"device":"a","device":"b"}`,
		`{"number":1e1000,"\u006eumber":1}`,
		`{"猫":1,"\u732B":2}`,
		`{"🐈":1,"\ud83d\udc08":2}`,
	} {
		if _, err := scanObjectFields([]byte(raw), nil, ""); !errors.Is(err, errDuplicateArgumentKey) {
			t.Errorf("scanObjectFields(%s) returned %v", raw, err)
		}
	}
	fields, err := scanObjectFields([]byte(`{"nested":[{"x":7,"\u0078":8}]}`), nil, "")
	testutil.NoError(t, err)
	if _, _, err := decodeArgumentObject(fields, nil, ""); !errors.Is(err, errDuplicateArgumentKey) {
		t.Fatalf("nested duplicate key: %v", err)
	}
}

func TestScanObjectFieldsRequiresSingleObject(t *testing.T) {
	if fields, err := scanObjectFields(nil, nil, ""); len(fields) != 0 || err != nil {
		t.Fatalf("empty arguments returned %v, %v", fields, err)
	}
	for _, raw := range []string{
		`[]`,
		`null`,
		`{} {}`,
		"{}\u00a0",
		`{`,
		`{"x" 1}`,
		`{"x":}`,
		`{"x":01}`,
		`{"x":true false}`,
		`{"x":[1,2,]}`,
		`{"x":{"nested":1]}`,
		`{"x":"bad\q"}`,
		`{"x":"bad\u00"}`,
		`{"x":"bad\u0k12"}`,
		`{"x":"unterminated\"}`,
		"{\"x\":\"line\nbreak\"}",
		`{"x":0,}`,
	} {
		if _, err := scanObjectFields([]byte(raw), nil, ""); !errors.Is(err, errInvalidArgumentObject) {
			t.Errorf("scanObjectFields(%q) returned %v", raw, err)
		}
	}
}

func TestDecodeArgumentObjectSharesLargePlainString(t *testing.T) {
	raw := json.RawMessage(`{"content":"` + strings.Repeat("a", largeArgumentStringBytes) + `中文","escaped":"line\n"}`)
	fields, err := scanObjectFields(raw, nil, "")
	testutil.NoError(t, err)
	value, _, err := decodeArgumentObject(fields, &jsonschema.Schema{}, "")
	testutil.NoError(t, err)
	content := value["content"].(string)
	offset := bytes.Index(raw, []byte(content))
	if offset < 0 || unsafe.StringData(content) != &raw[offset] {
		t.Fatal("large plain string was copied during schema decoding")
	}
	if value["escaped"] != "line\n" {
		t.Fatalf("escaped string decoded incorrectly: %q", value["escaped"])
	}
}

func TestLargeArgumentsStillEnforceFullToolSchema(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	db := storetest.Open(t)
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	s := &server{db: db, router: router, resolver: device.NewResolver(router), log: slog.New(slog.DiscardHandler)}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	p.AddReceivingMiddleware(s.toolMiddleware)
	schema := map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"content": map[string]any{"type": "string", "minLength": largeArgumentStringBytes, "pattern": "^a+$"},
			"nested": map[string]any{"type": "object", "properties": map[string]any{
				"n": map[string]any{"type": "integer", "minimum": 1, "maximum": 3},
			}, "required": []string{"n"}},
		},
		"required": []string{"content", "nested"},
	}
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "custom", InputSchema: schema}, true, nil))
	serverCtx := context.WithValue(ctx, requestStateKey{}, &requestState{httpContext: ctx})
	cs := newTestMCP(t, p, serverCtx, ctx)
	large := strings.Repeat("a", largeArgumentStringBytes)
	for _, tc := range []struct {
		content string
		fields  string
		wantErr bool
	}{
		{large, `"nested":{"n":2}`, false},
		{large + "b", `"nested":{"n":2}`, true},
		{large, `"nested":{"n":4}`, true},
		{large, `"nested":{}`, true},
		{large, `"nested":{"n":2},"de\u0076ice":"pc"`, true},
	} {
		args := json.RawMessage(`{"device":"pc","content":"` + tc.content + `",` + tc.fields + `}`)
		result, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "custom", Arguments: args})
		if err != nil || result.IsError != tc.wantErr {
			t.Fatalf("schema validation error=%v, want %v (RPC error %v)", result != nil && result.IsError, tc.wantErr, err)
		}
	}
}

func TestEditFileCallsValidateBatchBeforeRouting(t *testing.T) {
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	service := &fakeJobs{maxBytes: 1 << 20}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "test", GrantID: "grant"}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, storetest.Open(t), router, router,
		executor.Tools(), slog.New(slog.DiscardHandler), nil, WithJobs(service))
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")
	const pair = `{"old_text":"old","new_text":"quoted } ], \" text"}`
	for _, tool := range []string{"edit_file", "submit_job"} {
		call := func(batch string) *mcp.CallToolResult {
			args := `{"path":"f","if_revision":"` + testFileRevision + `","edits":[` + batch + `]}`
			if tool == "submit_job" {
				args = `{"device":"pc","tool":"edit_file","arguments":` + args + `}`
			}
			return callJob(t, session, tool, json.RawMessage(args))
		}
		for _, invalid := range []string{
			`{"old_text":"a","old_\u0074ext":"b","new_text":"c"}`,
			`{"old_text":"a","new_text":[]}`,
			strings.Repeat(pair+",", 32) + pair,
		} {
			if !call(invalid).IsError {
				t.Fatalf("%s accepted invalid edits", tool)
			}
		}
		if service.submits != 0 || len(router.args) != 0 {
			t.Fatalf("%s forwarded invalid edits", tool)
		}
		valid := call(pair + ", " + `{"old_text":"end","new_text":""}`)
		if valid.IsError {
			t.Fatalf("%s rejected valid edits: %s", tool, structuredJobJSON(t, valid))
		}
		forwarded := router.args
		if tool == "submit_job" {
			forwarded = service.args
		}
		if !bytes.Contains(forwarded, []byte(pair)) || bytes.Contains(forwarded, []byte(`"device"`)) {
			t.Fatalf("%s changed the forwarded batch: %s", tool, forwarded)
		}
		router.args = nil
	}
}

func BenchmarkDecodeLargePlainArguments(b *testing.B) {
	raw := json.RawMessage(`{"device":"pc","path":"large.txt","content":"` + strings.Repeat("a", 10<<20) + `"}`)
	b.Run("standard", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			var value map[string]any
			if err := json.Unmarshal(raw, &value); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("large_plain_string", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			fields, err := scanObjectFields(raw, nil, "")
			if err != nil {
				b.Fatal(err)
			}
			if _, _, err := decodeArgumentObject(fields, &jsonschema.Schema{}, ""); err != nil {
				b.Fatal(err)
			}
		}
	})
}
