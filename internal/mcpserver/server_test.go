package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type testRouter struct {
	mu                  sync.Mutex
	devices             []device.Info
	listErr             error
	listCalls, getCalls int
	resolved            device.ResolvedTarget
	target              string
	args                json.RawMessage
}

func TestMiddlewareCancellationKeepsResolvedDevice(t *testing.T) {
	db := storetest.Open(t)
	httpCtx, cancelHTTP := context.WithCancel(context.Background())
	defer cancelHTTP()
	state := &requestState{httpContext: httpCtx}
	ctx := context.WithValue(context.Background(), requestStateKey{}, state)
	s := &server{
		db: db, router: &testRouter{devices: []device.Info{{ID: "pc"}}},
		log:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		tools: map[string]toolRegistration{"run_command": {routed: true}},
	}
	next := func(ctx context.Context, _ string, _ mcp.Request) (mcp.Result, error) {
		ctx.Value(toolRouteKey{}).(*toolRoute).verifiedDeviceID = "actual"
		cancelHTTP()
		<-ctx.Done()
		return toolResult(device.Failure("cancelled")), nil
	}
	result, err := s.toolMiddleware(next)(ctx, "tools/call", &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: "run_command", Arguments: json.RawMessage(`{"command":"sleep 60"}`)}})
	testutil.NoError(t, err)
	tool, ok := result.(*mcp.CallToolResult)
	testutil.Requiref(t, ok && tool.IsError, "expected cancellation tool error, got %+v", result)
	encoded, _ := json.Marshal(tool.StructuredContent)
	var got map[string]any
	if err := json.Unmarshal(encoded, &got); err != nil || got["device"] != "actual" {
		t.Fatalf("middleware lost resolved device: %s (%v)", encoded, err)
	}
}

func (r *testRouter) ListOwnedRecords(_ context.Context, owner string) ([]device.DeviceRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.listCalls++
	if r.listErr != nil {
		return nil, r.listErr
	}
	var records []device.DeviceRecord
	for _, info := range r.devices {
		record := testDeviceRecord(info)
		if record.Info.OwnerUserID == owner {
			records = append(records, record)
		}
	}
	return records, nil
}

func (r *testRouter) GetDevice(_ context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.getCalls++
	for _, info := range r.devices {
		record := testDeviceRecord(info)
		if record.Info.ID == id && record.Info.OwnerUserID == owner {
			return record, true, nil
		}
	}
	return device.DeviceRecord{}, false, nil
}

func testDeviceRecord(info device.Info) device.DeviceRecord {
	if info.OwnerUserID == "" {
		info.OwnerUserID = "test-user"
	}
	r := device.DeviceRecord{Info: info, TokenHash: "test-token-hash"}
	if info.Online {
		r.Epoch = 7
	}
	return r
}

func (r *testRouter) Call(_ context.Context, target device.ResolvedTarget, req device.ExecRequest) device.CallResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resolved = target
	r.target, r.args = target.DeviceID, bytes.Clone(req.Args)
	return device.CallResult{Result: device.Result{Value: map[string]any{"content": "ok", "device": "forged"}}}
}

func TestMCPListsOwnedVisibleDevicesWithEffectivePolicy(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "tester", DisplayName: "Tester", PasswordHash: "test"})
	testutil.NoError(t, err)
	if _, err := db.CreateDeviceOwned(ctx, "pc", "test host", owner.ID); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
		"run_command": {Mode: "allow"},
		"read_file":   {Mode: "auto", OnTimeout: "deny"},
		"write_file":  {Mode: "auto", OnTimeout: "deny"},
		"edit_file":   {Mode: "ask"},
	}))
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"run_command": "deny"}))
	router := &testRouter{devices: []device.Info{
		{ID: "pc", OwnerUserID: owner.ID, Ask: []string{"read_file"}},
		{ID: "hidden", OwnerUserID: owner.ID, MCPHidden: true},
		{ID: "scoped", OwnerUserID: owner.ID},
		{ID: "private", OwnerUserID: "other"},
	}}
	auth := testAuthenticator{identity: oauth.Identity{
		UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "pat:test", GrantID: "pat-grant", AuthType: "pat",
		DeviceScope: device.SelectedDevicesScope("pc", "hidden", "private"),
	}}
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, nil, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")
	result := callJob(t, session, "list_devices", map[string]any{})
	var projection struct {
		Devices []device.Info `json:"devices"`
	}
	raw := structuredJobJSON(t, result)
	if err := json.Unmarshal(raw, &projection); err != nil || result.IsError || len(projection.Devices) != 1 {
		t.Fatalf("unexpected device list %s: %v", raw, err)
	}
	pc := projection.Devices[0]
	if pc.ID != "pc" || !slices.Equal(pc.Deny, []string{"run_command"}) || !slices.Equal(pc.Ask, []string{"read_file", "edit_file"}) {
		t.Fatalf("unexpected projected policy: %s", raw)
	}
}

func TestMCPVisibilityOnlyFiltersDiscovery(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"edit_file": "deny"}))
	router := &testRouter{devices: []device.Info{
		{ID: "hidden", Description: "Hidden host", Online: true, MCPHidden: true},
		{ID: "pc", Description: "Visible host", Online: true, Ask: []string{"read_file"}, Deny: []string{"run_command"}},
		{ID: "other", Description: "Other host", Online: true},
	}}
	original := append([]device.Info(nil), router.devices...)
	s := &server{db: db, router: router, resolver: device.NewResolver(router)}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "list_devices", InputSchema: emptySchema()}, false, s.listDevices))
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "read_file", InputSchema: emptySchema()}, true, nil))
	cs := newTestMCP(t, p, ctx, ctx)
	call := func(client *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, []byte) {
		t.Helper()
		result, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		testutil.NoError(t, err)
		encoded, err := json.Marshal(result.StructuredContent)
		testutil.NoError(t, err)
		return result, encoded
	}
	result, encoded := call(cs, "list_devices", map[string]any{})
	if result.IsError || strings.Contains(string(encoded), "hidden") || !strings.Contains(string(encoded), `"id":"pc"`) || !strings.Contains(string(encoded), `"id":"other"`) || !strings.Contains(string(encoded), `"ask":["read_file"]`) || !strings.Contains(string(encoded), `"run_command"`) || !strings.Contains(string(encoded), `"edit_file"`) {
		t.Fatalf("unexpected discovery result: %s", encoded)
	}
	if !reflect.DeepEqual(router.devices, original) {
		t.Fatalf("discovery mutated router-owned devices: %+v", router.devices)
	}
	result, encoded = call(cs, "read_file", map[string]any{})
	if !result.IsError || !strings.Contains(string(encoded), `"device_required"`) {
		t.Fatalf("hidden device stopped participating in implicit routing: %s", encoded)
	}
	result, encoded = call(cs, "read_file", map[string]any{"device": "hidden"})
	testutil.Requiref(t, !result.IsError && router.target == "hidden", "hidden device could not be explicitly routed: %s", encoded)

	scope := device.CallInfo{DeviceScope: device.SelectedDevicesScope("hidden", "pc"), AllowedTools: []string{"read_file"}}
	scopedCtx := device.WithCallInfo(ctx, scope)
	scoped := newTestMCP(t, p, scopedCtx, ctx)
	result, encoded = call(scoped, "list_devices", map[string]any{})
	if result.IsError || strings.Contains(string(encoded), "hidden") || strings.Contains(string(encoded), "default_device") || strings.Contains(string(encoded), `"id":"other"`) || !strings.Contains(string(encoded), `"id":"pc"`) || !strings.Contains(string(encoded), `"ask":["read_file"]`) || !strings.Contains(string(encoded), `"write_file"`) {
		t.Fatalf("scoped discovery lost visibility or policy summaries: %s", encoded)
	}

	singleVisible := newTestMCP(t, p, device.WithCallInfo(ctx, device.CallInfo{DeviceScope: device.SelectedDevicesScope("pc")}), ctx)
	result, encoded = call(singleVisible, "list_devices", map[string]any{})
	if result.IsError || !strings.Contains(string(encoded), `"default_device":"pc"`) {
		t.Fatalf("single permitted visible device missing default_device: %s", encoded)
	}

	router.devices = router.devices[:1]
	result, encoded = call(cs, "list_devices", map[string]any{})
	testutil.Requiref(t, !result.IsError && string(encoded) == `{"devices":[]}`, "all-hidden list is not an empty array: %s", encoded)
	result, encoded = call(cs, "read_file", map[string]any{})
	if result.IsError || router.target != "hidden" || !strings.Contains(string(encoded), `"device":"hidden"`) {
		t.Fatalf("single hidden device did not implicitly route: %s", encoded)
	}
}

func TestStaticSchemaAndAuthoritativeDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	router := &testRouter{devices: []device.Info{{ID: "pc", Description: "Development host", Online: true}}}
	s := &server{db: storetest.Open(t), router: router, resolver: device.NewResolver(router)}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ServerOptions{Instructions: BaseInstructions(false)})
	schema := map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}, "additionalProperties": false}
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "read_file", Description: "Read a file", InputSchema: schema}, true, nil))
	if _, added := schema["properties"].(map[string]any)["device"]; added {
		t.Fatal("routing metadata mutated executor schema")
	}
	cs := newTestMCP(t, p, ctx, ctx)
	if got := cs.InitializeResult().Instructions; got != BaseInstructions(false) || !strings.Contains(got, "conversation or its summary") || !strings.Contains(got, "get_device_context") {
		t.Fatalf("missing routing instructions: %q", got)
	}
	for _, term := range []string{"single-step", "redacted", "approval_source", "approval_timeout", "if_revision", "file_revision", "if_absent=true"} {
		if !strings.Contains(cs.InitializeResult().Instructions, term) {
			t.Errorf("core guidance missing %q", term)
		}
	}
	listed, err := cs.ListTools(ctx, nil)
	testutil.Requiref(t, err == nil && len(listed.Tools) == 1, "tools/list: %+v (%v)", listed, err)
	before, _ := json.Marshal(listed.Tools)
	if !strings.Contains(string(before), RoutedDeviceParamDescription) || strings.Contains(string(before), "conversation or its summary") || strings.Contains(string(before), "enum") {
		t.Fatalf("device schema must stay compact and dynamic: %s", before)
	}
	result, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"path": "main.go"}})
	testutil.Requiref(t, err == nil && !result.IsError, "tools/call: %+v (%v)", result, err)
	encoded, _ := json.Marshal(result.StructuredContent)
	var value map[string]any
	if err := json.Unmarshal(encoded, &value); err != nil || value["device"] != "pc" || value["content"] != "ok" {
		t.Fatalf("routed result: %s (%v)", encoded, err)
	}
	router.mu.Lock()
	if router.target != "pc" || strings.Contains(string(router.args), "device") {
		t.Fatalf("forwarded route=%q args=%s", router.target, router.args)
	}
	if router.listCalls != 1 || router.getCalls != 0 || router.resolved.Generation != 7 ||
		router.resolved.TokenHash != "test-token-hash" || router.resolved.OwnerUserID != "test-user" {
		t.Fatal("implicit route did not use one lookup or preserve the credential and generation fence")
	}
	router.devices = append(router.devices, device.Info{ID: "nas", Description: "NAS"})
	router.mu.Unlock()
	after, err := cs.ListTools(ctx, nil)
	testutil.NoError(t, err)
	encoded, _ = json.Marshal(after.Tools)
	testutil.Requiref(t, string(encoded) == string(before), "device changes altered static tools: %s != %s", encoded, before)
}

func TestSingleDeviceAuditAndUnavailableDeviceList(t *testing.T) {
	db := storetest.Open(t)
	var logs bytes.Buffer
	router := &testRouter{devices: []device.Info{{ID: "pc", Description: "Primary host", Online: true}}}
	s := &server{
		db: db, router: router, resolver: device.NewResolver(router),
		log: slog.New(slog.NewJSONHandler(&logs, nil)),
	}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	p.AddReceivingMiddleware(s.toolMiddleware)
	schema := map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}}
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "read_file", InputSchema: schema}, true, nil))
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "list_devices", InputSchema: emptySchema()}, false, s.listDevices))
	ctx := context.Background()
	serverCtx := context.WithValue(ctx, requestStateKey{}, &requestState{httpContext: ctx})
	cs := newTestMCP(t, p, serverCtx, ctx)
	call := func(name string, args string) *mcp.CallToolResult {
		t.Helper()
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: json.RawMessage(args)})
		testutil.NoError(t, err)
		return res
	}
	if res := call("read_file", `{"device":"pc","path":null}`); !res.IsError {
		t.Fatal("expected schema error")
	}
	router.mu.Lock()
	listCalls, getCalls := router.listCalls, router.getCalls
	router.mu.Unlock()
	testutil.Require(t, listCalls == 0 && getCalls == 0, "invalid schema triggered a directory lookup")
	logs.Reset()
	if res := call("read_file", `{"path":"main.go"}`); res.IsError {
		t.Fatal(res.StructuredContent)
	}
	if !strings.Contains(logs.String(), `"device_id":"pc"`) {
		t.Fatalf("single-device auto-route omitted device_id in audit log: %s", logs.String())
	}
	logs.Reset()
	if res := call("read_file", `{"device":"untrusted-secret","path":"main.go"}`); !res.IsError {
		t.Fatal("expected unknown device error")
	}
	if strings.Contains(logs.String(), "untrusted-secret") || !strings.Contains(logs.String(), `"device_id":""`) {
		t.Fatalf("untrusted device_id leaked into audit log: %s", logs.String())
	}

	router.mu.Lock()
	router.listErr = errors.New("private database error")
	router.mu.Unlock()
	if res := call("list_devices", `{}`); !res.IsError {
		t.Fatalf("expected unavailable list_devices error, got %+v", res)
	}
}

func TestArgumentFieldsPreserveForwardingSemantics(t *testing.T) {
	cases := [][]byte{
		[]byte(`{"de\u0076ice":"pc","n":9007199254740993,"n2":1e+12,"nested":{"x":[1,true,null]},"text":"<\\\""}`),
		[]byte("{\"device\":\"pc\",\"invalid-\xff\":\"value\",\"replacement-\ufffd\":2}"),
	}
	for _, raw := range cases {
		var original map[string]json.RawMessage
		testutil.NoError(t, json.Unmarshal(raw, &original))
		parsed, err := scanObjectFields(raw, nil, "")
		testutil.Requiref(t, err == nil, "parse arguments: %v", err)
		delete(original, "device")
		legacy, _ := json.Marshal(original)
		delete(parsed, "device")
		forwarded := encodeArgumentObject(parsed)
		var want, got any
		for _, item := range []struct {
			raw    []byte
			target *any
		}{{legacy, &want}, {forwarded, &got}} {
			decoder := json.NewDecoder(bytes.NewReader(item.raw))
			decoder.UseNumber()
			testutil.NoError(t, decoder.Decode(item.target))
		}
		testutil.Requiref(t, reflect.DeepEqual(got, want), "forwarded arguments changed: got %s, want %s", forwarded, legacy)
	}
	large := []byte(`{"device":"pc","content":"` + strings.Repeat("<", 1<<20) + `"}`)
	fields, err := scanObjectFields(large, nil, "")
	testutil.NoError(t, err)
	value := fields["content"]
	offset := bytes.Index(large, value)
	if offset < 0 || &large[offset] != &value[0] {
		t.Fatal("large raw argument was copied")
	}
}

func TestCustomNestedSchemaRemainsSupported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	db := storetest.Open(t)
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	s := &server{db: db, router: router, resolver: device.NewResolver(router), log: slog.New(slog.DiscardHandler)}
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	p.AddReceivingMiddleware(s.toolMiddleware)
	schema := map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{"nested": map[string]any{
			"type": "object", "additionalProperties": false,
			"properties": map[string]any{"values": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}},
		}},
		"required": []string{"nested"},
	}
	schema["patternProperties"] = map[string]any{"^extra": map[string]any{"type": "array"}}
	testutil.NoError(t, s.addTool(p, device.Tool{Name: "custom", InputSchema: schema}, true, nil))
	serverCtx := context.WithValue(ctx, requestStateKey{}, &requestState{httpContext: ctx})
	cs := newTestMCP(t, p, serverCtx, ctx)
	result, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "custom", Arguments: json.RawMessage(`{"device":"pc","nested":{"values":[1.0,2,3e0]},"extra":[1.5]}`)})
	testutil.Requiref(t, err == nil && !result.IsError, "valid custom schema was rejected: %+v (%v)", result, err)
	var forwarded map[string]json.RawMessage
	if err := json.Unmarshal(router.args, &forwarded); err != nil || router.target != "pc" || forwarded["device"] != nil ||
		string(forwarded["nested"]) != `{"values":[1,2,3]}` || string(forwarded["extra"]) != `[1.5]` {
		t.Fatalf("custom arguments were not forwarded correctly: %s (%v)", router.args, err)
	}
	for _, args := range []string{`{"nested":{"values":[2.0000000000000001]}}`, `{"nested":{"values":[],"other":[]}}`, `{"nested":{"values":[]},"unknown":[]}`} {
		result, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "custom", Arguments: json.RawMessage(args)})
		testutil.Requiref(t, err == nil && result.IsError, "invalid arguments %s accepted: %+v (%v)", args, result, err)
	}
}
