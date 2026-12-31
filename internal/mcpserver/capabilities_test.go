package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/prometheus/client_golang/prometheus"
)

func testCapabilityManifests() []device.CapabilityManifest {
	return []device.CapabilityManifest{
		{
			Name:          "k3s_logs",
			Summary:       "Read logs with SECRET_TOKEN_1",
			Description:   "Uses SECRET_TOKEN_2 internally.",
			ParamsSummary: []string{"namespace", "token_name", "tail?"},
			InputSchema: json.RawMessage(`{
				"type":"object",
				"properties":{
					"namespace":{"type":"string","minLength":1,"maxLength":63,"description":"Namespace SECRET_TOKEN_3","enum":["prod","SECRET_TOKEN_4","SECRET_TOKEN_5"],"default":"SECRET_TOKEN_5"},
					"token_name":{"type":"string","minLength":1,"maxLength":32,"pattern":"^[a-z0-9_]+$","description":"Token name"},
					"tail":{"type":"integer","minimum":1,"maximum":500,"default":100}
				},
				"required":["namespace","token_name"],
				"additionalProperties":false
			}`),
			MaxTimeoutSeconds: 30,
			ContractHash:      strings.Repeat("a", 64),
		},
		{
			Name:              "k3s_restart",
			Summary:           "Restart a deployment",
			ParamsSummary:     []string{"deployment"},
			InputSchema:       json.RawMessage(`{"type":"object","properties":{"deployment":{"type":"string","minLength":1,"maxLength":128}},"required":["deployment"],"additionalProperties":false}`),
			MaxTimeoutSeconds: 120,
			RequireApproval:   true,
			ContractHash:      strings.Repeat("b", 64),
		},
	}
}

func TestScrubCapabilityManifestPreservesSchemaKeysAndPattern(t *testing.T) {
	redactor, err := config.NewOutputRedactor(config.OutputRedactionConfig{
		Enabled:    true,
		Exceptions: []string{},
		Rules:      []config.OutputRule{{Name: "secret", Pattern: `SECRET_TOKEN_[0-9]+`, Exceptions: []string{}}},
	})
	testutil.NoError(t, err)

	m := testCapabilityManifests()[0]
	clean, changed, err := scrubCapabilityManifest(redactor, m)
	testutil.NoError(t, err)
	if !changed {
		t.Fatal("expected scrubCapabilityManifest to report redaction")
	}
	if strings.Contains(clean.Summary, "SECRET_TOKEN_1") || strings.Contains(clean.Description, "SECRET_TOKEN_2") {
		t.Fatalf("summary/description not scrubbed: %+v", clean)
	}
	var schema map[string]any
	testutil.NoError(t, json.Unmarshal(clean.InputSchema, &schema))
	props := schema["properties"].(map[string]any)
	// Key named "token_name" MUST remain a full schema object, not "[redacted]".
	tokenProp, ok := props["token_name"].(map[string]any)
	if !ok || tokenProp["type"] != "string" || tokenProp["pattern"] != "^[a-z0-9_]+$" {
		t.Fatalf("token_name schema corrupted by redaction: %#v", props["token_name"])
	}
	nsProp := props["namespace"].(map[string]any)
	if strings.Contains(nsProp["description"].(string), "SECRET_TOKEN_3") || nsProp["default"] != nil || nsProp["enum"] != nil {
		t.Fatalf("namespace schema text not scrubbed: %#v", nsProp)
	}
}

func TestScrubCapabilityManifestRedactsSensitiveParamDefaultsAndEnums(t *testing.T) {
	// No custom regex rules: sensitive defaults/enums carry no credential prefixes.
	redactor, err := config.NewOutputRedactor(config.OutputRedactionConfig{
		Enabled:    true,
		Exceptions: []string{},
		Rules: []config.OutputRule{
			{Name: "corp_token", Pattern: `SECRET_REGEX_[0-9]+`, Exceptions: []string{}},
		},
	})
	testutil.NoError(t, err)

	m := device.CapabilityManifest{
		Name:          "svc_auth",
		Summary:       "Check service auth",
		ParamsSummary: []string{"password?", "api_key?", "endpoint?", "token_name"},
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"password":{"type":"string","minLength":1,"maxLength":128,"description":"Account password","default":"plain-pass","pattern":"^(plain-pass|alt-pass)$"},
				"api_key":{"type":"string","minLength":1,"maxLength":128,"description":"API key","enum":["plain-key-1","plain-key-2"]},
				"endpoint":{"type":"string","minLength":1,"maxLength":128,"description":"Target endpoint","pattern":"^https://(SECRET_REGEX_42|[a-z]+)\\.example$"},
				"token_name":{"type":"string","minLength":1,"maxLength":128,"description":"Token label","default":"reader_default","enum":["reader_default","writer"],"pattern":"^[a-z_]+$"}
			},
			"required":["token_name"],
			"additionalProperties":false
		}`),
		MaxTimeoutSeconds: 30,
		ContractHash:      strings.Repeat("d", 64),
	}
	if !m.Valid() {
		t.Fatalf("expected input manifest fixture to be valid: %s", m.InputSchema)
	}
	clean, changed, err := scrubCapabilityManifest(redactor, m)
	testutil.NoError(t, err)
	if !changed {
		t.Fatal("expected scrubCapabilityManifest to report redaction for sensitive params")
	}
	if strings.Contains(string(clean.InputSchema), "plain-pass") ||
		strings.Contains(string(clean.InputSchema), "alt-pass") ||
		strings.Contains(string(clean.InputSchema), "plain-key-") ||
		strings.Contains(string(clean.InputSchema), "SECRET_REGEX_") {
		t.Fatalf("sensitive default/enum/pattern leaked in scrubbed schema: %s", clean.InputSchema)
	}
	// Stripping pattern must leave a valid JSON Schema compilable by resolveSchema.
	compiled, err := resolveSchema(clean.InputSchema)
	testutil.NoError(t, err)
	testutil.NoError(t, compiled.Validate(map[string]any{
		"password":   "any-value-accepted-after-pattern-strip",
		"endpoint":   "https://any.example",
		"token_name": "reader_default",
	}))
	if err := compiled.Validate(map[string]any{"token_name": "INVALID-UPPER"}); err == nil {
		t.Fatal("expected non-sensitive token_name pattern to remain enforced by compiled schema")
	}

	var schema map[string]any
	testutil.NoError(t, json.Unmarshal(clean.InputSchema, &schema))
	props := schema["properties"].(map[string]any)

	passProp := props["password"].(map[string]any)
	if _, hasPattern := passProp["pattern"]; passProp["type"] != "string" || hasPattern || passProp["default"] != nil {
		t.Fatalf("password schema unexpected (expected pattern stripped): %#v", passProp)
	}
	endpointProp := props["endpoint"].(map[string]any)
	if _, hasPattern := endpointProp["pattern"]; endpointProp["type"] != "string" || hasPattern {
		t.Fatalf("endpoint schema unexpected (expected secret-bearing pattern stripped): %#v", endpointProp)
	}
	keyProp := props["api_key"].(map[string]any)
	if keyProp["type"] != "string" || keyProp["enum"] != nil {
		t.Fatalf("api_key schema unexpected: %#v", keyProp)
	}
	// Non-sensitive metadata key "token_name" keeps its benign pattern intact.
	tokenProp := props["token_name"].(map[string]any)
	if tokenProp["type"] != "string" || tokenProp["pattern"] != "^[a-z_]+$" || tokenProp["default"] != "reader_default" {
		t.Fatalf("token_name schema altered unexpectedly: %#v", tokenProp)
	}
}

type capTestRouter struct {
	testRouter
	lastTool string
}

func (r *capTestRouter) Call(ctx context.Context, target device.ResolvedTarget, req device.ExecRequest) device.CallResult {
	r.mu.Lock()
	r.lastTool = req.Name
	r.mu.Unlock()
	return r.testRouter.Call(ctx, target, req)
}

func TestMCPCapabilitiesLayeredDiscoveryExecutionAndMetrics(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	actor := mcpContextActor(t, db, owner)
	_, err = db.CreateDeviceOwned(ctx, "nas", "Home NAS", owner.ID)
	testutil.NoError(t, err)
	row, err := db.DeviceOwned(ctx, "nas", owner.ID)
	testutil.NoError(t, err)
	_, err = db.SetDeviceContextForActor(ctx, store.DeviceRef{ID: "nas", Generation: row.Generation}, "NAS notes", actor)
	testutil.NoError(t, err)
	// Configure a device output redactor so L2/L3 redaction and Redacted history tracking are exercised.
	snap, err := db.DeviceOutputRedactionSnapshot(ctx, "nas", owner.ID)
	testutil.NoError(t, err)
	redCfg := snap.Settings
	redCfg.Enabled = true
	redCfg.Rules = []config.OutputRule{{Name: "secret", Pattern: `SECRET_TOKEN_[0-9]+`, Exceptions: []string{}}}
	_, err = db.SetDeviceOutputRedactionForActor(ctx, store.DeviceRef{ID: "nas", Generation: row.Generation}, snap.Revision, redCfg, actor)
	testutil.NoError(t, err)
	// Deny k3s_restart so L1/L2 hide it and L3 rejects it identically to a missing capability.
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"cap.k3s_restart": "deny"}))

	manifests := testCapabilityManifests()
	router := &capTestRouter{
		testRouter: testRouter{
			devices: []device.Info{{
				ID:                  "nas",
				OwnerUserID:         owner.ID,
				Description:         "Home NAS",
				Online:              true,
				Platform:            "linux",
				CapabilityManifests: manifests,
			}},
		},
	}
	fakeJobSvc := &fakeJobs{
		maxBytes: 64 << 10,
		view: jobs.View{Job: store.Job{
			ID: "job_cap_1", DeviceID: "nas", ToolName: "cap.k3s_logs", Status: store.JobQueued,
			ArgsShapeJSON: json.RawMessage(`{}`), TimeoutSeconds: 30, CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(time.Hour).UTC(),
		}},
	}
	auth := multiBearerAuth{tokens: map[string]oauth.Identity{
		"all": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c1", GrantID: "g1", AuthType: "oauth",
			DeviceScope: device.AllDevicesScope(),
		},
		"restricted": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c2", GrantID: "g2", AuthType: "pat",
			DeviceScope: device.AllDevicesScope(), AllowedTools: []string{"read_file"},
		},
	}}
	reg := prometheus.NewRegistry()
	metrics := NewToolMetrics(reg)
	var mu sync.Mutex
	var recorded []store.ToolCall
	handler, err := New(
		"https://mcp.example.test", nil, auth, db, router, router,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}},
		slog.New(slog.DiscardHandler), metrics,
		WithJobs(fakeJobSvc),
		func(s *server) {
			s.recordCall = func(tc store.ToolCall) {
				mu.Lock()
				recorded = append(recorded, tc)
				mu.Unlock()
			}
		},
	)
	testutil.NoError(t, err)
	all := newHTTPTestMCP(t, handler, "all", "2025-11-25")
	restricted := newHTTPTestMCP(t, handler, "restricted", "2025-11-25")

	// L0: tools/list includes static run_capability, never dynamic cap.* tools.
	listed, err := all.ListTools(ctx, nil)
	testutil.NoError(t, err)
	hasRunCap, hasContext := false, false
	for _, tool := range listed.Tools {
		if tool.Name == device.ToolRunCapability {
			hasRunCap = true
		}
		if tool.Name == "get_device_context" {
			hasContext = true
			raw, err := json.Marshal(tool.InputSchema)
			testutil.NoError(t, err)
			schema, err := resolveSchema(raw)
			testutil.NoError(t, err)
			caps := []any{"k3s_logs"}
			testutil.NoError(t, schema.Validate(map[string]any{"include_global": true}))
			testutil.NoError(t, schema.Validate(map[string]any{"capabilities": caps, "include_global": false}))
			if schema.Validate(map[string]any{"capabilities": caps, "include_global": true}) == nil {
				t.Fatal("tools/list allows capabilities with include_global=true")
			}
		}
		if device.IsCapabilityTool(tool.Name) {
			t.Fatalf("dynamic capability leaked into tools/list: %s", tool.Name)
		}
	}
	if !hasRunCap || !hasContext {
		t.Fatal("run_capability or get_device_context missing from tools/list")
	}

	// L1: list_devices lists only non-denied capabilities and includes cap.k3s_logs in ask.
	listRes := callJob(t, all, "list_devices", map[string]any{})
	var listPayload struct {
		Devices []device.Info `json:"devices"`
	}
	testutil.NoError(t, json.Unmarshal(structuredJobJSON(t, listRes), &listPayload))
	if len(listPayload.Devices) != 1 || !slices.Equal(listPayload.Devices[0].Capabilities, []string{"k3s_logs"}) {
		t.Fatalf("L1 capabilities = %+v, want [k3s_logs]", listPayload.Devices)
	}
	if !slices.Contains(listPayload.Devices[0].Ask, "cap.k3s_logs") {
		t.Fatalf("L1 ask missing cap.k3s_logs: %v", listPayload.Devices[0].Ask)
	}

	// L2: get_device_context(device="nas") returns thin capability directory without info.capabilities or input_schema.
	l2Res := callJob(t, all, "get_device_context", map[string]any{"device": "nas"})
	l2Raw := structuredJobJSON(t, l2Res)
	if strings.Contains(string(l2Raw), "input_schema") || strings.Contains(string(l2Raw), "SECRET_TOKEN_1") {
		t.Fatalf("L2 leaked input_schema or unredacted secret: %s", l2Raw)
	}
	var l2 struct {
		Info         map[string]any             `json:"info"`
		Redacted     bool                       `json:"redacted"`
		Capabilities []capabilityDirectoryEntry `json:"capabilities"`
	}
	testutil.NoError(t, json.Unmarshal(l2Raw, &l2))
	if _, dup := l2.Info["capabilities"]; dup {
		t.Fatalf("L2 duplicated info.capabilities: %s", l2Raw)
	}
	if !l2.Redacted || len(l2.Capabilities) != 1 || l2.Capabilities[0].Name != "k3s_logs" || !l2.Capabilities[0].Ask ||
		!slices.Equal(l2.Capabilities[0].Params, []string{"namespace", "token_name", "tail?"}) {
		t.Fatalf("unexpected L2 directory: %+v", l2)
	}

	// L3: get_device_context(device="nas", capabilities=["k3s_logs"]) returns only capability_schemas (no info/context).
	l3Res := callJob(t, all, "get_device_context", map[string]any{"device": "nas", "capabilities": []string{"k3s_logs"}})
	l3Raw := structuredJobJSON(t, l3Res)
	var l3Fields map[string]any
	testutil.NoError(t, json.Unmarshal(l3Raw, &l3Fields))
	if _, hasInfo := l3Fields["info"]; hasInfo {
		t.Fatalf("L3 unexpectedly returned info: %s", l3Raw)
	}
	if _, hasCtx := l3Fields["context"]; hasCtx {
		t.Fatalf("L3 unexpectedly returned context: %s", l3Raw)
	}
	if l3Fields["redacted"] != true || strings.Contains(string(l3Raw), "SECRET_TOKEN_") {
		t.Fatalf("L3 redaction failed: %s", l3Raw)
	}
	// Verify L3 Redacted propagated into recorded ToolCall history.
	mu.Lock()
	lastCall := recorded[len(recorded)-1]
	mu.Unlock()
	if !lastCall.Redacted {
		t.Fatalf("L3 tool_call_history.Redacted = false, want true")
	}

	// L3 rejects include_global: true, denied capability, and missing capability with StatusInvalid.
	for name, args := range map[string]map[string]any{
		"include_global conflict": {"device": "nas", "capabilities": []string{"k3s_logs"}, "include_global": true},
		"denied capability":       {"device": "nas", "capabilities": []string{"k3s_logs", "k3s_restart"}},
		"missing capability":      {"device": "nas", "capabilities": []string{"nonexistent"}},
	} {
		res := callJob(t, all, "get_device_context", args)
		if !res.IsError || !strings.Contains(string(structuredJobJSON(t, res)), `"status":"invalid"`) {
			t.Fatalf("L3 %s = %s, want invalid error", name, structuredJobJSON(t, res))
		}
	}
	// PAT without capability access sees the same invalid failure on L3.
	if res := callJob(t, restricted, "get_device_context", map[string]any{"device": "nas", "capabilities": []string{"k3s_logs"}}); !res.IsError {
		t.Fatalf("restricted PAT fetched capability schema: %s", structuredJobJSON(t, res))
	}

	// run_capability self-healing error includes compact type signature without raw descriptions or enum values.
	invalidRun := callJob(t, all, "run_capability", map[string]any{
		"device": "nas", "capability": "k3s_logs", "arguments": map[string]any{"namespace": "prod"},
	})
	invalidText := string(structuredJobJSON(t, invalidRun))
	if !invalidRun.IsError || !strings.Contains(invalidText, "expected: namespace: string, token_name: string, tail?: integer[1..500]") ||
		strings.Contains(invalidText, "SECRET_TOKEN") {
		t.Fatalf("self-healing error = %s", invalidText)
	}

	// Restricted PAT calling run_capability gets denied before schema oracle.
	deniedPAT := callJob(t, restricted, "run_capability", map[string]any{
		"device": "nas", "capability": "k3s_logs", "arguments": map[string]any{},
	})
	if !deniedPAT.IsError || !strings.Contains(string(structuredJobJSON(t, deniedPAT)), `"status":"denied"`) {
		t.Fatalf("restricted PAT run_capability = %s, want denied", structuredJobJSON(t, deniedPAT))
	}

	// A nested object with duplicate keys must never be expanded by the generic
	// decoder. PAT scope takes precedence, then the target's scalar type.
	for _, tool := range []string{"run_capability", "submit_job"} {
		raw := `{"capability":"k3s_logs","arguments":{"namespace":{"x":1,"x":2}}}`
		if tool == "submit_job" {
			raw = `{"tool":"run_capability","arguments":` + raw + `}`
		}
		denied := callJob(t, restricted, tool, json.RawMessage(raw))
		if body := string(structuredJobJSON(t, denied)); !denied.IsError || !strings.Contains(body, `"status":"denied"`) {
			t.Fatalf("%s expanded nested arguments before PAT authorization: %s", tool, body)
		}
		invalid := callJob(t, all, tool, json.RawMessage(raw))
		if body := string(structuredJobJSON(t, invalid)); !invalid.IsError || !strings.Contains(body, "arguments.namespace must be a non-empty string") {
			t.Fatalf("%s ignored target scalar type: %s", tool, body)
		}
	}

	// Valid sync run_capability normalizes to cap.k3s_logs for router & history, and folds Prometheus to "run_capability".
	okRun := callJob(t, all, "run_capability", map[string]any{
		"device": "nas", "capability": "k3s_logs",
		"arguments":       map[string]any{"namespace": "prod", "token_name": "reader_1", "tail": json.Number("2.5e1")},
		"timeout_seconds": 15,
	})
	if okRun.IsError {
		t.Fatalf("sync run_capability failed: %s", structuredJobJSON(t, okRun))
	}
	router.mu.Lock()
	gotTool, gotArgs := router.lastTool, string(router.args)
	router.mu.Unlock()
	if gotTool != "cap.k3s_logs" || !strings.Contains(gotArgs, `"contract_hash":"`+manifests[0].ContractHash+`"`) || !strings.Contains(gotArgs, `"tail":25`) {
		t.Fatalf("router saw tool=%q args=%s", gotTool, gotArgs)
	}
	mu.Lock()
	syncCall := recorded[len(recorded)-1]
	mu.Unlock()
	if syncCall.ToolName != "cap.k3s_logs" {
		t.Fatalf("tool_call_history ToolName = %q, want cap.k3s_logs", syncCall.ToolName)
	}

	// Verify Prometheus metrics folded cap.k3s_logs -> run_capability (never exposing cap.* as a label).
	families, err := reg.Gather()
	testutil.NoError(t, err)
	sawRunCapMetric := false
	for _, fam := range families {
		for _, m := range fam.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "tool" {
					if strings.HasPrefix(lp.GetValue(), "cap.") {
						t.Fatalf("unfolded cap.* label leaked into metric %s: %s", fam.GetName(), lp.GetValue())
					}
					if fam.GetName() == "remote_mcp_mcp_tool_calls_total" && lp.GetValue() == "run_capability" {
						sawRunCapMetric = true
					}
				}
			}
		}
	}
	if !sawRunCapMetric {
		t.Fatal("expected folded run_capability label in remote_mcp_mcp_tool_calls_total")
	}

	// Async submit_job(tool="run_capability") normalizes to cap.k3s_logs with contract_hash & max_timeout_seconds check.
	overTimeout := callJob(t, all, "submit_job", map[string]any{
		"device": "nas", "tool": "run_capability",
		"arguments":       map[string]any{"capability": "k3s_logs", "arguments": map[string]any{"namespace": "prod", "token_name": "reader_1"}},
		"timeout_seconds": 60,
	})
	if !overTimeout.IsError || fakeJobSvc.submits != 0 {
		t.Fatalf("over-timeout capability job accepted: %s", structuredJobJSON(t, overTimeout))
	}
	okJob := callJob(t, all, "submit_job", map[string]any{
		"device": "nas", "tool": "run_capability",
		"arguments": map[string]any{"capability": "k3s_logs", "arguments": map[string]any{"namespace": "prod", "token_name": "reader_1", "tail": json.Number("2.5e1")}},
	})
	if okJob.IsError || fakeJobSvc.submits != 1 || fakeJobSvc.tool != "cap.k3s_logs" || fakeJobSvc.timeout != 30 {
		t.Fatalf("submit_job capability failed: isError=%v submits=%d tool=%q timeout=%d body=%s",
			okJob.IsError, fakeJobSvc.submits, fakeJobSvc.tool, fakeJobSvc.timeout, structuredJobJSON(t, okJob))
	}
	if !strings.Contains(string(fakeJobSvc.args), `"contract_hash":"`+manifests[0].ContractHash+`"`) || !strings.Contains(string(fakeJobSvc.args), `"tail":25`) {
		t.Fatalf("submit_job args missing contract_hash or normalized tail: %s", fakeJobSvc.args)
	}
	var _ context.Context
}

func TestMCPCapabilitiesDenySideChannelAndEnumRedaction(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	actor := mcpContextActor(t, db, owner)
	for _, id := range []string{"nas", "plain"} {
		_, err = db.CreateDeviceOwned(ctx, id, "Host "+id, owner.ID)
		testutil.NoError(t, err)
	}
	nasRow, err := db.DeviceOwned(ctx, "nas", owner.ID)
	testutil.NoError(t, err)
	snap, err := db.DeviceOutputRedactionSnapshot(ctx, "nas", owner.ID)
	testutil.NoError(t, err)
	redCfg := snap.Settings
	redCfg.Enabled = true
	redCfg.Rules = []config.OutputRule{{Name: "secret", Pattern: `SECRET_TOKEN_[0-9]+`, Exceptions: []string{}}}
	_, err = db.SetDeviceOutputRedactionForActor(ctx, store.DeviceRef{ID: "nas", Generation: nasRow.Generation}, snap.Revision, redCfg, actor)
	testutil.NoError(t, err)
	// Deny k3s_restart on "nas" to test ModeDeny side-channel equivalence.
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"cap.k3s_restart": "deny"}))

	manifests := testCapabilityManifests()
	router := &capTestRouter{
		testRouter: testRouter{
			devices: []device.Info{
				{ID: "nas", OwnerUserID: owner.ID, Description: "Home NAS", Online: true, Platform: "linux", CapabilityManifests: manifests},
				// Second device without custom output redaction verifies enum literals are still never echoed.
				{ID: "plain", OwnerUserID: owner.ID, Description: "Plain host", Online: true, Platform: "linux", CapabilityManifests: manifests},
			},
		},
	}
	fakeJobSvc := &fakeJobs{maxBytes: 64 << 10}
	auth := multiBearerAuth{tokens: map[string]oauth.Identity{
		"all": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c1", GrantID: "g1", AuthType: "oauth",
			DeviceScope: device.AllDevicesScope(),
		},
		"pat-denied-cap": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c2", GrantID: "g2", AuthType: "pat",
			DeviceScope: device.AllDevicesScope(), AllowedTools: []string{"cap.k3s_restart"},
		},
		"pat-readonly": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c3", GrantID: "g3", AuthType: "pat",
			DeviceScope: device.AllDevicesScope(), AllowedTools: []string{"read_file"},
		},
	}}
	handler, err := New(
		"https://mcp.example.test", nil, auth, db, router, router,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}},
		slog.New(slog.DiscardHandler), nil, WithJobs(fakeJobSvc),
	)
	testutil.NoError(t, err)
	all := newHTTPTestMCP(t, handler, "all", "2025-11-25")
	patDeniedCap := newHTTPTestMCP(t, handler, "pat-denied-cap", "2025-11-25")
	patReadonly := newHTTPTestMCP(t, handler, "pat-readonly", "2025-11-25")

	// 1. Invalid enum values must never echo raw enum literals (like SECRET_TOKEN_4) on either
	// run_capability or submit_job, even when output redaction is not enabled.
	for _, devID := range []string{"nas", "plain"} {
		syncRes := callJob(t, all, "run_capability", map[string]any{
			"device": devID, "capability": "k3s_logs",
			"arguments": map[string]any{"namespace": "invalid_ns", "token_name": "reader_1"},
		})
		syncBody := string(structuredJobJSON(t, syncRes))
		if !syncRes.IsError || !strings.Contains(syncBody, `"status":"invalid"`) ||
			!strings.Contains(syncBody, "arguments.namespace must be one of the allowed enum values") ||
			strings.Contains(syncBody, "SECRET_TOKEN_4") || strings.Contains(syncBody, `"prod"`) {
			t.Fatalf("run_capability (%s) enum error leaked literal or mismatched: %s", devID, syncBody)
		}

		jobRes := callJob(t, all, "submit_job", map[string]any{
			"device": devID, "tool": "run_capability",
			"arguments": map[string]any{
				"capability": "k3s_logs",
				"arguments":  map[string]any{"namespace": "invalid_ns", "token_name": "reader_1"},
			},
		})
		jobBody := string(structuredJobJSON(t, jobRes))
		if !jobRes.IsError || !strings.Contains(jobBody, `"status":"invalid"`) ||
			!strings.Contains(jobBody, "arguments.namespace must be one of the allowed enum values") ||
			strings.Contains(jobBody, "SECRET_TOKEN_4") || strings.Contains(jobBody, `"prod"`) {
			t.Fatalf("submit_job (%s) enum error leaked literal or mismatched: %s", devID, jobBody)
		}
	}

	// Device output redactor also scrubs any sensitive text in capability argument validation errors.
	redactedErrRes := callJob(t, all, "run_capability", map[string]any{
		"device": "nas", "capability": "k3s_logs",
		"arguments": map[string]any{"namespace": "prod", "token_name": "reader_1", "SECRET_TOKEN_99": "x"},
	})
	redactedErrBody := string(structuredJobJSON(t, redactedErrRes))
	if !redactedErrRes.IsError || strings.Contains(redactedErrBody, "SECRET_TOKEN_99") || !strings.Contains(redactedErrBody, `"redacted":true`) {
		t.Fatalf("capability validation error not redacted: %s", redactedErrBody)
	}

	// 2. ModeDeny capability ("k3s_restart") with empty or invalid arguments must return the exact
	// same error status and message pattern as a nonexistent capability, never leaking its signature.
	for _, argSet := range []map[string]any{{}, {"deployment": 123}} {
		deniedSync := callJob(t, all, "run_capability", map[string]any{
			"device": "nas", "capability": "k3s_restart", "arguments": argSet,
		})
		missingSync := callJob(t, all, "run_capability", map[string]any{
			"device": "nas", "capability": "nonexistent", "arguments": argSet,
		})
		deniedSyncBody := string(structuredJobJSON(t, deniedSync))
		missingSyncBody := string(structuredJobJSON(t, missingSync))
		if !deniedSync.IsError || !missingSync.IsError ||
			strings.Contains(deniedSyncBody, "deployment") ||
			strings.ReplaceAll(deniedSyncBody, "k3s_restart", "CAP") != strings.ReplaceAll(missingSyncBody, "nonexistent", "CAP") {
			t.Fatalf("run_capability ModeDeny side channel:\n  denied:  %s\n  missing: %s", deniedSyncBody, missingSyncBody)
		}

		deniedJob := callJob(t, all, "submit_job", map[string]any{
			"device": "nas", "tool": "run_capability",
			"arguments": map[string]any{"capability": "k3s_restart", "arguments": argSet},
		})
		missingJob := callJob(t, all, "submit_job", map[string]any{
			"device": "nas", "tool": "run_capability",
			"arguments": map[string]any{"capability": "nonexistent", "arguments": argSet},
		})
		deniedJobBody := string(structuredJobJSON(t, deniedJob))
		missingJobBody := string(structuredJobJSON(t, missingJob))
		if !deniedJob.IsError || !missingJob.IsError ||
			strings.Contains(deniedJobBody, "deployment") ||
			strings.ReplaceAll(deniedJobBody, "k3s_restart", "CAP") != strings.ReplaceAll(missingJobBody, "nonexistent", "CAP") {
			t.Fatalf("submit_job ModeDeny side channel:\n  denied:  %s\n  missing: %s", deniedJobBody, missingJobBody)
		}
	}

	// PAT explicitly allowing cap.k3s_restart still sees the same invalid error (no schema oracle).
	patHubDenied := callJob(t, patDeniedCap, "run_capability", map[string]any{
		"device": "nas", "capability": "k3s_restart", "arguments": map[string]any{},
	})
	patHubDeniedBody := string(structuredJobJSON(t, patHubDenied))
	if !patHubDenied.IsError || !strings.Contains(patHubDeniedBody, `"status":"invalid"`) || strings.Contains(patHubDeniedBody, "deployment") {
		t.Fatalf("PAT allowed cap.k3s_restart under Hub deny = %s", patHubDeniedBody)
	}

	// PAT lacking capability permission still gets status: "denied" on both run_capability and submit_job.
	for _, res := range []*mcp.CallToolResult{
		callJob(t, patReadonly, "run_capability", map[string]any{"device": "nas", "capability": "k3s_logs", "arguments": map[string]any{}}),
		callJob(t, patReadonly, "submit_job", map[string]any{"device": "nas", "tool": "run_capability", "arguments": map[string]any{"capability": "k3s_logs", "arguments": map[string]any{}}}),
	} {
		body := string(structuredJobJSON(t, res))
		if !res.IsError || !strings.Contains(body, `"status":"denied"`) {
			t.Fatalf("restricted PAT expected denied, got: %s", body)
		}
	}
	if fakeJobSvc.submits != 0 {
		t.Fatalf("rejected capability jobs reached JobService: %d", fakeJobSvc.submits)
	}

	// Stale contract_hash rejection from JobService surfaces as status: "approval_context_changed".
	fakeJobSvc.err = jobs.ErrApprovalContextChanged
	staleJob := callJob(t, all, "submit_job", map[string]any{
		"device": "nas", "tool": "run_capability",
		"arguments": map[string]any{
			"capability": "k3s_logs",
			"arguments":  map[string]any{"namespace": "prod", "token_name": "reader_1"},
		},
	})
	staleJobBody := string(structuredJobJSON(t, staleJob))
	if !staleJob.IsError || !strings.Contains(staleJobBody, `"status":"approval_context_changed"`) {
		t.Fatalf("stale contract_hash submit_job = %s, want approval_context_changed", staleJobBody)
	}
}

func TestMCPCapabilitiesPausedGateAndModeDenyInternalAttribution(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	_, err = db.CreateDeviceOwned(ctx, "nas", "Home NAS", owner.ID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{
		"cap.k3s_logs":    "allow",
		"cap.k3s_restart": "deny",
	}))

	manifests := testCapabilityManifests()
	router := &capTestRouter{
		testRouter: testRouter{
			devices: []device.Info{
				{ID: "nas", OwnerUserID: owner.ID, Description: "Home NAS", Online: true, Platform: "linux", CapabilityManifests: manifests},
			},
		},
	}
	fakeJobSvc := &fakeJobs{maxBytes: 64 << 10}
	auth := multiBearerAuth{tokens: map[string]oauth.Identity{
		"all": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c1", GrantID: "g1", AuthType: "oauth",
			DeviceScope: device.AllDevicesScope(),
		},
		"pat-readonly": {
			UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c2", GrantID: "g2", AuthType: "pat",
			DeviceScope: device.AllDevicesScope(), AllowedTools: []string{"read_file"},
		},
	}}

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	syncWriter := writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logBuf.Write(p)
	})
	reg := prometheus.NewPedanticRegistry()
	metrics := NewToolMetrics(reg)
	var recMu sync.Mutex
	var recorded []store.ToolCall
	handler, err := New(
		"https://mcp.example.test", nil, auth, db, router, router,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}},
		slog.New(slog.NewJSONHandler(syncWriter, nil)), metrics,
		WithJobs(fakeJobSvc),
		func(s *server) {
			s.recordCall = func(tc store.ToolCall) {
				recMu.Lock()
				recorded = append(recorded, tc)
				recMu.Unlock()
			}
		},
	)
	testutil.NoError(t, err)
	all := newHTTPTestMCP(t, handler, "all", "2025-11-25")
	patReadonly := newHTTPTestMCP(t, handler, "pat-readonly", "2025-11-25")

	// 1. When Hub is paused, both run_capability and submit_job(tool="run_capability") return StatusPaused
	// upfront without leaking capability existence, policy state, PAT capability denial, or parameter signature.
	testutil.NoError(t, db.SetPaused(ctx, true))
	for _, tc := range []struct {
		name    string
		session *mcp.ClientSession
		capName string
		args    map[string]any
	}{
		{"allowed-bad-args", all, "k3s_logs", map[string]any{"unknown_param": 1}},
		{"denied", all, "k3s_restart", map[string]any{}},
		{"missing", all, "nonexistent", map[string]any{}},
		{"pat-readonly", patReadonly, "k3s_logs", map[string]any{}},
	} {
		syncRes := callJob(t, tc.session, "run_capability", map[string]any{
			"device": "nas", "capability": tc.capName, "arguments": tc.args, "timeout_seconds": 45,
		})
		syncBody := string(structuredJobJSON(t, syncRes))
		if !syncRes.IsError || !strings.Contains(syncBody, `"status":"paused"`) ||
			strings.Contains(syncBody, "expected:") || strings.Contains(syncBody, "not available") {
			t.Fatalf("paused run_capability (%s) = %s, want pure paused error", tc.name, syncBody)
		}
		jobRes := callJob(t, tc.session, "submit_job", map[string]any{
			"device": "nas", "tool": "run_capability",
			"arguments": map[string]any{"capability": tc.capName, "arguments": tc.args, "timeout_seconds": 3600},
		})
		jobBody := string(structuredJobJSON(t, jobRes))
		if !jobRes.IsError || !strings.Contains(jobBody, `"status":"paused"`) ||
			strings.Contains(jobBody, "expected:") || strings.Contains(jobBody, "not available") {
			t.Fatalf("paused submit_job (%s) = %s, want pure paused error", tc.name, jobBody)
		}
	}
	testutil.NoError(t, db.SetPaused(ctx, false))

	// 2. ModeDeny on existing capability keeps external StatusInvalid identical to !ok,
	// while internally attributing audit log, tool_call_history, and metrics to cap.<name> policy denial.
	recMu.Lock()
	recorded = nil
	recMu.Unlock()
	logMu.Lock()
	logBuf.Reset()
	logMu.Unlock()

	deniedSync := callJob(t, all, "run_capability", map[string]any{
		"device": "nas", "capability": "k3s_restart", "arguments": map[string]any{},
	})
	missingSync := callJob(t, all, "run_capability", map[string]any{
		"device": "nas", "capability": "nonexistent", "arguments": map[string]any{},
	})
	deniedSyncBody := string(structuredJobJSON(t, deniedSync))
	missingSyncBody := string(structuredJobJSON(t, missingSync))
	if strings.ReplaceAll(deniedSyncBody, "k3s_restart", "CAP") != strings.ReplaceAll(missingSyncBody, "nonexistent", "CAP") {
		t.Fatalf("external side channel between ModeDeny and missing:\n  denied:  %s\n  missing: %s", deniedSyncBody, missingSyncBody)
	}

	deniedJob := callJob(t, all, "submit_job", map[string]any{
		"device": "nas", "tool": "run_capability",
		"arguments": map[string]any{"capability": "k3s_restart", "arguments": map[string]any{}},
	})
	missingJob := callJob(t, all, "submit_job", map[string]any{
		"device": "nas", "tool": "run_capability",
		"arguments": map[string]any{"capability": "nonexistent", "arguments": map[string]any{}},
	})
	deniedJobBody := string(structuredJobJSON(t, deniedJob))
	missingJobBody := string(structuredJobJSON(t, missingJob))
	if strings.ReplaceAll(deniedJobBody, "k3s_restart", "CAP") != strings.ReplaceAll(missingJobBody, "nonexistent", "CAP") {
		t.Fatalf("submit_job external side channel:\n  denied:  %s\n  missing: %s", deniedJobBody, missingJobBody)
	}

	recMu.Lock()
	callsSnapshot := slices.Clone(recorded)
	recMu.Unlock()
	if len(callsSnapshot) != 4 {
		t.Fatalf("recorded %d calls, want 4", len(callsSnapshot))
	}
	if got := callsSnapshot[0]; got.ToolName != "cap.k3s_restart" || got.DeviceID != "nas" ||
		got.OutcomeSource != "policy" || got.OutcomeReason != "denied" || got.ErrorCode != "denied" {
		t.Fatalf("ModeDeny sync history = %+v, want cap.k3s_restart policy/denied", got)
	}
	if got := callsSnapshot[1]; got.ToolName != "run_capability" || got.DeviceID != "nas" ||
		got.OutcomeSource != "request" || got.OutcomeReason != "invalid" || got.ErrorCode != "invalid" {
		t.Fatalf("missing sync history = %+v, want run_capability request/invalid", got)
	}
	if got := callsSnapshot[2]; got.ToolName != "submit_job" ||
		got.OutcomeSource != "policy" || got.OutcomeReason != "denied" || got.ErrorCode != "denied" {
		t.Fatalf("ModeDeny submit_job history = %+v, want submit_job policy/denied", got)
	}
	if got := callsSnapshot[3]; got.ToolName != "submit_job" ||
		got.OutcomeSource != "request" || got.OutcomeReason != "invalid" || got.ErrorCode != "invalid" {
		t.Fatalf("missing submit_job history = %+v, want submit_job request/invalid", got)
	}

	logMu.Lock()
	rawLogs := logBuf.String()
	logMu.Unlock()
	var audits []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(rawLogs), "\n") {
		var entry map[string]any
		if json.Unmarshal([]byte(line), &entry) == nil && entry["audit_type"] == "mcp.tool_call" {
			audits = append(audits, entry)
		}
	}
	if len(audits) != 4 {
		t.Fatalf("audit entries = %d, want 4: %s", len(audits), rawLogs)
	}
	if a := audits[0]; a["tool_name"] != "cap.k3s_restart" || a["result_source"] != "policy" || a["result_reason"] != "denied" || a["error_code"] != "denied" {
		t.Fatalf("ModeDeny sync audit = %v", a)
	}
	if a := audits[1]; a["tool_name"] != "run_capability" || a["result_source"] != "request" || a["result_reason"] != "invalid" || a["error_code"] != "invalid" {
		t.Fatalf("missing sync audit = %v", a)
	}

	execCounts := executionCounterValues(t, reg)
	if got := execCounts[[4]string{"sync", "run_capability", "policy", "denied"}]; got != 1 {
		t.Fatalf("executionOutcomes[sync,run_capability,policy,denied] = %v, want 1", got)
	}
	if got := execCounts[[4]string{"sync", "run_capability", "request", "invalid"}]; got != 1 {
		t.Fatalf("executionOutcomes[sync,run_capability,request,invalid] = %v, want 1", got)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

type dynamicCapCatalog struct {
	mu     sync.Mutex
	record device.DeviceRecord
}

func (c *dynamicCapCatalog) setCapabilities(caps []device.CapabilityManifest) {
	c.mu.Lock()
	c.record.Info.CapabilityManifests = slices.Clone(caps)
	c.mu.Unlock()
}

func (c *dynamicCapCatalog) ListOwnedRecords(_ context.Context, owner string) ([]device.DeviceRecord, error) {
	c.mu.Lock()
	rec := c.record
	c.mu.Unlock()
	if rec.Info.OwnerUserID == owner {
		return []device.DeviceRecord{rec}, nil
	}
	return nil, nil
}

func (c *dynamicCapCatalog) GetDevice(_ context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	c.mu.Lock()
	rec := c.record
	c.mu.Unlock()
	return rec, rec.Info.OwnerUserID == owner && rec.Info.ID == id, nil
}

func (c *dynamicCapCatalog) Call(context.Context, device.ResolvedTarget, device.ExecRequest) device.CallResult {
	return device.CallResult{Result: device.Failure("unexpected sync call")}
}

func TestMCPSubmitJobCapabilityIdempotencyEndToEnd(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	_, err = db.CreateDeviceOwned(ctx, "nas", "Home NAS", owner.ID)
	testutil.NoError(t, err)
	nasRow, err := db.Device(ctx, "nas")
	testutil.NoError(t, err)
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"cap.k3s_logs": "allow"}))

	_, fullPAT, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: "full", OwnerUserID: owner.ID, ExpectedUserEpoch: owner.TokenEpoch,
		DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	_, readonlyPAT, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: "readonly", OwnerUserID: owner.ID, ExpectedUserEpoch: owner.TokenEpoch,
		DeviceScope: device.AllDevicesScope(), AllowedTools: []string{"read_file"},
	})
	testutil.NoError(t, err)

	capV1 := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read pod logs",
		ParamsSummary:     []string{"pod"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":64}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 60,
		ContractHash:      strings.Repeat("1", 64),
	}
	capV2 := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read pod and container logs",
		ParamsSummary:     []string{"pod", "container"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":64},"container":{"type":"string","minLength":1,"maxLength":64}},"required":["pod","container"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 20,
		ContractHash:      strings.Repeat("2", 64),
	}

	catalog := &dynamicCapCatalog{
		record: device.DeviceRecord{
			Info: device.Info{
				ID: "nas", OwnerUserID: owner.ID, Description: "Home NAS",
				Online: true, Platform: "linux", CapabilityManifests: []device.CapabilityManifest{capV1},
			},
			TokenHash: nasRow.TokenHash,
			Epoch:     1,
		},
	}
	syncReport := func(caps []device.CapabilityManifest) {
		t.Helper()
		testutil.NoError(t, db.RecordReport(ctx, owner.ID, nasRow.TokenHash, proto.Register{
			RegisterHead: proto.RegisterHead{
				Proto:    proto.Version,
				DeviceID: "nas",
				Agent:    agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
			},
			HostEnv: proto.HostEnv{OSUser: "ops", InstanceID: "12345678-1234-4000-8000-123456789abc"},
			Facts: proto.HostFacts{
				ResolvedPaths: proto.ResolvedPaths{Workspace: "/srv/nas", Shell: "/bin/sh"},
				Capabilities:  caps,
			},
			Config:  tunneltest.NewManaged("/srv/nas").Current(),
			Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}},
		}))
		catalog.setCapabilities(caps)
	}
	syncReport([]device.CapabilityManifest{capV1})

	logger := slog.New(slog.DiscardHandler)
	jobSvc := jobs.NewService(db, nil, jobs.Config{Logger: logger})
	handler, err := New(
		"https://mcp.example.test", nil, oauth.NewPATOnly(db), db, catalog, catalog,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}},
		logger, nil, WithJobs(jobSvc),
	)
	testutil.NoError(t, err)
	full := newHTTPTestMCP(t, handler, fullPAT, "2025-11-25")
	readonly := newHTTPTestMCP(t, handler, readonlyPAT, "2025-11-25")

	extractJobID := func(res *mcp.CallToolResult) (string, int) {
		t.Helper()
		raw := structuredJobJSON(t, res)
		if res.IsError {
			t.Fatalf("expected job view, got error: %s", raw)
		}
		var env struct {
			Job struct {
				JobID          string `json:"job_id"`
				TimeoutSeconds int    `json:"timeout_seconds"`
			} `json:"job"`
		}
		testutil.NoError(t, json.Unmarshal(raw, &env))
		return env.Job.JobID, env.Job.TimeoutSeconds
	}

	// Built-in jobs historically hash the effective timeout. An explicit default
	// and an omitted timeout must reach the same retained submission.
	builtin := map[string]any{"device": "nas", "tool": "read_file", "arguments": map[string]any{}, "idempotency_key": "read-file"}
	builtinID, builtinTimeout := extractJobID(callJob(t, full, "submit_job", builtin))
	builtin["timeout_seconds"] = builtinTimeout
	if id, _ := extractJobID(callJob(t, full, "submit_job", builtin)); id != builtinID {
		t.Fatalf("builtin explicit-default retry = %q, want %q", id, builtinID)
	}

	request := func(key string, timeout int) map[string]any {
		req := map[string]any{
			"device": "nas", "tool": "run_capability", "idempotency_key": key,
			"arguments": map[string]any{"capability": "k3s_logs", "arguments": map[string]any{"pod": "api-0"}},
		}
		if timeout > 0 {
			req["timeout_seconds"] = timeout
		}
		return req
	}
	requireFailure := func(res *mcp.CallToolResult, status string) string {
		t.Helper()
		raw := string(structuredJobJSON(t, res))
		if !res.IsError || !strings.Contains(raw, `"status":"`+status+`"`) {
			t.Fatalf("submit_job = %s, want status=%s", raw, status)
		}
		return raw
	}

	const key = "cap-retry"
	firstID, firstTimeout := extractJobID(callJob(t, full, "submit_job", request(key, 0)))
	if firstID == "" || firstTimeout != 60 {
		t.Fatalf("first job = (%q, %d), want non-empty ID and timeout 60", firstID, firstTimeout)
	}
	if retryID, _ := extractJobID(callJob(t, full, "submit_job", request(key, 60))); retryID != firstID {
		t.Fatalf("capability explicit-default retry = %q, want %q", retryID, firstID)
	}
	requireFailure(callJob(t, full, "submit_job", request(key, 35)), "conflict")
	changedArgs := request(key, 0)
	changedArgs["arguments"] = map[string]any{"capability": "k3s_logs", "arguments": map[string]any{"pod": "api-1"}}
	requireFailure(callJob(t, full, "submit_job", changedArgs), "conflict")

	rotated := capV1
	rotated.ContractHash = strings.Repeat("3", 64)
	syncReport([]device.CapabilityManifest{rotated})
	requireFailure(callJob(t, full, "submit_job", request(key, 0)), "conflict")
	syncReport([]device.CapabilityManifest{capV2})
	requireFailure(callJob(t, full, "submit_job", request(key, 0)), "invalid")
	syncReport([]device.CapabilityManifest{capV1})

	// Policy denial, missing capability and removal have the same public result,
	// regardless of whether the client supplied a previously admitted key.
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"cap.k3s_logs": "deny"}))
	denied := requireFailure(callJob(t, full, "submit_job", request(key, 0)), "invalid")
	fresh := requireFailure(callJob(t, full, "submit_job", request("fresh", 0)), "invalid")
	missing := request(key, 0)
	missing["arguments"].(map[string]any)["capability"] = "nonexistent"
	unavailable := requireFailure(callJob(t, full, "submit_job", missing), "invalid")
	if denied != fresh || denied != strings.ReplaceAll(unavailable, "nonexistent", "k3s_logs") {
		t.Fatalf("different errors for denied, fresh and missing: %s, %s, %s", denied, fresh, unavailable)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "nas", map[string]string{"cap.k3s_logs": "allow"}))
	syncReport([]device.CapabilityManifest{})
	if removed := requireFailure(callJob(t, full, "submit_job", request(key, 0)), "invalid"); removed != denied {
		t.Fatalf("different errors after removal and denial: %s, %s", removed, denied)
	}
	// The store can observe a removal before the live catalog publishes it.
	catalog.setCapabilities([]device.CapabilityManifest{capV1})
	if stale := requireFailure(callJob(t, full, "submit_job", request(key, 0)), "invalid"); stale != denied {
		t.Fatalf("different errors at the admission gate and preflight: %s, %s", stale, denied)
	}
	requireFailure(callJob(t, readonly, "submit_job", request(key, 0)), "denied")
	testutil.NoError(t, db.SetPaused(ctx, true))
	requireFailure(callJob(t, full, "submit_job", request(key, 0)), "paused")
}
