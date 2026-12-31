package mcpserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type mcpDeviceContextPayload struct {
	Device             string      `json:"device"`
	Info               device.Info `json:"info"`
	HasContext         bool        `json:"has_context"`
	Context            string      `json:"context"`
	ContextUpdatedAt   *time.Time  `json:"context_updated_at"`
	GlobalInstructions *string     `json:"global_instructions"`
}

func mcpContextActor(t *testing.T, db *store.Store, user store.User) store.Actor {
	t.Helper()
	actor := store.Actor{UserID: user.ID, SessionHash: "context-" + user.ID, SessionEpoch: user.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(t.Context(), actor.SessionHash, user.ID, "password", user.SessionEpoch, time.Hour))
	return actor
}

func callContextTool(t *testing.T, session *mcp.ClientSession, args map[string]any) (*mcp.CallToolResult, mcpDeviceContextPayload, map[string]any) {
	t.Helper()
	result := callJob(t, session, "get_device_context", args)
	raw := structuredJobJSON(t, result)
	var payload mcpDeviceContextPayload
	testutil.NoError(t, json.Unmarshal(raw, &payload))
	var fields map[string]any
	testutil.NoError(t, json.Unmarshal(raw, &fields))
	return result, payload, fields
}

func TestMCPDynamicInstructionsAndDiscoverCacheScope(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	alice, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	bob, err := db.CreateUser(ctx, store.User{Username: "bob", DisplayName: "Bob"})
	testutil.NoError(t, err)
	actor := mcpContextActor(t, db, alice)
	if _, err := db.SetUserInstructionsForActor(ctx, "Alice global instructions", actor); err != nil {
		t.Fatal(err)
	}
	router := &testRouter{}
	auth := multiBearerAuth{tokens: map[string]oauth.Identity{
		"alice-token": {UserID: alice.ID, UserEpoch: alice.TokenEpoch, ClientID: "alice-client", GrantID: "alice-grant", AuthType: "oauth", DeviceScope: device.AllDevicesScope()},
		"bob-token":   {UserID: bob.ID, UserEpoch: bob.TokenEpoch, ClientID: "bob-client", GrantID: "bob-grant", AuthType: "oauth", DeviceScope: device.AllDevicesScope()},
	}}
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, nil, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	expectedAlice := BaseInstructions(false) + GlobalInstructionsHeading + "Alice global instructions"
	for _, version := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			aliceSession := newHTTPTestMCP(t, handler, "alice-token", version)
			if got := aliceSession.InitializeResult().Instructions; got != expectedAlice {
				t.Fatalf("Alice instructions = %q, want %q", got, expectedAlice)
			}
			bobSession := newHTTPTestMCP(t, handler, "bob-token", version)
			if got := bobSession.InitializeResult().Instructions; got != BaseInstructions(false) {
				t.Fatalf("Bob instructions = %q, want base instructions", got)
			}
			if version == "2026-07-28" {
				discovered, err := aliceSession.Discover(ctx, nil)
				testutil.NoError(t, err)
				if discovered.Instructions != expectedAlice || discovered.CacheScope != "private" || discovered.TTLMs != 0 {
					t.Fatalf("Alice discover = %+v", discovered)
				}
				bobDiscovered, err := bobSession.Discover(ctx, nil)
				testutil.NoError(t, err)
				if bobDiscovered.Instructions != BaseInstructions(false) || bobDiscovered.CacheScope != "private" {
					t.Fatalf("Bob discover = %+v", bobDiscovered)
				}
			}
		})
	}

	// A transport without HTTP authentication keeps the static base instructions.
	s := &server{db: db, resolver: device.NewResolver(router), log: slog.New(slog.DiscardHandler)}
	protocol := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{}, Instructions: BaseInstructions(false),
	})
	protocol.AddReceivingMiddleware(s.toolMiddleware)
	session := newTestMCP(t, protocol, ctx, ctx)
	if got := session.InitializeResult().Instructions; got != BaseInstructions(false) {
		t.Fatalf("unauthenticated fallback instructions = %q", got)
	}
}

func TestMCPGetDeviceContextRoutingAndAuthorization(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	alice, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	bob, err := db.CreateUser(ctx, store.User{Username: "bob", DisplayName: "Bob"})
	testutil.NoError(t, err)
	actor := mcpContextActor(t, db, alice)
	for _, id := range []string{"pc", "hidden", "offline", "disabled"} {
		_, err := db.CreateDeviceOwned(ctx, id, "Desc "+id, alice.ID)
		testutil.NoError(t, err)
	}
	testutil.NoError(t, db.SetDeviceMCPVisibilityOwned(ctx, "hidden", false, alice.ID))
	testutil.NoError(t, db.SetDeviceEnabledOwned(ctx, "disabled", false, alice.ID))
	rows := map[string]string{}
	for _, id := range []string{"pc", "hidden"} {
		row, err := db.DeviceOwned(ctx, id, alice.ID)
		testutil.NoError(t, err)
		rows[id] = row.Generation
	}
	if _, err := db.SetDeviceContextForActor(ctx, store.DeviceRef{ID: "pc", Generation: rows["pc"]}, "## PC instructions", actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetDeviceContextForActor(ctx, store.DeviceRef{ID: "hidden", Generation: rows["hidden"]}, "Hidden instructions", actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetUserInstructionsForActor(ctx, "Global marker", actor); err != nil {
		t.Fatal(err)
	}

	router := &testRouter{devices: []device.Info{
		{ID: "pc", OwnerUserID: alice.ID, Description: "PC desc", Online: true, Arch: "amd64", Variant: "termux", Shell: "/bin/bash"},
		{ID: "hidden", OwnerUserID: alice.ID, Description: "Hidden desc", Online: true, MCPHidden: true},
		{ID: "offline", OwnerUserID: alice.ID, Description: "Offline desc", Online: false},
		{ID: "bob-pc", OwnerUserID: bob.ID, Description: "Bob desc", Online: true},
	}}
	identity := func(grantID string, scope device.DeviceScope, allowed ...string) oauth.Identity {
		return oauth.Identity{UserID: alice.ID, UserEpoch: alice.TokenEpoch, ClientID: "client-" + grantID, GrantID: grantID,
			AuthType: "pat", DeviceScope: scope, AllowedTools: allowed}
	}
	auth := multiBearerAuth{tokens: map[string]oauth.Identity{
		"all":        identity("all", device.AllDevicesScope()),
		"hidden":     identity("hidden", device.SelectedDevicesScope("hidden")),
		"denied":     identity("denied", device.SelectedDevicesScope("pc")),
		"restricted": identity("restricted", device.SelectedDevicesScope("pc"), "read_file"),
		"empty":      identity("empty", device.SelectedDevicesScope()),
	}}
	var logs bytes.Buffer
	recent := WithRecentActivity(func(target device.ResolvedTarget, grantID string) *device.DispatchActivity {
		if target.OwnerUserID != alice.ID || !target.Info.Online || grantID == "denied" {
			t.Errorf("unexpected activity lookup for %q on %q", grantID, target.DeviceID)
		}
		if target.DeviceID == "pc" && grantID == "all" && target.Generation == 7 && target.TokenHash == "test-token-hash" {
			return &device.DispatchActivity{LastFileDispatchAt: time.Unix(1, 0).UTC()}
		}
		return nil
	})
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}}, slog.New(slog.NewJSONHandler(&logs, nil)), nil, recent)
	testutil.NoError(t, err)
	all := newHTTPTestMCP(t, handler, "all", "2025-11-25")
	hidden := newHTTPTestMCP(t, handler, "hidden", "2025-11-25")
	denied := newHTTPTestMCP(t, handler, "denied", "2025-11-25")
	restricted := newHTTPTestMCP(t, handler, "restricted", "2025-11-25")
	empty := newHTTPTestMCP(t, handler, "empty", "2025-11-25")

	_, pc, pcFields := callContextTool(t, all, map[string]any{"device": "pc"})
	testutil.Requiref(t, pc.Device == "pc" && pc.Info.ID == "pc" && pc.Info.Description == "PC desc" && pc.Info.Arch == "amd64" &&
		pc.Info.Variant == "termux" && pc.Info.Shell == "/bin/bash" && pc.Info.HasContext && pc.HasContext &&
		pc.Context == "## PC instructions" && pc.ContextUpdatedAt != nil && pc.GlobalInstructions == nil,
		"explicit device context = %+v, fields=%v", pc, pcFields)
	if _, ok := pcFields["global_instructions"]; ok {
		t.Fatalf("global instructions returned without include_global: %v", pcFields)
	}
	activity, ok := pcFields["activity"].(map[string]any)
	testutil.Requiref(t, ok && len(activity) == 1 && activity["last_file_dispatch_at"] == "1970-01-01T00:00:01Z",
		"unexpected activity projection: %v", pcFields)
	_, withGlobal, _ := callContextTool(t, all, map[string]any{"device": "pc", "include_global": true})
	testutil.Requiref(t, withGlobal.GlobalInstructions != nil && *withGlobal.GlobalInstructions == "Global marker" && withGlobal.Device == "pc",
		"device context with global instructions = %+v", withGlobal)

	listed := string(structuredJobJSON(t, callJob(t, all, "list_devices", map[string]any{})))
	testutil.Requiref(t, strings.Contains(listed, `"id":"pc"`) && strings.Contains(listed, `"has_context":true`) &&
		strings.Contains(listed, `"arch":"amd64"`) && strings.Contains(listed, `"variant":"termux"`) && strings.Contains(listed, `"shell":"/bin/bash"`) &&
		!strings.Contains(listed, "hidden") && !strings.Contains(listed, "## PC instructions") && !strings.Contains(listed, "global_instructions") && !strings.Contains(listed, "activity"),
		"list_devices output = %s", listed)

	listedNoGlobal := string(structuredJobJSON(t, callJob(t, all, "list_devices", map[string]any{"include_global": false})))
	testutil.Requiref(t, !strings.Contains(listedNoGlobal, "global_instructions"), "list_devices(include_global=false) leaked global instructions: %s", listedNoGlobal)

	listedWithGlobalRes := callJob(t, all, "list_devices", map[string]any{"include_global": true})
	var listedWithGlobal struct {
		Devices            []device.Info `json:"devices"`
		GlobalInstructions *string       `json:"global_instructions"`
	}
	listedWithGlobalRaw := structuredJobJSON(t, listedWithGlobalRes)
	testutil.NoError(t, json.Unmarshal(listedWithGlobalRaw, &listedWithGlobal))
	testutil.Requiref(t, !listedWithGlobalRes.IsError && len(listedWithGlobal.Devices) == 2 &&
		!strings.Contains(string(listedWithGlobalRaw), "hidden") &&
		listedWithGlobal.GlobalInstructions != nil && *listedWithGlobal.GlobalInstructions == "Global marker",
		"list_devices(include_global=true) = %s", listedWithGlobalRaw)

	emptyListWithGlobalRes := callJob(t, empty, "list_devices", map[string]any{"include_global": true})
	var emptyListWithGlobal struct {
		Devices            []device.Info `json:"devices"`
		GlobalInstructions *string       `json:"global_instructions"`
	}
	emptyListWithGlobalRaw := structuredJobJSON(t, emptyListWithGlobalRes)
	testutil.NoError(t, json.Unmarshal(emptyListWithGlobalRaw, &emptyListWithGlobal))
	testutil.Requiref(t, !emptyListWithGlobalRes.IsError && len(emptyListWithGlobal.Devices) == 0 &&
		emptyListWithGlobal.GlobalInstructions != nil && *emptyListWithGlobal.GlobalInstructions == "Global marker",
		"empty-scope list_devices(include_global=true) = %s", emptyListWithGlobalRaw)

	badListRes := callJob(t, all, "list_devices", map[string]any{"include_global": "yes"})
	testutil.Requiref(t, badListRes.IsError, "list_devices accepted non-boolean include_global: %s", structuredJobJSON(t, badListRes))

	_, globalOnly, globalFields := callContextTool(t, all, map[string]any{"include_global": true})
	testutil.Requiref(t, globalOnly.GlobalInstructions != nil && *globalOnly.GlobalInstructions == "Global marker" && len(globalFields) == 1,
		"multi-device global-only result = %+v, fields=%v", globalOnly, globalFields)
	_, _, missingFields := callContextTool(t, all, map[string]any{})
	testutil.Requiref(t, missingFields["status"] == "device_required", "missing device result = %v", missingFields)
	requiredRaw := string(structuredJobJSON(t, callJob(t, all, "get_device_context", map[string]any{})))
	testutil.Requiref(t, !strings.Contains(requiredRaw, "hidden"), "device_required leaked hidden candidate: %s", requiredRaw)

	_, hiddenDefault, _ := callContextTool(t, hidden, map[string]any{})
	testutil.Requiref(t, hiddenDefault.Device == "hidden" && hiddenDefault.Context == "Hidden instructions" && hiddenDefault.Info.HasContext, "single hidden default = %+v", hiddenDefault)
	_, hiddenExplicit, _ := callContextTool(t, all, map[string]any{"device": "hidden"})
	testutil.Requiref(t, hiddenExplicit.Device == "hidden", "explicit hidden device = %+v", hiddenExplicit)
	_, hiddenWithGlobal, _ := callContextTool(t, hidden, map[string]any{"include_global": true})
	testutil.Requiref(t, hiddenWithGlobal.Device == "hidden" && hiddenWithGlobal.GlobalInstructions != nil && *hiddenWithGlobal.GlobalInstructions == "Global marker",
		"single hidden with global = %+v", hiddenWithGlobal)

	logs.Reset()
	deniedResult, _, deniedFields := callContextTool(t, denied, map[string]any{"device": "hidden"})
	testutil.Requiref(t, deniedResult.IsError && deniedFields["status"] == "denied", "denied result = %v", deniedFields)
	audit := logs.String()
	for _, want := range []string{`"device_id":"hidden"`, `"tool_name":"get_device_context"`, `"result_source":"policy"`, `"result_reason":"denied"`} {
		testutil.Requiref(t, strings.Contains(audit, want), "denied audit missing %s: %s", want, audit)
	}

	for _, id := range []string{"missing", "bob-pc", "disabled"} {
		result, _, fields := callContextTool(t, all, map[string]any{"device": id})
		testutil.Requiref(t, result.IsError && fields["status"] == "unknown_device", "unknown device %s = %v", id, fields)
	}

	_, restrictedPayload, restrictedFields := callContextTool(t, restricted, map[string]any{"device": "pc"})
	if _, ok := restrictedFields["activity"]; ok {
		t.Fatalf("activity returned for a different grant: %v", restrictedFields)
	}
	testutil.Requiref(t, restrictedPayload.Context == "## PC instructions" && restrictedPayload.Device == "pc", "restricted PAT context = %+v", restrictedPayload)

	_, emptyGlobal, emptyGlobalFields := callContextTool(t, empty, map[string]any{"include_global": true})
	testutil.Requiref(t, emptyGlobal.GlobalInstructions != nil && *emptyGlobal.GlobalInstructions == "Global marker" && len(emptyGlobalFields) == 1,
		"zero-device global result = %+v, fields=%v", emptyGlobal, emptyGlobalFields)
	_, _, emptyFields := callContextTool(t, empty, map[string]any{})
	testutil.Requiref(t, emptyFields["status"] == "device_required", "zero-device result = %v", emptyFields)

	_, offlinePayload, _ := callContextTool(t, all, map[string]any{"device": "offline"})
	testutil.Requiref(t, offlinePayload.Device == "offline" && !offlinePayload.Info.Online && !offlinePayload.HasContext && offlinePayload.Context == "" && offlinePayload.ContextUpdatedAt == nil,
		"offline device context = %+v", offlinePayload)

	testutil.NoError(t, db.SetPaused(ctx, true))
	paused, _, pausedFields := callContextTool(t, all, map[string]any{"device": "pc"})
	testutil.Requiref(t, paused.IsError && pausedFields["status"] == "paused", "paused result = %v", pausedFields)
	testutil.NoError(t, db.SetPaused(ctx, false))
}

func TestMCPDeviceContextRedaction(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	admin, err := db.BootstrapAdmin(ctx, store.User{Username: "admin", DisplayName: "Admin", PasswordHash: "fixture"})
	testutil.NoError(t, err)
	actor := mcpContextActor(t, db, admin)
	_, err = db.CreateDeviceOwned(ctx, "pc", "Device host", admin.ID)
	testutil.NoError(t, err)
	row, err := db.DeviceOwned(ctx, "pc", admin.ID)
	testutil.NoError(t, err)

	baseline, baselineRev := db.GlobalOutputRedactionSnapshot()
	baseline.Enabled = true
	baseline.Phones, baseline.PublicIPs, baseline.PrivateIPs = false, false, false
	baseline.Rules = []config.OutputRule{{Pattern: `global-\d+`, Exceptions: []string{}}}
	_, err = db.SetOutputRedactionForActor(ctx, baselineRev, baseline, actor)
	testutil.NoError(t, err)
	deviceSnap, err := db.DeviceOutputRedactionSnapshot(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	devicePolicy := deviceSnap.Settings
	devicePolicy.Enabled = true
	devicePolicy.Rules = []config.OutputRule{{Pattern: `device-\d+`, Exceptions: []string{}}}
	_, err = db.SetDeviceOutputRedactionForActor(ctx, store.DeviceRef{ID: "pc", Generation: row.Generation}, deviceSnap.Revision, devicePolicy, actor)
	testutil.NoError(t, err)
	if _, err := db.SetUserInstructionsForActor(ctx, "global-1 device-1", actor); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetDeviceContextForActor(ctx, store.DeviceRef{ID: "pc", Generation: row.Generation}, "## Base\ndevice-1 global-1", actor); err != nil {
		t.Fatal(err)
	}

	identity := oauth.Identity{UserID: admin.ID, UserEpoch: admin.TokenEpoch, ClientID: "test", GrantID: "grant", AuthType: "oauth", DeviceScope: device.AllDevicesScope()}
	router := &testRouter{devices: []device.Info{{
		ID: "pc", OwnerUserID: admin.ID, Description: "desc global-1 device-1", Online: true,
		Workspace: "/work/global-1", Shell: "/bin/device-1", AllowedRoots: []string{"/root/device-1", "/root/global-1"},
	}}}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router, nil, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	expectedInstructions := BaseInstructions(false) + GlobalInstructionsHeading + "global-1 device-1"
	session := newHTTPTestMCP(t, handler, "test-bearer", "2026-07-28")
	if got := session.InitializeResult().Instructions; got != expectedInstructions {
		t.Fatalf("initialize instructions = %q, want %q", got, expectedInstructions)
	}
	discovered, err := session.Discover(ctx, nil)
	testutil.NoError(t, err)
	if discovered.Instructions != expectedInstructions || discovered.CacheScope != "private" {
		t.Fatalf("discover instructions = %q, scope=%q", discovered.Instructions, discovered.CacheScope)
	}

	_, payload, _ := callContextTool(t, session, map[string]any{"device": "pc", "include_global": true})
	testutil.Requiref(t, payload.Device == "pc" && payload.Info.Description == "desc [redacted] [redacted]" &&
		payload.Info.Workspace == "/work/[redacted]" && payload.Info.Shell == "/bin/[redacted]" &&
		len(payload.Info.AllowedRoots) == 2 && payload.Info.AllowedRoots[0] == "/root/[redacted]" && payload.Info.AllowedRoots[1] == "/root/[redacted]" &&
		payload.Info.HasContext && payload.Context == "## Base\ndevice-1 global-1" &&
		payload.GlobalInstructions != nil && *payload.GlobalInstructions == "global-1 device-1",
		"redacted device context = %+v", payload)
	listed := string(structuredJobJSON(t, callJob(t, session, "list_devices", map[string]any{})))
	testutil.Requiref(t, strings.Contains(listed, `"shell":"/bin/[redacted]"`) && strings.Contains(listed, `"description":"desc [redacted] [redacted]"`) &&
		strings.Contains(listed, `"has_context":true`) && !strings.Contains(listed, "## Base") && !strings.Contains(listed, "device-1") && !strings.Contains(listed, "global-1"),
		"redacted device list = %s", listed)
	listedWithGlobal := string(structuredJobJSON(t, callJob(t, session, "list_devices", map[string]any{"include_global": true})))
	testutil.Requiref(t, strings.Contains(listedWithGlobal, `"shell":"/bin/[redacted]"`) &&
		strings.Contains(listedWithGlobal, `"redacted":true`) &&
		strings.Contains(listedWithGlobal, `"global_instructions":"global-1 device-1"`),
		"redacted device list with global instructions = %s", listedWithGlobal)
}

func TestMCPDeviceContextL2RedactedOnlyTracksSummary(t *testing.T) {
	ctx := t.Context()
	db := storetest.Open(t)
	owner, err := db.BootstrapAdmin(ctx, store.User{Username: "alice", DisplayName: "Alice", PasswordHash: "hash"})
	testutil.NoError(t, err)
	actor := mcpContextActor(t, db, owner)
	_, err = db.CreateDeviceOwned(ctx, "nas", "Home NAS", owner.ID)
	testutil.NoError(t, err)
	row, err := db.DeviceOwned(ctx, "nas", owner.ID)
	testutil.NoError(t, err)

	snap, err := db.DeviceOutputRedactionSnapshot(ctx, "nas", owner.ID)
	testutil.NoError(t, err)
	redCfg := snap.Settings
	redCfg.Enabled = true
	redCfg.Rules = []config.OutputRule{{Name: "secret", Pattern: `SECRET_TOKEN_[0-9]+`, Exceptions: []string{}}}
	_, err = db.SetDeviceOutputRedactionForActor(ctx, store.DeviceRef{ID: "nas", Generation: row.Generation}, snap.Revision, redCfg, actor)
	testutil.NoError(t, err)

	manifest := device.CapabilityManifest{
		Name:          "k3s_logs",
		Summary:       "Read recent pod logs", // Clean summary; secrets only in unemitted L3 fields.
		Description:   "Internal note SECRET_TOKEN_2",
		ParamsSummary: []string{"namespace", "password?"},
		InputSchema: json.RawMessage(`{
			"type":"object",
			"properties":{
				"namespace":{"type":"string","minLength":1,"maxLength":63,"description":"Namespace SECRET_TOKEN_3","enum":["prod","SECRET_TOKEN_4","SECRET_TOKEN_5"],"default":"SECRET_TOKEN_5"},
				"password":{"type":"string","minLength":1,"maxLength":128,"default":"plain-pass"}
			},
			"required":["namespace"],
			"additionalProperties":false
		}`),
		MaxTimeoutSeconds: 30,
		ContractHash:      strings.Repeat("a", 64),
	}
	identity := oauth.Identity{UserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "c1", GrantID: "g1", AuthType: "oauth", DeviceScope: device.AllDevicesScope()}
	router := &testRouter{devices: []device.Info{{
		ID:                  "nas",
		OwnerUserID:         owner.ID,
		Description:         "Home NAS",
		Online:              true,
		Platform:            "linux",
		CapabilityManifests: []device.CapabilityManifest{manifest},
	}}}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, db, router, router, nil, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	session := newHTTPTestMCP(t, handler, "test-bearer", "2025-11-25")

	// L2 does not emit Description or InputSchema, so Redacted must remain false when Summary is clean.
	l2Res, _, l2Fields := callContextTool(t, session, map[string]any{"device": "nas"})
	l2Raw := string(structuredJobJSON(t, l2Res))
	if l2Res.IsError || l2Fields["redacted"] == true || strings.Contains(l2Raw, "SECRET_TOKEN_") || strings.Contains(l2Raw, "plain-pass") {
		t.Fatalf("L2 reported false-positive redaction or leaked secret: %s", l2Raw)
	}

	// L3 emits Description and InputSchema, so it must scrub both regex secrets and SensitiveKey defaults and set Redacted=true.
	l3Res := callJob(t, session, "get_device_context", map[string]any{"device": "nas", "capabilities": []string{"k3s_logs"}})
	l3Raw := string(structuredJobJSON(t, l3Res))
	var l3Fields map[string]any
	testutil.NoError(t, json.Unmarshal([]byte(l3Raw), &l3Fields))
	if l3Res.IsError || l3Fields["redacted"] != true || strings.Contains(l3Raw, "SECRET_TOKEN_") || strings.Contains(l3Raw, "plain-pass") {
		t.Fatalf("L3 did not redact schema secrets properly: %s", l3Raw)
	}
}
