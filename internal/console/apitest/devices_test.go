package apitest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

type issuedDeviceCredential struct {
	DeviceID, SecretKey, SecretPath, NoticeCode string
}

func claimDevicePath(key string) string { return "/api/device-secrets/" + key + "/claim" }

func decodeDeviceProblem(t *testing.T, w *httptest.ResponseRecorder, status int) console.Problem {
	t.Helper()
	requireStatus(t, w, status)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/problem+json") {
		t.Fatalf("problem Content-Type = %q", got)
	}
	var p console.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || p.Status != status {
		t.Fatalf("problem = %+v, decode error = %v", p, err)
	}
	return p
}

func testDeviceRegistration(id, workspace, shell string) proto.Register {
	return proto.Register{
		RegisterHead: proto.RegisterHead{
			Proto: proto.Version, DeviceID: id, Agent: agentrelease.Agent{
				Version: "v1.2.3", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant, CanUpdate: true,
			},
		},
		HostEnv: proto.HostEnv{Hostname: "workstation", OSUser: "agentuser", InstanceID: "11223344-5566-4788-99aa-bbccddeeff00"},
		Facts:   proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: workspace, Shell: shell}},
		Config:  tunneltest.NewManaged(workspace).Current(), IsolatedPaths: []string{"/agent/state"},
		Runtime: proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}, DefaultLogDirectory: "/agent/logs"},
	}
}

func recordDeviceReport(t *testing.T, f *fixture, reg proto.Register) store.Device {
	t.Helper()
	row, err := f.db.Device(t.Context(), reg.DeviceID)
	testutil.NoError(t, err)
	testutil.NoError(t, f.db.RecordReport(t.Context(), row.OwnerUserID, row.TokenHash, reg))
	return row
}

func TestDeviceLifecycleAndOneTimeCredential(t *testing.T) {
	f := newFixture(t)
	description := `<script id="description-attack">must be escaped</script>`
	post := f.json(http.MethodPost, "/api/devices", map[string]string{"id": "pc", "description": description})
	issued := decodeJSON[issuedDeviceCredential](t, post, http.StatusCreated)
	if issued.DeviceID != "pc" || issued.SecretKey == "" || issued.SecretPath != "/devices/token/"+issued.SecretKey || issued.NoticeCode != "device_created" {
		t.Fatalf("unexpected device issuance: %+v", issued)
	}
	path := claimDevicePath(issued.SecretKey)
	var devices struct{ Devices []map[string]json.RawMessage }
	if err := json.Unmarshal(f.request(http.MethodGet, "/api/devices", nil).Body.Bytes(), &devices); err != nil ||
		len(devices.Devices) != 1 || string(devices.Devices[0]["offlineSince"]) != "null" {
		t.Fatalf("new device must expose an explicit null offlineSince: %+v, %v", devices, err)
	}
	decodeDeviceProblem(t, f.request(http.MethodGet, path, nil), http.StatusMethodNotAllowed)
	decodeDeviceProblem(t, f.request(http.MethodGet, "/api/devices/token/"+issued.SecretKey, nil), http.StatusNotFound)
	decodeDeviceProblem(t, f.json(http.MethodPost, path, struct{}{}, func(r *http.Request) {
		r.Header.Set("Sec-Purpose", "prefetch;prerender")
	}), http.StatusBadRequest)
	decodeDeviceProblem(t, f.json(http.MethodPost, path, struct{}{}, asBob), http.StatusNotFound)
	shell := f.request(http.MethodGet, issued.SecretPath, nil)
	requireStatus(t, shell, http.StatusOK)
	if !strings.HasPrefix(shell.Header().Get("Content-Type"), "text/html") || shell.Header().Get("Referrer-Policy") != "no-referrer" ||
		shell.Header().Get("Cache-Control") != "no-store" || !strings.Contains(shell.Body.String(), `id="root"`) {
		t.Fatalf("unexpected token app shell: %v", shell.Header())
	}
	responses := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { responses <- f.json(http.MethodPost, path, struct{}{}) }()
	}
	a, b := <-responses, <-responses
	if a.Code != http.StatusOK {
		a, b = b, a
	}
	secret := decodeJSON[secretResponse](t, a, http.StatusOK)
	decodeDeviceProblem(t, b, http.StatusNotFound)
	if a.Header().Get("Referrer-Policy") != "no-referrer" || a.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token claim must suppress its referrer and caching: %v", a.Header())
	}
	token := secret.Token
	if len(token) < 32 || strings.Contains(issued.SecretPath, token) || strings.Contains(post.Body.String(), token) || strings.Contains(shell.Body.String(), token) {
		t.Fatal("device credential is weak or exposed outside its claim")
	}
	hash := sha256.Sum256([]byte(token))
	reg := testDeviceRegistration("pc", "/workspace/host", "/bin/zsh")
	reg.Facts.AllowedRoots = []string{"/workspace/host", `/data/<private>&"quoted"`}
	pc := recordDeviceReport(t, f, reg)
	testutil.Require(t, pc.TokenHash == hex.EncodeToString(hash[:]), "stored credential was not its hash")
	if secret.DeviceID != "pc" || !strings.Contains(secret.Environment, "REMOTE_MCP_AGENT_TOKEN="+token) ||
		!json.Valid([]byte(secret.Config)) || !strings.Contains(secret.Config, "wss://agent.example.test/agent/connect") {
		t.Fatal("credential claim omitted the standard Agent configuration")
	}
	listResponse := f.request(http.MethodGet, "/api/devices", nil)
	list := decodeJSON[deviceResponse](t, listResponse, http.StatusOK)
	if len(list.Devices) != 1 || list.Devices[0].ID != "pc" || !list.Devices[0].Enabled || list.Devices[0].Online || list.Devices[0].Description != description ||
		strings.Contains(listResponse.Body.String(), `<script`) || strings.Contains(listResponse.Body.String(), "<private>") {
		t.Fatal("device list did not return host facts as escaped JSON data")
	}
	if strings.Contains(listResponse.Body.String(), token) || strings.Contains(listResponse.Body.String(), pc.TokenHash) {
		t.Fatal("device list exposed a credential or its hash")
	}
	row := list.Devices[0]
	match := matchDevice(row.Generation)
	if row.Generation == "" || row.Generation != pc.Generation || string(devices.Devices[0]["generation"]) != `"`+row.Generation+`"` {
		t.Fatal("the device generation was missing or changed on registration")
	}
	if row.Workspace != reg.Facts.Workspace || row.Shell != reg.Facts.Shell || !slices.Equal(row.AllowedRoots, reg.Facts.AllowedRoots) {
		t.Fatal("device list omitted the Agent's reported host facts")
	}
	if listResponse.Header().Get("Cache-Control") != "no-store" || listResponse.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("device API security headers are incomplete: %v", listResponse.Header())
	}
	patched := decodeJSON[struct {
		Device struct {
			Description string
			MCPVisible  bool
		}
		NoticeCode string
	}](t, f.json(http.MethodPatch, "/api/devices/pc", map[string]any{"description": "Updated description", "mcpVisible": false}, match), http.StatusOK)
	if patched.Device.Description != "Updated description" || patched.Device.MCPVisible || patched.NoticeCode != "device_updated" {
		t.Fatalf("combined patch returned %+v", patched)
	}
	rotationPath := "/api/devices/pc/rotate-token"
	p := decodeDeviceProblem(t, f.json(http.MethodPost, rotationPath, struct{}{}), http.StatusForbidden)
	if p.Code != "reauth_required" || p.Reauth == nil || p.Reauth.Mode != "proxy_header" {
		t.Fatalf("rotation returned an invalid Reauth challenge: %+v", p)
	}
	rotated := decodeJSON[issuedDeviceCredential](t, f.json(http.MethodPost, rotationPath, struct{}{}, match, confirmReauth), http.StatusOK)
	newToken := decodeJSON[secretResponse](t, f.json(http.MethodPost, claimDevicePath(rotated.SecretKey), struct{}{}), http.StatusOK).Token
	if len(newToken) < 32 || newToken == token {
		t.Fatal("rotation omitted a fresh credential")
	}
	enabledPath := "/api/devices/pc/enabled"
	requireStatus(t, f.json(http.MethodPut, enabledPath, map[string]bool{"enabled": false}, match), http.StatusOK)
	pc, err := f.db.Device(t.Context(), "pc")
	if err != nil || pc.Enabled || !pc.MCPHidden || pc.Description != "Updated description" {
		t.Fatalf("patch/disable did not persist: %+v (%v)", pc, err)
	}
	disabled := decodeJSON[deviceResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	if len(disabled.Devices) != 1 || disabled.Devices[0].Enabled || disabled.Devices[0].Online || disabled.Devices[0].OfflineSince == nil {
		t.Fatalf("device state did not distinguish disabling from disconnection: %+v", disabled.Devices)
	}
	requireStatus(t, f.json(http.MethodPut, enabledPath, map[string]bool{"enabled": true}, match), http.StatusOK)
	requireStatus(t, f.json(http.MethodDelete, "/api/devices/pc", nil, match, confirmReauth), http.StatusOK)
	if _, err := f.db.Device(t.Context(), "pc"); err == nil {
		t.Fatal("deleted device is still registered")
	}
	logs := f.logs.String()
	if !strings.Contains(logs, `"event":"audit"`) || !strings.Contains(logs, `"user_id":"`+f.aliceID+`"`) ||
		!strings.Contains(logs, `"outcome":"ok"`) || strings.Contains(logs, token) ||
		strings.Contains(logs, newToken) || strings.Contains(logs, "must be escaped") {
		t.Fatalf("audit identity missing or request secrets were logged: %s", logs)
	}
}

func TestRecreatedDeviceRejectsOldActions(t *testing.T) {
	f := newFixture(t)
	const path = "/api/devices/pc"
	reg := testDeviceRegistration("pc", "/home/pc", "/bin/sh")
	f.create(t, "pc", "Original")
	old := recordDeviceReport(t, f, reg)
	stale := matchDevice(old.Generation)
	oldPolicy := policyInput(t, f, "pc", "read_file", "")
	session := decodeJSON[scopedSession](t, f.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	sameAccount := expectScope(session.AuthScope)
	assertConsoleProblem(t, f.json(http.MethodDelete, path, nil, stale, sameAccount), http.StatusForbidden, "reauth_required")
	assertConsoleProblem(t, f.json(http.MethodDelete, path, nil, stale, sameAccount, asBob, confirmReauth), http.StatusConflict, "auth_scope_changed")
	requireStatus(t, f.json(http.MethodDelete, path, nil, stale, confirmReauth), http.StatusOK)
	f.create(t, "pc", "Replacement")
	current := recordDeviceReport(t, f, reg)
	testutil.Require(t, current.Generation != "" && current.Generation != old.Generation, "device generation was reused")
	assertConsoleProblem(t, f.json(http.MethodDelete, path, nil, stale, sameAccount, confirmReauth), http.StatusPreconditionFailed, "device_changed")
	testutil.NoError(t, f.db.SetToolPoliciesOwned(t.Context(), "pc", map[string]string{"read_file": "deny"}, f.aliceID))
	requireStatus(t, f.json(http.MethodPut, "/api/policies/pc", oldPolicy, stale, confirmReauth), http.StatusPreconditionFailed)
	base := map[string]any{"expectedVersion": 0, "stateRevision": 1, "version": 1}
	draft := publishBody(0, edit(nil, nil), map[string]any{"stateRevision": 1})
	for _, tc := range []struct {
		method, suffix string
		input          any
	}{
		{http.MethodPatch, "", map[string]string{"description": "old"}},
		{http.MethodPut, "/enabled", map[string]bool{"enabled": false}},
		{http.MethodPost, "/rotate-token", struct{}{}},
		{http.MethodPut, "/update-target", map[string]any{"version": nil}},
		{http.MethodPut, "/config", draft},
		{http.MethodPost, "/config/check", draft},
		{http.MethodPost, "/config/adopt", map[string]int{"expectedVersion": 0, "stateRevision": 1}},
		{http.MethodPost, "/config/rollback", base},
		{http.MethodPost, "/config/strip-unsupported", base},
	} {
		resp := f.json(tc.method, path+tc.suffix, tc.input, stale, confirmReauth)
		if p := decodeDeviceProblem(t, resp, http.StatusPreconditionFailed); p.Code != "device_changed" {
			t.Errorf("%s %s returned %q", tc.method, tc.suffix, p.Code)
		}
	}
	for _, header := range []string{"", "*", `W/"` + current.Generation + `"`, current.Generation} {
		requireStatus(t, f.json(http.MethodDelete, path, nil, confirmReauth, func(r *http.Request) {
			if header != "" {
				r.Header.Set("If-Match", header)
			}
		}), http.StatusPreconditionFailed)
	}
	row, err := f.db.Device(t.Context(), "pc")
	if err != nil || row.TokenHash != current.TokenHash || !row.Enabled || row.Description != "Replacement" {
		t.Fatalf("stale request changed the replacement: %v", err)
	}
	if policies, err := f.db.ToolPoliciesOwned(t.Context(), f.aliceID); err != nil || len(policies) != 1 || policies[0].Mode != "deny" {
		t.Fatalf("stale deletion removed the new policy: %+v %v", policies, err)
	}
	match := matchDevice(current.Generation)
	requireStatus(t, f.json(http.MethodPut, path+"/config", draft, match, confirmReauth), http.StatusOK)
	requireStatus(t, f.json(http.MethodDelete, path, nil, match, confirmReauth), http.StatusOK)
}

func TestDeviceCreateValidationAndNotices(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "existing description")
	for _, tc := range []struct {
		id, code string
		status   int
	}{
		{"pc", "device_id_unavailable", http.StatusConflict},
		{"<invalid>", "device_id_invalid", http.StatusBadRequest},
	} {
		for _, user := range []string{"alice", "bob"} {
			w := f.json(http.MethodPost, "/api/devices", map[string]string{"id": tc.id, "description": "private-draft"}, func(r *http.Request) {
				r.Header.Set("Remote-User", user)
			})
			if p := decodeDeviceProblem(t, w, tc.status); p.Code != tc.code || strings.Contains(w.Body.String(), "private-draft") {
				t.Fatalf("unexpected problem for %q: %+v", tc.id, p)
			}
		}
	}
	for _, data := range []any{
		struct{}{},
		map[string]any{"description": nil},
		map[string]any{"mcpVisible": "false"},
		map[string]any{"description": "should not persist", "mcpVisible": 0},
	} {
		decodeDeviceProblem(t, f.json(http.MethodPatch, "/api/devices/pc", data), http.StatusBadRequest)
	}
	if d, err := f.db.Device(t.Context(), "pc"); err != nil || d.Description != "existing description" || d.MCPHidden {
		t.Fatalf("invalid PATCH changed device: %+v (%v)", d, err)
	}
}

func TestSessionReturnsEmptyDeviceListAfterDeletion(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Primary host")
	list := decodeJSON[deviceResponse](t, f.request(http.MethodGet, "/api/devices", nil), http.StatusOK)
	requireStatus(t, f.json(http.MethodDelete, "/api/devices/pc", nil, matchDevice(list.Devices[0].Generation), confirmReauth), http.StatusOK)
	session := decodeJSON[struct {
		Devices []struct{ ID string }
	}](t, f.request(http.MethodGet, "/api/session", nil), http.StatusOK)
	if session.Devices == nil || len(session.Devices) != 0 {
		t.Fatalf("session did not return an empty device list: %#v", session.Devices)
	}
}

func (f *fixture) connectDevice(t *testing.T, ctx context.Context, server *httptest.Server, token string, reg proto.Register, subprotocols ...string) *websocket.Conn {
	t.Helper()
	headers := http.Header{"X-Device-Id": {reg.DeviceID}, "Authorization": {"Bearer " + token}}
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http")+proto.ConnectPath,
		&websocket.DialOptions{HTTPHeader: headers, Subprotocols: subprotocols})
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = conn.CloseNow() })
	writeConsoleDeviceFrame(t, ctx, conn, proto.KindRegister, "", reg)
	_, payload := readConsoleDeviceFrame(t, ctx, conn)
	ack, ok := payload.(*proto.RegisterAck)
	testutil.Requiref(t, ok && ack.ConnID != 0 && ack.Error == nil, "registration acknowledgement: %+v", payload)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if live := f.manager.LiveSnapshot()[reg.DeviceID]; live.Online && live.Epoch == ack.ConnID {
			return conn
		}
		select {
		case <-ctx.Done():
			t.Fatalf("connection %d was not published: %v", ack.ConnID, ctx.Err())
		case <-ticker.C:
		}
	}
}

func writeConsoleDeviceFrame(t *testing.T, ctx context.Context, conn *websocket.Conn, kind proto.Kind, id string, payload any) {
	t.Helper()
	frame, err := proto.Encode(kind, id, payload)
	testutil.NoError(t, err)
	testutil.NoError(t, conn.Write(ctx, websocket.MessageText, frame))
}

func readConsoleDeviceFrame(t *testing.T, ctx context.Context, conn *websocket.Conn) (proto.Envelope, any) {
	t.Helper()
	_, frame, err := conn.Read(ctx)
	testutil.NoError(t, err)
	env, payload, err := proto.Decode(frame, proto.SideHub)
	testutil.NoError(t, err)
	return env, payload
}

func TestDeviceInventoryUsesBoundLiveState(t *testing.T) {
	f := newFixture(t)
	token, _ := f.create(t, "pc", "Live host")
	server := httptest.NewServer(f.manager.Handler())
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reg := testDeviceRegistration("pc", "/workspace", "/bin/sh")
	reg.Facts.DisabledTools = []string{"run_command"}
	reg.Facts.AskTools = []string{"read_file"}
	conn := f.connectDevice(t, ctx, server, token, reg)
	type row struct {
		ID, Generation, Platform  string
		Enabled, Online           bool
		ConnectedAt, OfflineSince *time.Time
		HostEnv                   struct{ Hostname, OSUser, InstanceID string }
		InstanceConflict          *struct {
			PreviousInstanceID, PreviousHostname string
			ReplacedAt                           time.Time
		}
	}
	read := func() row {
		t.Helper()
		w := f.request(http.MethodGet, "/api/devices", nil)
		data := decodeJSON[struct{ Devices []row }](t, w, http.StatusOK)
		if len(data.Devices) != 1 || data.Devices[0].ID != "pc" || strings.Contains(w.Body.String(), "runtimeSupported") {
			t.Fatalf("unexpected device DTO: %s", w.Body.String())
		}
		return data.Devices[0]
	}
	online := read()
	if !online.Enabled || !online.Online || online.ConnectedAt == nil || online.Platform != "linux" || online.OfflineSince != nil ||
		online.HostEnv.Hostname != reg.HostEnv.Hostname || online.HostEnv.OSUser != reg.HostEnv.OSUser || online.HostEnv.InstanceID != reg.HostEnv.InstanceID {
		t.Fatalf("live state or host environment missing: %+v", online)
	}
	requireStatus(t, f.json(http.MethodPatch, "/api/devices/pc", map[string]bool{"mcpVisible": false}, matchDevice(online.Generation)), http.StatusOK)
	infos, err := f.manager.Catalog().ListOwnedRecords(ctx, f.aliceID)
	if err != nil || len(infos) != 1 || !infos[0].Info.MCPHidden || !read().Online {
		t.Fatalf("changing MCP visibility affected connectivity: %+v (%v)", infos, err)
	}
	replacement := reg
	replacement.HostEnv.InstanceID = "11223344-5566-4788-99aa-bbccddeeff11"
	conn = f.connectDevice(t, ctx, server, token, replacement)
	conflict := read().InstanceConflict
	if conflict == nil || conflict.PreviousInstanceID != reg.HostEnv.InstanceID || conflict.PreviousHostname != reg.HostEnv.Hostname || conflict.ReplacedAt.IsZero() {
		t.Fatalf("instance conflict was lost: %+v", conflict)
	}

	// Register state is still online while its old credential is retired in storage.
	if _, err := f.db.RotateDeviceToken(ctx, "pc"); err != nil {
		t.Fatal(err)
	}
	stored, err := f.db.Device(ctx, "pc")
	if err != nil || stored.LastSeenAt == nil || !f.manager.LiveSnapshot()["pc"].Online {
		t.Fatalf("could not prepare stale connection: %+v (%v)", stored, err)
	}
	stale := read()
	if stale.Online || stale.ConnectedAt != nil || stale.OfflineSince == nil || !stale.OfflineSince.Equal(*stored.LastSeenAt) || stale.InstanceConflict != nil {
		t.Fatalf("stale connection escaped the credential fence: %+v", stale)
	}
	testutil.NoError(t, conn.CloseNow())
	for f.manager.LiveSnapshot()["pc"].OfflineSince == nil {
		select {
		case <-ctx.Done():
			t.Fatal("agent disconnection did not become available")
		case <-time.After(time.Millisecond):
		}
	}
	offline := read()
	if offline.Online || offline.ConnectedAt != nil || offline.OfflineSince == nil || !offline.OfflineSince.Equal(*f.manager.LiveSnapshot()["pc"].OfflineSince) {
		t.Fatalf("disconnection time was not retained: %+v", offline)
	}
}

func TestConsoleRuntimeJSONAndWireError(t *testing.T) {
	f := newFixture(t, func(cfg *console.Config) {
		cfg.Redaction = config.RedactionConfig{ExtraPatterns: []string{"PRIVATE_AGENT_DETAIL"}}
	})
	token, _ := f.create(t, "pc", "")
	server := httptest.NewServer(f.manager.Handler())
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reg := testDeviceRegistration("pc", "/workspace", "/bin/sh")
	reg.Runtime.RuntimeState = proto.RuntimeState{LogOutput: "file", LogDirectory: "/logs", LogFile: "/logs/current.log"}
	reg.IsolatedPaths = append(reg.IsolatedPaths, "/logs")
	conn := f.connectDevice(t, ctx, server, token, reg, proto.RuntimeStatusSubprotocol)
	type runtimeBody struct {
		Revision, DefaultLogDirectory string
		LogFallback                   bool
		State                         struct {
			Debug     bool
			LogOutput string
			LogFile   string
		}
	}
	path := "/api/devices/pc/runtime"
	initial := decodeJSON[runtimeBody](t, f.request(http.MethodGet, path, nil), http.StatusOK)
	if initial.Revision == "" || initial.DefaultLogDirectory != reg.Runtime.DefaultLogDirectory || initial.LogFallback ||
		initial.State.LogOutput != "file" || initial.State.LogFile != reg.Runtime.LogFile {
		t.Fatalf("runtime boot lost in projection: %+v", initial)
	}
	writeConsoleDeviceFrame(t, ctx, conn, proto.KindLogFallback, "", nil)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for !initial.LogFallback {
		select {
		case <-ctx.Done():
			t.Fatal("runtime GET did not expose the fallback")
		case <-ticker.C:
			initial = decodeJSON[runtimeBody](t, f.request(http.MethodGet, path, nil), http.StatusOK)
		}
	}
	testutil.Requiref(t, initial.State.LogOutput == "stdout" && initial.State.LogFile == "", "runtime GET reported a stale log path: %+v", initial)
	decodeDeviceProblem(t, f.json(http.MethodPut, path, map[string]any{"revision": initial.Revision, "reset": true, "debug": false}), http.StatusBadRequest)
	out := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		out <- f.json(http.MethodPut, path, map[string]any{"revision": initial.Revision, "debug": true})
	}()
	env, body := readConsoleDeviceFrame(t, ctx, conn)
	set, ok := body.(*proto.RuntimeSet)
	testutil.Requiref(t, ok && set.Debug && set.LogOutput == "stdout", "runtime settings did not preserve omitted fields: %+v", body)
	writeConsoleDeviceFrame(t, ctx, conn, proto.KindRuntimeAck, env.ID, proto.RuntimeAck{
		State: &proto.RuntimeState{Debug: true, LogOutput: "stdout"}, IsolatedPaths: reg.IsolatedPaths,
	})
	updated := decodeJSON[runtimeBody](t, <-out, http.StatusOK)
	if updated.Revision == initial.Revision || updated.LogFallback || !updated.State.Debug || updated.State.LogOutput != "stdout" {
		t.Fatalf("acknowledged runtime settings differ: %+v", updated)
	}
	stale := decodeDeviceProblem(t, f.json(http.MethodPut, path, map[string]any{"revision": initial.Revision, "reset": true}), http.StatusConflict)
	testutil.Requiref(t, stale.Code == "agent_runtime_conflict", "stale runtime write returned %+v", stale)
	go func() {
		out <- f.json(http.MethodPut, path, map[string]any{"revision": updated.Revision, "reset": true})
	}()
	env, body = readConsoleDeviceFrame(t, ctx, conn)
	if reset, ok := body.(*proto.RuntimeSet); !ok || !reset.Reset {
		t.Fatalf("runtime reset was not sent: %+v", body)
	}
	writeConsoleDeviceFrame(t, ctx, conn, proto.KindRuntimeAck, env.ID, proto.RuntimeAck{
		Error: &proto.WireError{Code: "log_destination", Message: "cannot open PRIVATE_AGENT_DETAIL"},
	})
	rejected := decodeDeviceProblem(t, <-out, http.StatusBadRequest)
	if rejected.Code != "agent_runtime_log_destination" || !strings.Contains(rejected.Detail, "cannot open") || strings.Contains(rejected.Detail, "PRIVATE_AGENT_DETAIL") {
		t.Fatalf("runtime rejection did not provide redacted detail: %+v", rejected)
	}
}
