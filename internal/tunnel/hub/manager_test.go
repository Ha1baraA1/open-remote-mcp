package hub

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestRoutingRequiresExplicitDeviceWhenMultipleEnabled(t *testing.T) {
	cp := testControlPlane(t, "pc", "nas")
	for _, tc := range []struct{ target, status string }{{"", "device_required"}, {"missing", "unknown_device"}, {"pc", "offline"}} {
		got := cp.call(t.Context(), tc.target, "read_file", json.RawMessage(`{"path":"marker.txt"}`))
		value := jsonValue(t, got)
		candidates, ok := value["candidates"].([]any)
		if !got.IsError || value["status"] != tc.status || !ok || len(candidates) != 2 {
			t.Fatalf("target %q returned %#v", tc.target, value)
		}
		testutil.Requiref(t, tc.target == "" || value["device"] == tc.target, "missing target in %#v", value)
		for _, candidate := range candidates {
			testutil.Requiref(t, len(candidate.(map[string]any)) == 2, "candidate leaks unrelated facts: %#v", candidate)
		}
	}
	one := testControlPlane(t, "pc")
	got := jsonValue(t, one.call(t.Context(), "", "read_file", nil))
	testutil.Requiref(t, got["device"] == "pc" && got["status"] == "offline", "single device auto-route: %#v", got)
}

func TestCallRoutingFailuresRespectAllowedDevices(t *testing.T) {
	cp := testControlPlane(t, "pc", "nas")
	cases := []struct {
		name       string
		target     string
		allowed    []string
		status     string
		device     string
		candidates []string
	}{
		{name: "unrestricted nil", target: "pc", status: "offline", device: "pc", candidates: []string{"nas", "pc"}},
		{name: "unrestricted empty", target: "pc", allowed: []string{}, status: "offline", device: "pc", candidates: []string{"nas", "pc"}},
		{name: "offline authorized", target: "pc", allowed: []string{"pc"}, status: "offline", device: "pc", candidates: []string{"pc"}},
		{name: "missing authorized", target: "missing", allowed: []string{"missing"}, status: "unknown_device", device: "missing", candidates: []string{}},
		{name: "implicit authorized", allowed: []string{"pc"}, status: "offline", device: "pc", candidates: []string{"pc"}},
		{name: "implicit missing", allowed: []string{"missing"}, status: "device_required", candidates: []string{}},
		{name: "explicit unauthorized", target: "nas", allowed: []string{"pc"}, status: "denied"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info := cp.identity
			if len(tc.allowed) == 0 {
				info.DeviceScope = device.AllDevicesScope()
			} else {
				info.DeviceScope = device.SelectedDevicesScope(tc.allowed...)
			}
			result := cp.call(device.WithCallInfo(t.Context(), info), tc.target, "read_file", nil)
			value := jsonValue(t, result)
			testutil.Requiref(t, result.IsError && value["status"] == tc.status, "unexpected result: %#v", value)
			if tc.device != "" && value["device"] != tc.device || tc.device == "" && value["device"] != nil {
				t.Fatalf("unexpected device: %#v", value)
			}
			if tc.candidates == nil {
				if _, ok := value["candidates"]; ok {
					t.Fatalf("unexpected candidates: %#v", value)
				}
				return
			}
			candidates, ok := value["candidates"].([]any)
			testutil.Requiref(t, ok && len(candidates) == len(tc.candidates), "unexpected candidates: %#v", value)
			for i, want := range tc.candidates {
				if candidate, ok := candidates[i].(map[string]any); !ok || candidate["id"] != want {
					t.Fatalf("unexpected candidate: %#v", candidates[i])
				}
			}
		})
	}
}

func TestRegistrationRejectionLogsStageWithoutSecrets(t *testing.T) {
	const untrusted = "private-registration-payload"
	cases := []struct {
		name   string
		change func(map[string]any)
		raw    string
	}{
		{name: "missing config", change: func(m map[string]any) { delete(m, "config") }},
		{name: "invalid config", change: func(m map[string]any) { m["config"] = map[string]string{"secret": untrusted} }},
		{name: "invalid runtime", change: func(m map[string]any) { m["runtime"] = map[string]string{"log_output": untrusted} }},
		{name: "mismatched device", change: func(m map[string]any) { m["device_id"] = untrusted }},
		{name: "malformed registration", raw: `{"type":"register","payload":{"device_id":"` + untrusted + `",`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs syncBuffer
			cp := testControlPlaneWithOptions(t, Options{Logger: slog.New(slog.NewJSONHandler(&logs, nil))}, "pc")
			srv := cp.serve()
			conn := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
			if tc.raw != "" {
				writeRawTestFrame(t, conn, []byte(tc.raw))
			} else {
				writeRawTestFrame(t, conn, registrationWith(t, testRegistration("pc"), tc.change))
			}
			assertRegistrationRejected(t, conn)
			testutil.Require(t, !cp.registry.Live("pc").Online, "invalid registration went online")

			audit := readConnectAudit(t, &logs, "rejected")
			if strings.Contains(logs.String(), cp.tokens["pc"]) || strings.Contains(logs.String(), untrusted) {
				t.Fatal("registration audit leaked credentials or untrusted data")
			}
			if audit["level"] != "WARN" || audit["device_id"] != "pc" ||
				audit["owner_user_id"] != cp.identity.OwnerUserID || audit["stage"] == "" || audit["stage"] == nil {
				t.Fatalf("registration rejection audit: %#v", audit)
			}
		})
	}
}

func TestRegistrationLoggingPreservesAuthenticationRejection(t *testing.T) {
	const badToken = "unapproved-secret-token"
	var logs syncBuffer
	cp := testControlPlaneWithOptions(t, Options{Logger: slog.New(slog.NewJSONHandler(&logs, nil))}, "pc")
	assertRejectedToken(t, cp.serve(), "pc", badToken)
	record := readConnectAudit(t, &logs, "unauthorized")
	if strings.Contains(logs.String(), badToken) || record["device_id"] != nil || record["owner_user_id"] != nil {
		t.Fatal("authentication audit exposed an unverified identity or credential")
	}
}

func readConnectAudit(t *testing.T, logs *syncBuffer, outcome string) map[string]any {
	t.Helper()
	var found map[string]any
	await(t, func() bool {
		for _, line := range strings.Split(logs.String(), "\n") {
			var record map[string]any
			if json.Unmarshal([]byte(line), &record) == nil && record["event"] == "audit" &&
				record["audit_type"] == "agent.connect" && record["outcome"] == outcome {
				found = record
				return true
			}
		}
		return false
	})
	return found
}

func registrationWith(t *testing.T, reg proto.Register, change func(map[string]any)) []byte {
	t.Helper()
	data, err := json.Marshal(reg)
	testutil.NoError(t, err)
	var fields map[string]any
	testutil.NoError(t, json.Unmarshal(data, &fields))
	change(fields)
	payload, err := json.Marshal(fields)
	testutil.NoError(t, err)
	frame, err := json.Marshal(proto.Envelope{Type: proto.KindRegister, Payload: payload})
	testutil.NoError(t, err)
	return frame
}

func assertRegistrationRejected(t *testing.T, c *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	env, payload, err := readHubFrame(ctx, c)
	testutil.Require(t, ctx.Err() == nil, "invalid registration did not promptly close")
	if err == nil {
		ack, ok := payload.(*proto.RegisterAck)
		if env.Type != proto.KindRegisterAck || !ok || ack.Error == nil {
			t.Fatalf("invalid registration was accepted: %s, %+v", env.Type, payload)
		}
	}
}

func getTestDevice(t *testing.T, cp *hubFixture, id string) device.Info {
	t.Helper()
	got, found, err := cp.catalog.GetDevice(t.Context(), cp.identity.OwnerUserID, id)
	testutil.Requiref(t, err == nil && found, "get owned device %q: found=%v err=%v", id, found, err)
	return got.Info
}

func TestRegistrationReplacementCancellationAndDeviceResult(t *testing.T) {
	cp := testControlPlane(t, "pc")
	first := cp.connect(t, "pc")
	initial := cp.registry.Live("pc")
	second := cp.connect(t, "pc")
	current := cp.registry.Live("pc")
	if current.Epoch <= initial.Epoch || current.ConnectedAt == nil || current.InstanceConflict != nil {
		t.Fatalf("same-instance reconnect is not a normal new generation: %+v", current)
	}
	assertTunnelClose(t, first, websocket.StatusPolicyViolation, "replaced")

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	results := cp.callAsync(ctx, "", "read_file", json.RawMessage(`{"path":"x"}`))
	call, _ := readTestFrame(t, second)
	if call.Type != proto.KindToolCall {
		t.Fatalf("replacement connection received %s", call.Type)
	}
	answer := device.Result{Value: map[string]any{"content": "hello", "device": "forged"}}
	writeTestFrame(t, second, proto.KindToolResult, call.ID, proto.ToolResult{Result: answer})
	got := jsonValue(t, <-results)
	testutil.Requiref(t, got["device"] == "pc" && got["content"] == "hello", "unexpected result: %#v", got)
	info := getTestDevice(t, cp, "pc")
	if !info.Online || info.Workspace != "/home/pc" || info.Shell != "/bin/sh" || info.Arch != "amd64" || info.Variant != "" || info.HasContext || info.OfflineSince != nil {
		t.Fatalf("registration facts: %+v", info)
	}
	encoded, err := json.Marshal(info)
	testutil.NoError(t, err)
	for _, legacy := range []string{"device_id", "last_seen", "os", "policy", "offline_since", "hostname", "os_user", "instance_id", "deny_paths", "isolated_paths", "readonly_paths", "variant"} {
		testutil.Requiref(t, !strings.Contains(string(encoded), `"`+legacy+`"`), "unexpected field %q in %s", legacy, encoded)
	}
	callCtx, cancelCall := context.WithCancel(ctx)
	defer cancelCall()
	results = cp.callAsync(callCtx, "pc", "run_command", nil)
	call, _ = readTestFrame(t, second)
	if call.Type != proto.KindToolCall {
		t.Fatalf("cancellable call: %s", call.Type)
	}
	cancelCall()
	cancellation, _ := readTestFrame(t, second)
	testutil.Requiref(t, cancellation.Type == proto.KindToolCancel && cancellation.ID == call.ID, "cancellation: %+v", cancellation)
	if got = jsonValue(t, <-results); got["device"] != "pc" {
		t.Fatalf("cancelled result lacks device: %#v", got)
	}
	_ = second.CloseNow()
	await(t, func() bool {
		live := cp.registry.Live("pc")
		return !live.Online && live.OfflineSince != nil
	})
	live := cp.registry.Live("pc")
	offline := getTestDevice(t, cp, "pc")
	if offline.Online || offline.OfflineSince == nil || !offline.OfflineSince.Equal(*live.OfflineSince) {
		t.Fatalf("offline device did not retain the Registry disconnect time: %+v", offline)
	}
}

func TestDynamicDeviceLifecycleAndCredentialBinding(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	db := cp.db
	ctx := t.Context()
	owner := cp.identity.OwnerUserID
	first := cp.connect(t, "pc")
	ref := cp.ref(t, "pc")
	if _, err := cp.catalog.UpdateDeviceForActor(ctx, ref, new("renamed purpose"), nil, cp.actor); err != nil ||
		getTestDevice(t, cp, "pc").Description != "renamed purpose" {
		t.Fatalf("description did not update live: %v", err)
	}
	newToken, err := cp.catalog.RotateTokenForActor(ctx, ref, cp.actor)
	testutil.Requiref(t, err == nil && newToken != "" && newToken != cp.tokens["pc"], "rotate token: %v", err)
	assertTunnelClose(t, first, websocket.StatusPolicyViolation, "device_revoked")
	assertRejectedToken(t, srv, "pc", cp.tokens["pc"])
	second := connectTestAgent(t, cp, srv.URL, "pc", newToken)
	if _, err := cp.catalog.SetEnabledForActor(ctx, ref, false, cp.actor); err != nil {
		t.Fatal(err)
	}
	assertTunnelClose(t, second, websocket.StatusPolicyViolation, "device_revoked")
	assertRejectedToken(t, srv, "pc", newToken)
	if list, err := cp.catalog.ListOwnedRecords(ctx, owner); err != nil || len(list) != 0 {
		t.Fatalf("disabled device remained in enabled candidate set: %v (%v)", list, err)
	}
	if _, err := cp.catalog.SetEnabledForActor(ctx, ref, true, cp.actor); err != nil {
		t.Fatal(err)
	}
	third := connectTestAgent(t, cp, srv.URL, "pc", newToken)
	testutil.NoError(t, db.SetToolPoliciesOwned(ctx, "pc", map[string]string{"run_command": "deny"}, owner))
	testutil.NoError(t, cp.catalog.DeleteDeviceForActor(ctx, ref, cp.actor, nil))
	assertTunnelClose(t, third, websocket.StatusPolicyViolation, "device_revoked")
	assertRejectedToken(t, srv, "pc", newToken)
	if policies, err := db.ToolPoliciesOwned(ctx, owner); err != nil || len(policies) != 0 {
		t.Fatalf("device policy overrides survived deletion: %+v (%v)", policies, err)
	}
	if token, err := cp.catalog.CreateDeviceForActor(ctx, "nas", "new runtime host", cp.actor); err != nil || token == "" {
		t.Fatalf("runtime create failed: %v", err)
	}
	if live := cp.registry.Live("nas"); live.Online || live.OfflineSince != nil {
		t.Fatalf("never-connected device has stale connection history: %+v", live)
	}
}

func TestDelayedHandshakeCannotInstallRevokedToken(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	trusted := testRegistration("pc")
	trusted.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: "/trusted", Shell: "/bin/sh", AllowedRoots: []string{"/trusted/data"}}
	cp.register(t, trusted)
	delayed := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
	newToken, err := cp.catalog.RotateTokenForActor(t.Context(), cp.ref(t, "pc"), cp.actor)
	testutil.NoError(t, err)
	stale := testRegistration("pc")
	stale.Facts.Workspace = "/stale-facts"
	frame, err := proto.Encode(proto.KindRegister, "", stale)
	testutil.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := delayed.Write(ctx, websocket.MessageText, frame); err == nil {
		assertRegistrationRejected(t, delayed)
	} else if ctx.Err() != nil {
		t.Fatalf("delayed connection did not close promptly: %v", err)
	}
	row, err := cp.db.Device(t.Context(), "pc")
	if err != nil || row.Workspace != "/trusted" || len(row.AllowedRoots) != 1 || row.AllowedRoots[0] != "/trusted/data" {
		t.Fatalf("revoked handshake overwrote host facts: %+v (%v)", row, err)
	}
	_ = connectTestAgent(t, cp, srv.URL, "pc", newToken)
}

func TestStoreFailureRejectsNewAuthenticationAndOwnerListing(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	_ = cp.connect(t, "pc")
	normal := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
	mismatch := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
	testutil.NoError(t, cp.db.Close())
	if list, err := cp.catalog.ListOwnedRecords(t.Context(), cp.identity.OwnerUserID); err == nil || len(list) != 0 {
		t.Fatalf("database failure returned owner list: %+v (%v)", list, err)
	}
	assertRejectedHandshake(t, srv, "pc", cp.tokens["pc"], http.StatusServiceUnavailable)
	reg := testRegistration("pc")
	writeTestFrame(t, normal, proto.KindRegister, "", reg)
	assertTunnelClose(t, normal, websocket.StatusGoingAway, "registration_unavailable")
	writeRawTestFrame(t, mismatch, registrationWith(t, reg, func(fields map[string]any) { fields["proto"] = proto.Version + 1 }))
	assertTunnelClose(t, mismatch, websocket.StatusGoingAway, "registration_unavailable")
}

func TestMismatchedRegistrationRechecksCredentials(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	conn := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
	if _, err := cp.db.RotateDeviceToken(t.Context(), "pc"); err != nil {
		t.Fatal(err)
	}
	reg := testRegistration("pc")
	writeRawTestFrame(t, conn, registrationWith(t, reg, func(fields map[string]any) { fields["proto"] = proto.Version + 1 }))
	assertTunnelClose(t, conn, websocket.StatusPolicyViolation, "device_revoked")
}

func assertTunnelClose(t *testing.T, c *websocket.Conn, status websocket.StatusCode, reason string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, _, err := c.Read(ctx)
	var closed websocket.CloseError
	if !errors.As(err, &closed) || closed.Code != status || closed.Reason != reason {
		t.Fatalf("tunnel close = %v, want status %v reason %q", err, status, reason)
	}
}

func TestAuthenticatedProtocolMismatchUsesFrozenHeadWithoutReplacingSession(t *testing.T) {
	cp := testControlPlane(t, "pc", "nas")
	srv := cp.serve()
	_ = cp.connect(t, "pc")
	original := cp.registry.Live("pc")
	assertRejectedToken(t, srv, "pc", "invalid-test-token")
	t.Run("legacy_registration", func(t *testing.T) {
		conn := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
		writeRawTestFrame(t, conn, []byte(`{"type":"register","device_id":"pc","workspace":"/legacy","shell":"/bin/sh","platform":"linux","cancel_ack":true,"agent":{"version":"v0.9.0","os":"linux","arch":"amd64","can_update":true}}`))
		assertTunnelClose(t, conn, websocket.StatusGoingAway, "protocol_error")
	})
	for _, id := range []string{"pc", "nas"} {
		t.Run(id, func(t *testing.T) {
			reg := testRegistration(id)
			reg.Proto = proto.Version + 1
			reg.Agent.Version, reg.Agent.CanUpdate = "v1.0.0", true
			conn := dialTestAgent(t, srv.URL, id, cp.tokens[id])
			writeRawTestFrame(t, conn, registrationWith(t, reg, func(fields map[string]any) {
				fields["facts"] = "a future protocol uses a different representation"
				fields["host_env"] = testHostEnv("mismatch-must-not-register")
				fields["future_only"] = true
			}))
			env, payload := readTestFrame(t, conn)
			ack, ok := payload.(*proto.RegisterAck)
			if env.Type != proto.KindRegisterAck || !ok || ack.Proto != proto.Version || ack.ConnID != 0 ||
				ack.Error == nil || ack.Error.Code != "proto_mismatch" {
				t.Fatalf("unexpected protocol mismatch acknowledgement: %+v", payload)
			}
			assertTunnelClose(t, conn, websocket.StatusPolicyViolation, "proto_mismatch")
		})
	}
	if live := cp.registry.Live("pc"); !live.Online || live.Epoch != original.Epoch || live.InstanceConflict != nil {
		t.Fatalf("mismatched handshake replaced a live session: %+v", live)
	}
	if live := cp.registry.Live("nas"); live.Online || live.OfflineSince != nil {
		t.Fatalf("mismatched handshake created connection history: %+v", live)
	}
	db := cp.db
	pc, pcErr := db.Device(t.Context(), "pc")
	nas, nasErr := db.Device(t.Context(), "nas")
	if pcErr != nil || nasErr != nil || pc.HostEnv == nil || *pc.HostEnv != testHostEnv("pc") || nas.HostEnv != nil {
		t.Fatalf("mismatched handshake changed registered host facts: %v / %v (%v / %v)", pc.HostEnv, nas.HostEnv, pcErr, nasErr)
	}
}

func TestCrossInstanceReplacementReportsAndExpiresConflict(t *testing.T) {
	var logs syncBuffer
	var events atomic.Int32
	cp := testControlPlaneWithOptions(t, Options{
		Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
		OnDeviceEvent: func(owner, id, kind string) {
			if owner != "" && id == "pc" && kind == "online" {
				events.Add(1)
			}
		},
	}, "pc")
	start := time.Now().UTC()
	var clock atomic.Int64
	clock.Store(start.UnixNano())
	cp.registry.now = func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	old := cp.connect(t, "pc")
	await(t, func() bool { return events.Load() >= 1 })
	testutil.Require(t, cp.registry.Live("pc").InstanceConflict == nil, "the first registration was reported as a conflict")
	previous := testHostEnv("pc")
	newAgent := testRegistration("pc")
	newAgent.HostEnv = testHostEnv("replacement")
	cp.register(t, newAgent)
	assertTunnelClose(t, old, websocket.StatusPolicyViolation, "instance_replaced")
	await(t, func() bool { return events.Load() >= 2 })
	await(t, func() bool { return strings.Contains(logs.String(), `"replaced_by_different_instance":true`) })
	conflict := cp.registry.Live("pc").InstanceConflict
	if conflict == nil || !conflict.ReplacedAt.Equal(start) || conflict.PreviousInstanceID != previous.InstanceID ||
		conflict.PreviousHostname != previous.Hostname {
		t.Fatalf("incorrect live instance conflict: %+v", conflict)
	}
	if strings.Contains(logs.String(), cp.tokens["pc"]) || strings.Contains(logs.String(), previous.Hostname) {
		t.Fatal("replacement audit leaked the Agent credential or hostname")
	}
	clock.Store(start.Add(15*time.Minute - time.Nanosecond).UnixNano())
	testutil.Require(t, cp.registry.Live("pc").InstanceConflict != nil, "instance conflict expired before 15 minutes")
	clock.Store(start.Add(15 * time.Minute).UnixNano())
	if live := cp.registry.Live("pc"); !live.Online || live.InstanceConflict != nil {
		t.Fatalf("cross-instance conflict survived its 15-minute TTL: %+v", live)
	}
}

func TestDeviceMutationsClearInstanceConflict(t *testing.T) {
	for _, action := range []string{"token rotation", "disable", "delete"} {
		t.Run(action, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			_ = cp.connect(t, "pc")
			next := testRegistration("pc")
			next.HostEnv = testHostEnv("replacement")
			cp.register(t, next)
			testutil.Require(t, cp.registry.Live("pc").InstanceConflict != nil, "expected a cross-instance conflict before device change")
			var err error
			ref := cp.ref(t, "pc")
			switch action {
			case "token rotation":
				_, err = cp.catalog.RotateTokenForActor(t.Context(), ref, cp.actor)
			case "disable":
				_, err = cp.catalog.SetEnabledForActor(t.Context(), ref, false, cp.actor)
			case "delete":
				err = cp.catalog.DeleteDeviceForActor(t.Context(), ref, cp.actor, nil)
			}
			testutil.NoError(t, err)
			if live := cp.registry.Live("pc"); live.Online || live.InstanceConflict != nil {
				t.Fatalf("device change kept stale routing or conflict data: %+v", live)
			}
		})
	}
}

func TestControlPlaneCloseStopsActiveAndPendingTunnels(t *testing.T) {
	cp := testControlPlane(t, "pc", "nas")
	srv := cp.serve()
	active := cp.connect(t, "pc")
	pending := dialTestAgent(t, srv.URL, "nas", cp.tokens["nas"])
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	testutil.NoError(t, cp.Close(ctx))
	assertTunnelClose(t, active, websocket.StatusGoingAway, "manager_closed")
	assertDisconnected(t, pending)
	if live := cp.registry.Live("pc"); live.Online {
		t.Fatalf("shutdown retained a routed connection: %+v", live)
	}
}
