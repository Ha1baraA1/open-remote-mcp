package hub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

type rootsTestExecutor struct{}

func (rootsTestExecutor) Execute(context.Context, device.ExecRequest) device.Result {
	return device.Result{Value: "ok"}
}

func TestAgentAllowedRootsWireField(t *testing.T) {
	for _, tc := range []struct {
		name  string
		roots []string
	}{
		{name: "omitted"},
		{name: "empty", roots: []string{}},
		{name: "present", roots: []string{"/srv/one", "/srv/二"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := make(chan []byte, 1)
			serverErr := make(chan error, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, err := websocket.Accept(w, r, nil)
				if err != nil {
					serverErr <- err
					return
				}
				defer conn.CloseNow()
				ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
				defer cancel()
				_, data, err := conn.Read(ctx)
				if err != nil {
					serverErr <- err
					return
				}
				env, _, err := proto.Decode(data, proto.SideAgent)
				if err != nil || env.Type != proto.KindRegister {
					serverErr <- errors.New("expected a valid typed register frame")
					return
				}
				ack, err := proto.Encode(proto.KindRegisterAck, "", proto.RegisterAck{Proto: proto.Version, ConnID: 1})
				if err == nil {
					err = conn.Write(ctx, websocket.MessageText, ack)
				}
				if err != nil {
					serverErr <- err
					return
				}
				payload <- env.Payload
				_, _, _ = conn.Read(ctx)
			}))
			t.Cleanup(srv.Close)
			facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/workspace", Shell: "/bin/sh", AllowedRoots: tc.roots}}
			startTestAgent(t, t.Context(), srv.URL, "pc", "token", facts, rootsTestExecutor{}, jobTestLogger(), testUpdateHooks("pc"))

			select {
			case data := <-payload:
				var reg struct {
					Facts map[string]json.RawMessage `json:"facts"`
				}
				testutil.NoError(t, json.Unmarshal(data, &reg))
				raw, present := reg.Facts["allowed_roots"]
				if present != (len(tc.roots) > 0) {
					t.Fatalf("facts.allowed_roots present=%v, want roots %v", present, tc.roots)
				}
				if present {
					var got []string
					if err := json.Unmarshal(raw, &got); err != nil || !slices.Equal(got, tc.roots) {
						t.Fatalf("wire roots = %v, want %v (%v)", got, tc.roots, err)
					}
				}
			case err := <-serverErr:
				t.Fatalf("read registration: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("agent did not register")
			}
		})
	}
}

func TestAgentRejectsInvalidRootsBeforeConnecting(t *testing.T) {
	tooMany := make([]string, device.MaxAllowedRoots+1)
	for i := range tooMany {
		tooMany[i] = "/valid"
	}
	for _, tc := range []struct {
		name  string
		roots []string
	}{
		{name: "relative", roots: []string{"relative"}},
		{name: "too many", roots: tooMany},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/workspace", Shell: "/bin/sh", AllowedRoots: tc.roots}}
			err := agent.Run(ctx, "ws://127.0.0.1"+connectPath, "pc", "token", facts, rootsTestExecutor{}, nil, testUpdateHooks("pc"))
			testutil.Requiref(t, err != nil && !errors.Is(err, context.DeadlineExceeded), "invalid roots were not rejected before connecting: %v", err)
		})
	}
}

func TestAgentAllowedRootsPersistAndReachDeviceInfo(t *testing.T) {
	for _, tc := range []struct {
		name  string
		roots []string
	}{
		{name: "default"},
		{name: "single subdirectory", roots: []string{"/workspace/subdir"}},
		{name: "multiple", roots: []string{"/workspace/subdir", "/srv/二"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			srv := cp.serve()
			facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/workspace", Shell: "/bin/sh", AllowedRoots: tc.roots}}
			startTestAgent(t, t.Context(), srv.URL, "pc", cp.tokens["pc"], facts, rootsTestExecutor{}, jobTestLogger(), testUpdateHooks("pc"))
			await(t, func() bool { return cp.registry.Live("pc").Online })
			info := getTestDevice(t, cp, "pc")
			row, err := cp.db.Device(t.Context(), "pc")
			if err != nil || !slices.Equal(row.AllowedRoots, tc.roots) || !slices.Equal(info.AllowedRoots, tc.roots) ||
				row.HostEnv == nil || *row.HostEnv != testHostEnv("pc") {
				t.Fatalf("registration roots/host environment: stored=%v listed=%v want=%v host=%v err=%v", row.AllowedRoots, info.AllowedRoots, tc.roots, row.HostEnv, err)
			}
			encoded, err := json.Marshal(info)
			if err != nil || strings.Contains(string(encoded), `"allowed_roots"`) != (len(tc.roots) > 0) {
				t.Fatalf("listed device has wrong optional field: %s (%v)", encoded, err)
			}
		})
	}
}

func TestRegistrationRejectsInvalidRootsAndPreservesPriorFacts(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	trusted := testRegistration("pc")
	trusted.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: "/trusted", Shell: "/bin/sh", AllowedRoots: []string{"/trusted/data"}}
	cp.register(t, trusted)
	initial := cp.registry.Live("pc")

	tooMany := make([]string, device.MaxAllowedRoots+1)
	for i := range tooMany {
		tooMany[i] = "/valid"
	}
	for _, tc := range []struct {
		name  string
		roots any
		id    string
	}{
		{name: "object", roots: map[string]any{}},
		{name: "string", roots: "/somewhere"},
		{name: "null entry", roots: []any{nil}},
		{name: "relative", roots: []string{"relative"}},
		{name: "too many", roots: tooMany},
		{name: "other identity", roots: []string{"/stale"}, id: "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
			writeRawTestFrame(t, c, registrationWith(t, testRegistration("pc"), func(m map[string]any) {
				if tc.id != "" {
					m["device_id"] = tc.id
				}
				facts := m["facts"].(map[string]any)
				facts["workspace"], facts["allowed_roots"] = "/untrusted", tc.roots
			}))
			assertRegistrationRejected(t, c)
			row, err := cp.db.Device(t.Context(), "pc")
			if err != nil || row.Workspace != "/trusted" || !slices.Equal(row.AllowedRoots, []string{"/trusted/data"}) {
				t.Fatalf("invalid registration changed host facts: %+v (%v)", row, err)
			}
			if live := cp.registry.Live("pc"); !live.Online || live.Epoch != initial.Epoch {
				t.Fatalf("invalid registration displaced the existing connection: %+v", live)
			}
		})
	}

	_ = cp.connect(t, "pc")
	info := getTestDevice(t, cp, "pc")
	row, err := cp.db.Device(t.Context(), "pc")
	if err != nil || len(info.AllowedRoots) != 0 || len(row.AllowedRoots) != 0 {
		t.Fatalf("registration retained old roots: info=%+v row=%+v err=%v", info, row, err)
	}
}

func TestRegistrationAcceptsMaximumRootsAndExplicitEmptyArray(t *testing.T) {
	cp := testControlPlane(t, "pc")
	srv := cp.serve()
	roots := make([]string, device.MaxAllowedRoots)
	for i := range roots {
		roots[i] = "/valid"
	}
	roots[0] = "/" + strings.Repeat("x", device.MaxHostPathLength-1)
	reg := testRegistration("pc")
	reg.Facts.AllowedRoots = roots
	cp.register(t, reg)
	if got := getTestDevice(t, cp, "pc").AllowedRoots; !slices.Equal(got, roots) {
		t.Fatalf("maximum roots were not propagated: got %d roots", len(got))
	}

	conn := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
	writeRawTestFrame(t, conn, registrationWith(t, testRegistration("pc"), func(m map[string]any) {
		m["facts"].(map[string]any)["allowed_roots"] = []string{}
	}))
	env, payload := readTestFrame(t, conn)
	ack, ok := payload.(*proto.RegisterAck)
	testutil.Requiref(t, env.Type == proto.KindRegisterAck && ok && ack.Error == nil, "empty roots were rejected: %+v", payload)
	awaitPublishedTestConnection(t, cp, "pc", ack.ConnID)
	if got := getTestDevice(t, cp, "pc").AllowedRoots; len(got) != 0 {
		t.Fatalf("empty roots did not clear prior facts: %v", got)
	}
}

func TestLargestAllowedRootsFitRegistrationBudget(t *testing.T) {
	root := "/" + strings.Repeat("<", device.MaxHostPathLength-1)
	roots := make([]string, device.MaxAllowedRoots)
	for i := range roots {
		roots[i] = root
	}
	reg := testRegistration("pc")
	reg.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: root, Shell: root, AllowedRoots: roots}
	spec, _ := proto.Spec(proto.KindRegister)
	encoded, err := proto.Encode(proto.KindRegister, "", reg)
	if err != nil || len(encoded) > spec.MaxSize || len(encoded) > proto.MaxHubMessage {
		t.Fatalf("maximum registration exceeds the receiver budget: bytes=%d limit=%d err=%v", len(encoded), spec.MaxSize, err)
	}
	reg.Facts.AllowedRoots = append(roots, root)
	if _, err := proto.Encode(proto.KindRegister, "", reg); err == nil {
		t.Fatal("registration accepts more than the maximum number of roots")
	}
}

func TestAgentPlatformAndToolPolicyFacts(t *testing.T) {
	for _, tc := range []struct {
		os, arch string
		facts    proto.HostFacts
		deny     []string
	}{
		{
			os: "windows", arch: "amd64",
			facts: proto.HostFacts{
				ResolvedPaths: proto.ResolvedPaths{Workspace: `C:\dev\项目`, Shell: `e:\data\dev\7\pwsh.exe`, AllowedRoots: []string{"C:/dev"}},
				DisabledTools: []string{"read_file", "session_start"},
				AskTools:      []string{"write_file"},
			},
			deny: append(device.PlatformDisabledTools("windows"), "read_file"),
		},
		{
			os: "darwin", arch: "arm64",
			facts: proto.HostFacts{
				ResolvedPaths: proto.ResolvedPaths{Workspace: "/Users/alice/dev", Shell: "/bin/zsh", AllowedRoots: []string{"/Users/alice"}},
				DisabledTools: []string{"session_start"},
				AskTools:      []string{"write_file"},
			},
			deny: []string{"session_start"},
		},
		{
			os: "android", arch: "arm64",
			facts: proto.HostFacts{
				ResolvedPaths: proto.ResolvedPaths{Workspace: "/data/data/com.termux/files/home", Shell: "/data/data/com.termux/files/usr/bin/bash"},
				DisabledTools: []string{"session_start"},
				AskTools:      []string{"write_file"},
			},
			deny: []string{"session_start"},
		},
	} {
		t.Run(tc.os, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			srv := cp.serve()
			managed := tunneltest.NewManaged(tc.facts.Workspace)
			hooks := testUpdateHooks("pc")
			hooks.Info.OS, hooks.Info.Arch = tc.os, tc.arch
			hooks.Config = &agent.AgentConfigHooks{Current: managed.Current, Apply: managed.Apply}
			stop := startTestAgent(t, t.Context(), srv.URL, "pc", cp.tokens["pc"], tc.facts, rootsTestExecutor{}, jobTestLogger(), hooks)

			await(t, func() bool { return cp.registry.Live("pc").Online })
			info := getTestDevice(t, cp, "pc")
			if info.Platform != tc.os || info.Workspace != tc.facts.Workspace || info.Shell != tc.facts.Shell ||
				!slices.Equal(info.AllowedRoots, tc.facts.AllowedRoots) || !slices.Equal(info.Deny, tc.deny) ||
				!slices.Equal(info.Ask, tc.facts.AskTools) {
				t.Fatalf("unexpected connected facts: %+v", info)
			}
			info.Deny[0], info.Ask[0] = "run_command", "run_command"
			row, err := cp.db.Device(t.Context(), "pc")
			if err != nil || row.Agent == nil || row.Agent.OS != tc.os || row.Agent.Variant != hooks.Info.Variant ||
				!slices.Equal(row.DisabledTools, tc.facts.DisabledTools) || !slices.Equal(row.AskTools, tc.facts.AskTools) {
				t.Fatalf("wrong stored platform or policy facts: agent=%v deny=%v ask=%v (%v)", row.Agent, row.DisabledTools, row.AskTools, err)
			}
			callCtx, cancelCall := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancelCall()
			denied := cp.call(callCtx, "pc", "session_start", nil)
			testutil.Requiref(t, denied.IsError && jsonValue(t, denied)["status"] == "denied", "unsupported tool dispatched: %+v", denied)
			command := cp.call(callCtx, "pc", "run_command", nil)
			testutil.Requiref(t, !command.IsError && jsonValue(t, command)["result"] == "ok", "enabled command not dispatched: %+v", command)

			stop()
			await(t, func() bool { return !cp.registry.Live("pc").Online })
			if offline := getTestDevice(t, cp, "pc"); offline.Platform != tc.os || offline.OfflineSince == nil {
				t.Fatalf("unexpected offline platform or connection history: %+v", offline)
			}
			_ = cp.connect(t, "pc")
			current := getTestDevice(t, cp, "pc")
			if !current.Online || current.Platform != "linux" || len(current.Deny) != 0 || len(current.Ask) != 0 {
				t.Fatalf("new registration retained earlier capability data: %+v", current)
			}
		})
	}
}

func TestRegistrationRejectsInvalidPlatformPathsAndTools(t *testing.T) {
	for _, tc := range []struct{ name, os, work, shell, root, tool string }{
		{name: "drive-relative", os: "windows", work: `C:dev`, shell: `C:\pwsh.exe`},
		{name: "UNC", os: "windows", work: `\\server\share`, shell: `C:\pwsh.exe`},
		{name: "wrong platform", os: "windows", work: "/dev", shell: "/bin/sh"},
		{name: "mixed OS paths", os: "windows", work: `C:\dev`, shell: "/bin/sh"},
		{name: "mixed OS roots", os: "linux", work: "/dev", shell: "/bin/sh", root: `C:\dev`},
		{name: "unknown platform", os: "other", work: "/dev", shell: "/bin/sh"},
		{name: "unknown tool", os: "linux", work: "/dev", shell: "/bin/sh", tool: "nonexistent"},
		{name: "duplicate tool", os: "linux", work: "/dev", shell: "/bin/sh", tool: "run_command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := testRegistration("pc")
			reg.Agent.OS = tc.os
			reg.Config = tunneltest.NewManaged(tc.work).Current()
			reg.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: tc.work, Shell: tc.shell}
			if tc.root != "" {
				reg.Facts.AllowedRoots = []string{tc.root}
			}
			if tc.tool != "" {
				reg.Facts.DisabledTools = []string{tc.tool}
			}
			if tc.name == "duplicate tool" {
				reg.Facts.DisabledTools = append(reg.Facts.DisabledTools, tc.tool)
			}
			testutil.Requiref(t, !reg.Valid(), "accepted invalid host registration: %+v", reg)
		})
	}
}
