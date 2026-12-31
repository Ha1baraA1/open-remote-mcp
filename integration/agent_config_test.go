package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type configOutcome struct {
	Version       int64
	StateRevision int64
	Status        string
}

func (f *productJobFixture) checkManagedAgentConfig(t *testing.T) {
	t.Helper()
	const route = "/api/devices/agent1/config"
	const envValue = "managed-config-private-value"
	testutil.NoError(t, os.WriteFile(filepath.Join(f.workspace, ".projectignore"), []byte("other.txt\n"), 0600))
	type overview struct {
		Generation      string
		Status          string
		ManagedState    string
		DesiredVersion  int64
		AppliedVersion  int64
		ReportedVersion int64
		StateRevision   int64
		Reported        struct {
			Workspace string
			Search    config.SearchConfig
		}
	}
	read := func() overview {
		var o overview
		body := readConsoleJSON(t, f.client, f.consoleBase, route, &o)
		testutil.Require(t, !strings.Contains(string(body), envValue), "Console config view exposed a managed environment value")
		return o
	}
	edit := func(baseline overview, search config.SearchConfig) map[string]any {
		return map[string]any{
			"expectedVersion": baseline.DesiredVersion, "stateRevision": baseline.StateRevision, "confirmEscalation": true,
			"config": map[string]any{
				"workspace": f.workspace,
				"files": config.FilesConfig{
					AllowedRoots: []string{f.workspace + "/."},
					DenyPaths:    []string{filepath.Join(f.workspace, "initial-protected.txt")},
				},
				"search": search,
				"terminal": map[string]any{
					"shell": "/bin/bash", "login_env": false,
					"env": map[string]map[string]string{"MCP_INTEGRATION_VALUE": {"value": envValue}},
				},
			},
		}
	}
	publish := func(t *testing.T, baseline overview, search config.SearchConfig) configOutcome {
		t.Helper()
		var outcome configOutcome
		body := expectConsoleJSON(t, f.client, http.MethodPut, f.consoleBase, route, edit(baseline, search),
			proxyDeviceHeaders(baseline.Generation), http.StatusOK, &outcome)
		testutil.Require(t, !strings.Contains(string(body), envValue), "publish response exposed a managed environment value")
		return outcome
	}
	realWorkspace, err := filepath.EvalSymlinks(f.workspace)
	testutil.NoError(t, err)
	markerPath := filepath.Join(realWorkspace, "marker.txt")
	otherPath := filepath.Join(realWorkspace, "other.txt")
	assertSearch := func(wantOther bool) {
		t.Helper()
		r, err := callTool(context.Background(), f.client, f.base, f.access, 2140, "search_files", map[string]any{
			"device": "agent1", "path": ".", "pattern": "*.txt",
		})
		var got struct{ Matches []string }
		if err != nil || r.IsError || json.Unmarshal(r.Structured, &got) != nil ||
			!slices.Contains(got.Matches, markerPath) || slices.Contains(got.Matches, otherPath) != wantOther {
			t.Fatalf("search with managed config: %s (%v)", r.Structured, err)
		}
	}
	startup := read()
	if startup.Status != "unmanaged" || startup.ManagedState != "absent" || startup.Reported.Workspace == "" {
		t.Fatalf("unexpected startup config %+v", startup)
	}
	assertSearch(true)
	ignore := config.SearchConfig{IgnoreFiles: []config.SearchIgnoreFile{{Root: ".", File: ".projectignore"}}}
	beforeRuntime := f.readRuntime(t)
	var configured configOutcome
	var debugRuntime runtimeSnapshot
	if !t.Run("concurrent_writes", func(t *testing.T) {
		t.Run("publish", func(t *testing.T) {
			t.Parallel()
			configured = publish(t, startup, ignore)
		})
		t.Run("runtime", func(t *testing.T) {
			t.Parallel()
			debugRuntime = f.putRuntime(t, runtimeRequest{Revision: beforeRuntime.Revision, Debug: new(true)})
		})
	}) {
		return
	}
	if configured.Version != 1 || configured.Status != "applied" || configured.StateRevision <= startup.StateRevision {
		t.Fatalf("unexpected applied config %+v", configured)
	}
	applied := read()
	if applied.Status != "applied" || applied.DesiredVersion != configured.Version || applied.AppliedVersion != configured.Version ||
		applied.ReportedVersion != configured.Version || applied.StateRevision != configured.StateRevision {
		t.Fatalf("publish and GET disagree about the confirmed config: outcome=%+v, overview=%+v", configured, applied)
	}
	if current := f.readRuntime(t); !current.State.Debug || current != debugRuntime || current.Revision == beforeRuntime.Revision {
		t.Fatalf("config publication did not preserve the concurrent runtime update: %+v", current)
	}
	stale := applied
	stale.StateRevision = startup.StateRevision
	expectConsoleProblem(t, f.client, http.MethodPut, f.consoleBase, route, edit(stale, config.SearchConfig{}),
		proxyDeviceHeaders(stale.Generation), http.StatusConflict, "config_stale")
	assertSearch(false)
	assertContent(t, f.client, f.base, f.access, "agent1", "other.txt", "second-agent-file")

	f.agent.stop()
	waitFor(t, f.hub, func() bool { return deviceOnline(f.client, f.base, f.access, "agent1", false) })
	f.agent = startProcessOwned(t, f.owner, isolatedEnv(map[string]string{"REMOTE_MCP_AGENT1_TOKEN": f.agentToken}),
		agentBinary(t), "-config", f.agentPath)
	waitFor(t, f.agent, func() bool { return deviceOnline(f.client, f.base, f.access, "agent1", true) })
	restored := read()
	if restored.Status != "applied" || restored.ManagedState != "ok" || restored.AppliedVersion != 1 || len(restored.Reported.Search.IgnoreFiles) != 1 {
		t.Fatalf("Agent did not restore its persisted config: %+v", restored)
	}
	assertSearch(false)
	// Omitted fields take defaults, so an empty search section drops the ignore file.
	reset := publish(t, restored, config.SearchConfig{})
	testutil.Requiref(t, reset.Version == 2 && reset.Status == "applied", "Agent did not apply the replacement config: %+v", reset)
	assertSearch(true)
	testutil.Require(t, !strings.Contains(f.hub.logs.String(), envValue), "Hub logs contained a managed environment value")
	if restarted := f.readRuntime(t); restarted.State.Debug || restarted.Revision == debugRuntime.Revision {
		t.Fatalf("Agent restart retained a previous connection's runtime state: %+v", restarted)
	}
	expectConsoleProblem(t, f.client, http.MethodPut, f.consoleBase, agentRuntimeRoute,
		runtimeRequest{Revision: debugRuntime.Revision, Reset: true}, proxyConsoleHeaders(false),
		http.StatusConflict, "agent_runtime_conflict")
}
