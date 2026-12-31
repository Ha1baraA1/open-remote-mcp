package integration

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const agentRuntimeRoute = "/api/devices/agent1/runtime"

type runtimeSnapshot struct {
	Revision            string `json:"revision"`
	DefaultLogDirectory string `json:"defaultLogDirectory"`
	State               struct {
		Debug        bool   `json:"debug"`
		LogOutput    string `json:"logOutput"`
		LogDirectory string `json:"logDirectory"`
		LogFile      string `json:"logFile"`
	} `json:"state"`
}

type runtimeRequest struct {
	Revision     string  `json:"revision"`
	Reset        bool    `json:"reset,omitempty"`
	Debug        *bool   `json:"debug,omitempty"`
	LogOutput    *string `json:"logOutput,omitempty"`
	LogDirectory *string `json:"logDirectory,omitempty"`
}

func (f *productJobFixture) readRuntime(t *testing.T) runtimeSnapshot {
	t.Helper()
	var snapshot runtimeSnapshot
	readConsoleJSON(t, f.client, f.consoleBase, agentRuntimeRoute, &snapshot)
	return snapshot
}

func (f *productJobFixture) putRuntime(t *testing.T, change runtimeRequest) runtimeSnapshot {
	t.Helper()
	var snapshot runtimeSnapshot
	expectConsoleJSON(t, f.client, http.MethodPut, f.consoleBase, agentRuntimeRoute, change,
		proxyConsoleHeaders(false), http.StatusOK, &snapshot)
	return snapshot
}

func (f *productJobFixture) checkAgentRuntime(t *testing.T) {
	t.Helper()
	defaultDir, err := filepath.EvalSymlinks(filepath.Join(os.Getenv("XDG_STATE_HOME"), "ha1bara-remote-mcp", "logs"))
	testutil.NoError(t, err)
	assertStartup := func(snapshot runtimeSnapshot) {
		t.Helper()
		settings := snapshot.State
		if snapshot.Revision == "" || settings.Debug || settings.LogOutput != "stdout" || settings.LogFile != "" ||
			snapshot.DefaultLogDirectory != defaultDir {
			t.Fatalf("unexpected startup settings: %+v", snapshot)
		}
		assertFileDenied(t, f.client, f.base, f.access, "agent1", "initial-protected.txt")
	}
	startup := f.readRuntime(t)
	assertStartup(startup)
	defaultLog := f.putRuntime(t, runtimeRequest{Revision: startup.Revision, Debug: new(true), LogOutput: new("file")})
	settings := defaultLog.State
	if !settings.Debug || defaultLog.DefaultLogDirectory != defaultDir || settings.LogDirectory != defaultDir ||
		filepath.Dir(settings.LogFile) != defaultDir {
		t.Fatalf("Agent did not open a log in its XDG state directory: %+v", defaultLog)
	}
	if info, err := os.Stat(settings.LogFile); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("default log permissions: %v, %v", info, err)
	}
	startup = f.putRuntime(t, runtimeRequest{Revision: defaultLog.Revision, Reset: true})
	assertStartup(startup)

	release := filepath.Join(f.workspace, "runtime-release")
	job := f.submit(t, f.access, "touch runtime-started; until test -e runtime-release; do sleep 0.05; done; "+
		"printf '%s' agent-runtime-async-stdout; printf '%s' agent-runtime-async-stderr >&2", nil)
	waitFor(t, f.agent, func() bool {
		_, err := os.Stat(filepath.Join(f.workspace, "runtime-started"))
		return err == nil
	})
	expectConsoleJSON(t, f.client, http.MethodPut, f.consoleBase, "/api/admin/maintenance/log-level",
		map[string]string{"level": "debug"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	logDir := filepath.Join(t.TempDir(), "logs")
	testutil.NoError(t, os.Mkdir(logDir, 0700))
	active := f.putRuntime(t, runtimeRequest{
		Revision: startup.Revision, Debug: new(true), LogOutput: new("file"), LogDirectory: &logDir,
	})
	if !active.State.Debug || active.Revision == startup.Revision || filepath.Dir(active.State.LogFile) != logDir {
		t.Fatalf("Agent did not acknowledge runtime settings: %+v", active)
	}
	testutil.NoError(t, os.WriteFile(release, nil, 0600))
	f.waitStatus(t, job.Job.ID, store.JobSucceeded)
	assertFileDenied(t, f.client, f.base, f.access, "agent1", "initial-protected.txt")
	result, err := callTool(context.Background(), f.client, f.base, f.access, 2110, "run_command", map[string]any{
		"device": "agent1", "command": "printf '%s' agent-runtime-sync-stdout",
	})
	if err != nil || result.IsError || !bytes.Contains(result.Structured, []byte("agent-runtime-sync-stdout")) {
		t.Fatalf("sync call under runtime settings: %s (%v)", result.Structured, err)
	}
	logs, err := os.ReadFile(active.State.LogFile)
	testutil.NoError(t, err)
	for _, field := range []string{job.Job.ID, "agent-runtime-sync-stdout", "agent-runtime-async-stderr",
		`"msg":"agent tool input"`, `"msg":"agent tool result"`, `"stream":"stdout"`, `"stream":"stderr"`} {
		testutil.Requiref(t, strings.Contains(string(logs), field), "Agent DEBUG log omitted %q", field)
	}
	if strings.Contains(f.hub.logs.String(), "agent-runtime-async-stderr") || strings.Contains(f.hub.logs.String(), logDir) {
		t.Fatal("Hub logs included Agent DEBUG content or the log directory")
	}
	expectConsoleJSON(t, f.client, http.MethodPut, f.consoleBase, "/api/admin/maintenance/log-level",
		map[string]string{"level": "info"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	restored := f.putRuntime(t, runtimeRequest{Revision: active.Revision, Reset: true})
	assertStartup(restored)
}
