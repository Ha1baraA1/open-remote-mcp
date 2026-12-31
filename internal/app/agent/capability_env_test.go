//go:build linux || windows || darwin

package agent

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCapabilityEnvironmentProbe(t *testing.T) {
	if os.Getenv("CAP_TEST_PROBE") != "enabled" {
		return
	}
	for _, name := range []string{"KUBECONFIG", "LC_CTYPE", "HOST_SECRET", "TERMINAL_ONLY"} {
		if _, ok := os.LookupEnv(name); ok {
			t.Fatalf("unexpected inherited variable %s", name)
		}
	}
	if os.Getenv("CAP_TAG") != "local" {
		t.Fatal("local capability environment missing")
	}
	path := "/usr/bin:/bin"
	switch runtime.GOOS {
	case "windows":
		path = os.Getenv("SYSTEMROOT") + `\System32`
	case "android":
		path = "/system/bin"
	}
	if os.Getenv("PATH") != path || runtime.GOOS != "windows" && os.Getenv("LANG") != "C" {
		t.Fatal("unexpected PATH or locale")
	}
	fmt.Print("environment OK")
}

func newCapabilityTerminal(t *testing.T, cfg *terminal.Config) *terminal.Host {
	t.Helper()
	// The terminal checks the shell at startup but must never run it for a capability.
	cfg.Shell = filepath.Join(t.TempDir(), "pwsh.exe")
	testutil.NoError(t, os.WriteFile(cfg.Shell, nil, 0700))
	cfg.Workspace = t.TempDir()
	host, err := terminal.New(t.Context(), *cfg, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { testutil.NoError(t, host.Close()) })
	return host
}

func TestCapabilityEnvironmentFrozenAcrossTerminalChanges(t *testing.T) {
	const windows = runtime.GOOS == "windows"
	exe, err := os.Executable()
	testutil.NoError(t, err)
	t.Setenv("LANG", "C")
	t.Setenv("LC_CTYPE", "token-value")
	t.Setenv("HOST_SECRET", "host-value")
	t.Setenv("KUBECONFIG", "host-config")
	t.Setenv("PATH", t.TempDir())
	termCfg := terminal.Config{
		TokenEnv: "LC_CTYPE",
		ExtraEnv: map[string]string{"CAP_TAG": "terminal", "TERMINAL_ONLY": "old", "PATH": t.TempDir()},
	}
	host := newCapabilityTerminal(t, &termCfg)

	cfg := []config.CapabilityConfig{{
		Name: "probe", Summary: "Inspect the child environment", Executable: exe,
		Argv: []config.CapabilityArgSpec{{Lit: strPtr("-test.run=^TestCapabilityEnvironmentProbe$")}},
		Env:  map[string]string{"CAP_TEST_PROBE": "enabled", "CAP_TAG": "local"},
	}}
	compiled, err := compileAgentCapabilities(cfg, termCfg.TokenEnv, windows)
	testutil.NoError(t, err)
	hash := compiled.Manifests()[0].ContractHash
	req := device.ExecRequest{Name: "cap.probe", Args: json.RawMessage(`{"contract_hash":"` + hash + `","arguments":{}}`)}
	check := func() {
		t.Helper()
		workspace, runExec := host.CaptureExecutable()
		res := compiled.execute(t.Context(), workspace, runExec, req)
		raw, err := json.Marshal(res.Value)
		testutil.NoError(t, err)
		if res.IsError || res.Meta == nil || res.Meta.ExitCode == nil || *res.Meta.ExitCode != 0 || !strings.Contains(string(raw), "environment OK") {
			t.Fatalf("capability probe failed: %s", raw)
		}
	}
	check()
	t.Setenv("LANG", "POSIX")
	termCfg.ExtraEnv = map[string]string{"TERMINAL_ONLY": "new", "LANG": "terminal", "PATH": t.TempDir()}
	next, err := host.Prepare(t.Context(), termCfg)
	testutil.NoError(t, err)
	next.Install()
	check()
	recompiled, err := compileAgentCapabilities(cfg, termCfg.TokenEnv, windows)
	testutil.NoError(t, err)
	if changed := recompiled.Manifests()[0].ContractHash != hash; changed != !windows {
		t.Fatalf("recompiling with a new locale changed the contract = %t, want %t", changed, !windows)
	}
}

func TestCapabilityEnvironmentWindowsOverrides(t *testing.T) {
	t.Setenv("SYSTEMROOT", `C:\Windows`)
	env := capabilityEnvironment(map[string]string{"Path": `D:\Tools`}, "TOKEN", true)
	want := map[string]string{"PATH": `D:\Tools`, "WINDIR": `C:\Windows`, "SYSTEMROOT": `C:\Windows`}
	if !maps.Equal(env, want) {
		t.Fatal("Windows environment must merge local overrides case-insensitively")
	}
}

func TestCapabilityLaunchErrorOmitsHostPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private-program.exe")
	testutil.NoError(t, os.WriteFile(path, []byte("invalid executable"), 0700))
	host := newCapabilityTerminal(t, &terminal.Config{})
	compiled, err := compileAgentCapabilities([]config.CapabilityConfig{{
		Name: "broken", Summary: "Fail on process start", Executable: path,
		Argv: []config.CapabilityArgSpec{{Lit: strPtr("arg")}},
	}}, "TOKEN", runtime.GOOS == "windows")
	testutil.NoError(t, err)
	workspace, runExec := host.CaptureExecutable()
	res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{
		Name: "cap.broken",
		Args: json.RawMessage(`{"contract_hash":"` + compiled.Manifests()[0].ContractHash + `","arguments":{}}`),
	})
	raw, err := json.Marshal(res.Value)
	testutil.NoError(t, err)
	if !res.IsError || res.Meta == nil || res.Meta.Status != device.StatusCommandFailed ||
		!strings.Contains(string(raw), "capability process unavailable") || strings.Contains(string(raw), "private-program") {
		t.Fatalf("unexpected launch error: %s", raw)
	}
}
