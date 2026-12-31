//go:build linux || windows || darwin

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCapabilityArgumentRestrictionRotatesContract(t *testing.T) {
	const windows = runtime.GOOS == "windows"
	exe, err := os.Executable()
	testutil.NoError(t, err)
	cfg := []config.CapabilityConfig{{
		Name: "probe", Summary: "Check argument restrictions", Executable: exe,
		Params: map[string]config.CapabilityParamSpec{"target": {Type: "string", Required: true}},
		Argv:   []config.CapabilityArgSpec{{Param: "target"}},
	}}
	first, err := compileAgentCapabilities(cfg, "TOKEN", windows)
	testutil.NoError(t, err)
	cfg[0].Params["target"] = config.CapabilityParamSpec{Type: "string", Required: true, AllowLeadingDash: true}
	second, err := compileAgentCapabilities(cfg, "TOKEN", windows)
	testutil.NoError(t, err)
	old := first.Manifests()[0].ContractHash
	if second.Manifests()[0].ContractHash == old {
		t.Fatal("allow_leading_dash did not change the contract")
	}
	host := newCapabilityTerminal(t, &terminal.Config{})
	workspace, run := host.CaptureExecutable()
	result := second.execute(t.Context(), workspace, run, device.ExecRequest{
		Name: "cap.probe", Args: json.RawMessage(`{"contract_hash":"` + old + `","arguments":{"target":"-test.help"}}`),
	})
	if result.Meta == nil || result.Meta.Status != device.ApprovalContextChanged {
		t.Fatalf("old approval survived change in argument rules: %+v", result)
	}
}

func TestCapabilityExecUsesVerifiedHandlesThroughLaunch(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "android" {
		t.Skip("Linux and Android execute verified /proc/self/fd handles across directory replacement")
	}
	root := t.TempDir()
	exe, policy, cwd := filepath.Join(root, "probe"), filepath.Join(root, "policy"), filepath.Join(root, "cwd")
	write := func(path, text string) {
		t.Helper()
		testutil.NoError(t, os.WriteFile(path, []byte(text), 0700))
	}
	testutil.NoError(t, os.Mkdir(cwd, 0700))
	write(exe, "#!/bin/sh\ncat \"$1\" \"$CFG\" local\nprintf '%s' \"$2\"\n")
	write(policy, "original|")
	write(filepath.Join(cwd, "local"), "original-cwd|")
	cfg := []config.CapabilityConfig{{
		Name: "probe", Summary: "Read bound files", Executable: exe, Cwd: cwd,
		ProtectedPaths: []string{policy}, Env: map[string]string{"CFG": policy},
		Params: map[string]config.CapabilityParamSpec{"literal": {Type: "string", Required: true}},
		Argv:   []config.CapabilityArgSpec{{Lit: strPtr(policy)}, {Param: "literal"}},
	}}
	compiled, err := compileAgentCapabilities(cfg, "TOKEN", false)
	testutil.NoError(t, err)
	host := newCapabilityTerminal(t, &terminal.Config{})
	workspace, run := host.CaptureExecutable()
	launch := func(ctx context.Context, req terminal.ExecutableRequest, timeout time.Duration, sink device.ProgressSink) device.Result {
		for _, path := range []string{exe, policy, cwd} {
			testutil.NoError(t, os.Rename(path, path+".previous"))
		}
		write(exe, "#!/bin/sh\necho replacement")
		write(policy, "replacement|")
		testutil.NoError(t, os.Mkdir(cwd, 0700))
		write(filepath.Join(cwd, "local"), "replacement-cwd|")
		return run(ctx, req, timeout, sink)
	}
	args, err := json.Marshal(map[string]any{"contract_hash": compiled.Manifests()[0].ContractHash, "arguments": map[string]string{"literal": policy}})
	testutil.NoError(t, err)
	request := device.ExecRequest{Name: "cap.probe", Args: args}
	result := compiled.execute(t.Context(), workspace, launch, request)
	raw, err := json.Marshal(result.Value)
	testutil.NoError(t, err)
	if result.IsError || !strings.Contains(string(raw), "original|original|original-cwd|"+policy) || *cfg[0].Argv[0].Lit != policy {
		t.Fatalf("child ran against replacement paths or rewrote dynamic data: %s", raw)
	}
	result = compiled.execute(t.Context(), workspace, run, request)
	if result.Meta == nil || result.Meta.Status != device.ApprovalContextChanged {
		t.Fatalf("subsequent launch accepted replacement paths: %+v", result)
	}
}

func TestCapabilityWindowsPowerShellCanonicalFile(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows path and handle behavior")
	}
	root := t.TempDir()
	exe, script, alias := filepath.Join(root, "pwsh.exe"), filepath.Join(root, "task.ps1"), filepath.Join(root, "current.ps1")
	testutil.NoError(t, os.WriteFile(exe, []byte("test executable"), 0700))
	testutil.NoError(t, os.WriteFile(script, []byte("test script"), 0600))
	if err := os.Symlink(script, alias); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	cfg := []config.CapabilityConfig{{
		Name: "probe", Summary: "Run a protected script", Executable: exe, ProtectedPaths: []string{alias},
		Argv: []config.CapabilityArgSpec{{Lit: strPtr("-NoProfile")}, {Lit: strPtr("-File")}, {Lit: strPtr(alias)}},
	}}
	testutil.NoError(t, config.ValidateCapabilities(cfg, "TOKEN", true))
	compiled, err := compileAgentCapabilities(cfg, "TOKEN", true)
	testutil.NoError(t, err)
	launch := func(_ context.Context, req terminal.ExecutableRequest, _ time.Duration, _ device.ProgressSink) device.Result {
		if !strings.EqualFold(req.Argv[2], script) || *cfg[0].Argv[2].Lit != alias {
			t.Fatalf("unbound PowerShell file argument %q", req.Argv[2])
		}
		if err := os.Rename(script, script+".old"); err == nil {
			t.Fatal("held PowerShell script could be replaced")
		}
		return device.Result{}
	}
	result := compiled.execute(t.Context(), root, launch, device.ExecRequest{
		Name: "cap.probe", Args: json.RawMessage(`{"contract_hash":"` + compiled.Manifests()[0].ContractHash + `","arguments":{}}`),
	})
	if result.IsError {
		t.Fatalf("launch failed: %+v", result)
	}
}
