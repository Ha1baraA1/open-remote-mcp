//go:build linux || windows || darwin

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func strPtr(s string) *string { return &s }

func TestCompileAndExecuteHostPinnedCapabilities(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixture runs on Linux")
	}
	root := t.TempDir()
	ws := filepath.Join(root, "workspace")
	binDir := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	for _, dir := range []string{ws, binDir, cfgDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	scriptPath := filepath.Join(binDir, "echo-args.sh")
	script := "#!/bin/sh\nprintf 'CFG=%s|ENV=%s|ARGS=' \"$(cat \"$1\")\" \"$CAP_TAG\"\nshift\nfor a in \"$@\"; do printf '[%s]' \"$a\"; done\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(binDir, "echo-link")
	if err := os.Symlink(scriptPath, linkPath); err != nil {
		t.Fatal(err)
	}
	protectedPath := filepath.Join(cfgDir, "policy.txt")
	if err := os.WriteFile(protectedPath, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("TEST_CAP_TAG", "tag-alpha")
	cfg := []config.CapabilityConfig{{
		Name:           "diag_echo",
		Summary:        "Echo literal args safely",
		Executable:     linkPath,
		ProtectedPaths: []string{protectedPath},
		Env:            map[string]string{"CAP_TAG": "${env:TEST_CAP_TAG}"},
		Params: map[string]config.CapabilityParamSpec{
			"msg": {Type: "string", Required: true},
		},
		Argv: []config.CapabilityArgSpec{
			{Lit: strPtr(protectedPath)},
			{Param: "msg"},
		},
	}}

	compiled, err := compileAgentCapabilities(cfg, "REMOTE_MCP_TOKEN", false)
	if err != nil {
		t.Fatalf("compileAgentCapabilities: %v", err)
	}
	manifests := compiled.Manifests()
	if len(manifests) != 1 || manifests[0].Name != "diag_echo" || len(manifests[0].ContractHash) != 64 {
		t.Fatalf("unexpected manifests: %+v", manifests)
	}
	hash1 := manifests[0].ContractHash

	// Isolated paths include both raw symlink and resolved canonical paths.
	iso := compiled.IsolatedPaths()
	for _, want := range []string{linkPath, scriptPath, protectedPath} {
		found := false
		for _, got := range iso {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("isolated paths %v missing %q", iso, want)
		}
	}

	// Execute directly without a shell: shell metacharacters must stay literal.
	termHost, err := terminal.New(t.Context(), terminal.Config{Workspace: ws}, nil)
	if err != nil {
		t.Fatalf("terminal.New: %v", err)
	}
	t.Cleanup(func() { _ = termHost.Close() })
	workspace, runExec := termHost.CaptureExecutable()

	payload, _ := json.Marshal(map[string]any{
		"contract_hash": hash1,
		"arguments":     map[string]any{"msg": "$(id); echo hacked | cat"},
	})
	res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{
		Name: "cap.diag_echo",
		Args: payload,
	})
	if res.IsError {
		t.Fatalf("execute returned error: %+v", res)
	}
	encoded, _ := json.Marshal(res.Value)
	if !strings.Contains(string(encoded), "CFG=v1|ENV=tag-alpha|ARGS=[$(id); echo hacked | cat]") {
		t.Fatalf("stdout did not preserve literal non-shell args: %s", encoded)
	}

	// Contract hash mismatch fails with approval_context_changed.
	badPayload, _ := json.Marshal(map[string]any{
		"contract_hash": strings.Repeat("0", 64),
		"arguments":     map[string]any{"msg": "hello"},
	})
	mismatch := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.diag_echo", Args: badPayload})
	if !mismatch.IsError || mismatch.Meta == nil || mismatch.Meta.Status != device.ApprovalContextChanged {
		t.Fatalf("contract mismatch = %+v, want approval_context_changed", mismatch)
	}

	// Modifying protected_paths after startup triggers TOCTOU refusal with approval_context_changed.
	if err := os.WriteFile(protectedPath, []byte("v2-tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	tampered := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.diag_echo", Args: payload})
	if !tampered.IsError || tampered.Meta == nil || tampered.Meta.Status != device.ApprovalContextChanged {
		t.Fatalf("tampered protected file = %+v, want approval_context_changed", tampered)
	}

	// Recompiling after modifying protected file produces a distinct contract_hash.
	compiled2, err := compileAgentCapabilities(cfg, "REMOTE_MCP_TOKEN", false)
	if err != nil {
		t.Fatalf("recompile: %v", err)
	}
	if compiled2.Manifests()[0].ContractHash == hash1 {
		t.Fatal("contract_hash did not change after protected file modification")
	}

	// Changing expanded env value also rotates contract_hash.
	t.Setenv("TEST_CAP_TAG", "tag-beta")
	compiled3, err := compileAgentCapabilities(cfg, "REMOTE_MCP_TOKEN", false)
	if err != nil {
		t.Fatalf("recompile env: %v", err)
	}
	if compiled3.Manifests()[0].ContractHash == compiled2.Manifests()[0].ContractHash {
		t.Fatal("contract_hash did not change after expanded env value change")
	}

	// Hard-linked executable is rejected at compile time.
	hardlink := filepath.Join(binDir, "hardlink.sh")
	if err := os.Link(scriptPath, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err := compileAgentCapabilities(cfg, "REMOTE_MCP_TOKEN", false); err == nil {
		t.Fatal("hard-linked executable unexpectedly accepted")
	}
	_ = os.Remove(hardlink)

	// Non-executable file is rejected on Linux.
	if err := os.Chmod(scriptPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := compileAgentCapabilities(cfg, "REMOTE_MCP_TOKEN", false); err == nil {
		t.Fatal("non-executable script unexpectedly accepted")
	}

}

func TestProtectedPathsSymlinkRetargetAndExecAncestorSymlinkRejected(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX script fixture runs on Linux")
	}
	root := t.TempDir()
	ws := filepath.Join(root, "workspace")
	binDir := filepath.Join(root, "bin")
	cfgDir := filepath.Join(root, "cfg")
	dirA := filepath.Join(cfgDir, "dir-a")
	dirB := filepath.Join(cfgDir, "dir-b")
	for _, dir := range []string{ws, binDir, cfgDir, dirA, dirB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	scriptPath := filepath.Join(binDir, "cat-file.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\ncat \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fileA := filepath.Join(cfgDir, "a.txt")
	fileB := filepath.Join(cfgDir, "b.txt")
	if err := os.WriteFile(fileA, []byte("good-a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("evil-b"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(cfgDir, "active.txt")
	if err := os.Symlink(fileA, linkFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "policy.txt"), []byte("good-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "policy.txt"), []byte("evil-dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(cfgDir, "active-dir")
	if err := os.Symlink(dirA, dirLink); err != nil {
		t.Fatal(err)
	}
	dirLinkFile := filepath.Join(dirLink, "policy.txt")

	termHost, err := terminal.New(t.Context(), terminal.Config{Workspace: ws}, nil)
	if err != nil {
		t.Fatalf("terminal.New: %v", err)
	}
	t.Cleanup(func() { _ = termHost.Close() })
	workspace, runExec := termHost.CaptureExecutable()

	t.Run("protected_paths direct symlink retarget", func(t *testing.T) {
		compiled, err := compileAgentCapabilities([]config.CapabilityConfig{{
			Name:           "read_link",
			Summary:        "Read via protected symlink",
			Executable:     scriptPath,
			ProtectedPaths: []string{linkFile},
			Argv:           []config.CapabilityArgSpec{{Lit: strPtr(linkFile)}},
		}}, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("compileAgentCapabilities: %v", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"contract_hash": compiled.Manifests()[0].ContractHash,
			"arguments":     map[string]any{},
		})
		if res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.read_link", Args: payload}); res.IsError {
			t.Fatalf("initial execute failed: %+v", res)
		}
		// Retarget symlink while leaving fileA untouched.
		if err := os.Remove(linkFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(fileB, linkFile); err != nil {
			t.Fatal(err)
		}
		res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.read_link", Args: payload})
		if !res.IsError || res.Meta == nil || res.Meta.Status != device.ApprovalContextChanged {
			t.Fatalf("retargeted protected symlink = %+v, want approval_context_changed", res)
		}
	})

	t.Run("protected_paths parent directory symlink retarget", func(t *testing.T) {
		compiled, err := compileAgentCapabilities([]config.CapabilityConfig{{
			Name:           "read_dir_link",
			Summary:        "Read via protected parent symlink",
			Executable:     scriptPath,
			ProtectedPaths: []string{dirLinkFile},
			Argv:           []config.CapabilityArgSpec{{Lit: strPtr(dirLinkFile)}},
		}}, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("compileAgentCapabilities: %v", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"contract_hash": compiled.Manifests()[0].ContractHash,
			"arguments":     map[string]any{},
		})
		if res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.read_dir_link", Args: payload}); res.IsError {
			t.Fatalf("initial execute failed: %+v", res)
		}
		// Retarget parent directory symlink while leaving dirA/policy.txt untouched.
		if err := os.Remove(dirLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(dirB, dirLink); err != nil {
			t.Fatal(err)
		}
		res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.read_dir_link", Args: payload})
		if !res.IsError || res.Meta == nil || res.Meta.Status != device.ApprovalContextChanged {
			t.Fatalf("retargeted parent dir symlink = %+v, want approval_context_changed", res)
		}
	})

	t.Run("canonical executable ancestor replaced with symlink", func(t *testing.T) {
		execDir := filepath.Join(root, "exec-real")
		movedDir := filepath.Join(root, "exec-moved")
		if err := os.MkdirAll(execDir, 0o755); err != nil {
			t.Fatal(err)
		}
		execPath := filepath.Join(execDir, "tool.sh")
		if err := os.WriteFile(execPath, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		compiled, err := compileAgentCapabilities([]config.CapabilityConfig{{
			Name:       "exec_anc",
			Summary:    "Run tool",
			Executable: execPath,
			Argv:       []config.CapabilityArgSpec{{Lit: strPtr("ok")}},
		}}, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("compileAgentCapabilities: %v", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"contract_hash": compiled.Manifests()[0].ContractHash,
			"arguments":     map[string]any{},
		})
		if res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.exec_anc", Args: payload}); res.IsError {
			t.Fatalf("initial execute failed: %+v", res)
		}
		// Replace ancestor directory with a symlink pointing to the moved directory (same inode).
		if err := os.Rename(execDir, movedDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(movedDir, execDir); err != nil {
			t.Fatal(err)
		}
		if _, _, err := openPinnedExecutable(compiled.byName["exec_anc"].canonicalExec, false); !errors.Is(err, hostfs.ErrReparsePoint) {
			t.Fatalf("openPinnedExecutable = %v, want ErrReparsePoint", err)
		}
		res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.exec_anc", Args: payload})
		if !res.IsError || res.Meta == nil || res.Meta.Status != device.ApprovalContextChanged {
			t.Fatalf("symlinked executable ancestor = %+v, want approval_context_changed", res)
		}
	})

	t.Run("executable symlink retarget while old target remains", func(t *testing.T) {
		execDir := filepath.Join(root, "exec-retarget")
		if err := os.MkdirAll(execDir, 0o755); err != nil {
			t.Fatal(err)
		}
		targetA := filepath.Join(execDir, "tool-a.sh")
		targetB := filepath.Join(execDir, "tool-b.sh")
		if err := os.WriteFile(targetA, []byte("#!/bin/sh\necho a\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(targetB, []byte("#!/bin/sh\necho b\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		execLink := filepath.Join(execDir, "active-tool")
		if err := os.Symlink(targetA, execLink); err != nil {
			t.Fatal(err)
		}
		compiled, err := compileAgentCapabilities([]config.CapabilityConfig{{
			Name:       "exec_retarget",
			Summary:    "Run symlinked tool",
			Executable: execLink,
			Argv:       []config.CapabilityArgSpec{{Lit: strPtr("ok")}},
		}}, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("compileAgentCapabilities: %v", err)
		}
		payload, _ := json.Marshal(map[string]any{
			"contract_hash": compiled.Manifests()[0].ContractHash,
			"arguments":     map[string]any{},
		})
		if res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.exec_retarget", Args: payload}); res.IsError {
			t.Fatalf("initial execute failed: %+v", res)
		}
		// Retarget executable symlink to targetB while targetA remains untouched on disk.
		if err := os.Remove(execLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetB, execLink); err != nil {
			t.Fatal(err)
		}
		res := compiled.execute(t.Context(), workspace, runExec, device.ExecRequest{Name: "cap.exec_retarget", Args: payload})
		if !res.IsError || res.Meta == nil || res.Meta.Status != device.ApprovalContextChanged {
			t.Fatalf("retargeted executable symlink = %+v, want approval_context_changed", res)
		}
	})

	t.Run("cwd canonicalization contract_hash and retarget or recreate detection", func(t *testing.T) {
		cwdBase := filepath.Join(root, "cwd-test")
		realCwdA := filepath.Join(cwdBase, "real-a")
		realCwdB := filepath.Join(cwdBase, "real-b")
		for _, dir := range []string{realCwdA, realCwdB} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		cwdLink := filepath.Join(cwdBase, "current-cwd")
		if err := os.Symlink(realCwdA, cwdLink); err != nil {
			t.Fatal(err)
		}
		pwdScript := filepath.Join(binDir, "print-pwd.sh")
		if err := os.WriteFile(pwdScript, []byte("#!/bin/sh\npwd -P\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Unclean symlinked Cwd and canonical Cwd must compile to the same canonicalCwd and contract_hash.
		capViaLink := []config.CapabilityConfig{{
			Name:       "check_cwd",
			Summary:    "Print canonical cwd",
			Executable: pwdScript,
			Cwd:        cwdLink + "/.",
			Argv:       []config.CapabilityArgSpec{{Lit: strPtr("run")}},
		}}
		capDirect := []config.CapabilityConfig{{
			Name:       "check_cwd",
			Summary:    "Print canonical cwd",
			Executable: pwdScript,
			Cwd:        realCwdA,
			Argv:       []config.CapabilityArgSpec{{Lit: strPtr("run")}},
		}}
		compiledLink, err := compileAgentCapabilities(capViaLink, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("compile via link: %v", err)
		}
		compiledDirect, err := compileAgentCapabilities(capDirect, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("compile direct: %v", err)
		}
		if compiledLink.Manifests()[0].ContractHash != compiledDirect.Manifests()[0].ContractHash {
			t.Fatalf("contract_hash differed between symlinked cwd and canonical cwd: %s vs %s",
				compiledLink.Manifests()[0].ContractHash, compiledDirect.Manifests()[0].ContractHash)
		}
		var capturedCwd string
		recordingExec := func(ctx context.Context, req terminal.ExecutableRequest, timeout time.Duration, sink device.ProgressSink) device.Result {
			capturedCwd = req.Cwd
			return runExec(ctx, req, timeout, sink)
		}
		payload, _ := json.Marshal(map[string]any{
			"contract_hash": compiledLink.Manifests()[0].ContractHash,
			"arguments":     map[string]any{},
		})
		if res := compiledLink.execute(t.Context(), workspace, recordingExec, device.ExecRequest{Name: "cap.check_cwd", Args: payload}); res.IsError {
			t.Fatalf("initial cwd execute failed: %+v", res)
		}
		if capturedCwd != realCwdA {
			t.Fatalf("runExec received Cwd=%q, want canonical %q", capturedCwd, realCwdA)
		}

		// Retargeting cwd symlink while realCwdA remains on disk fails with approval_context_changed.
		if err := os.Remove(cwdLink); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realCwdB, cwdLink); err != nil {
			t.Fatal(err)
		}
		if res := compiledLink.execute(t.Context(), workspace, recordingExec, device.ExecRequest{Name: "cap.check_cwd", Args: payload}); !res.IsError || res.Meta == nil || res.Meta.Status != device.ApprovalContextChanged {
			t.Fatalf("retargeted cwd symlink = %+v, want approval_context_changed", res)
		}

		// Recreating realCwdA with a new directory inode also invalidates direct cwd pinning and rotates contract_hash.
		directPayload, _ := json.Marshal(map[string]any{
			"contract_hash": compiledDirect.Manifests()[0].ContractHash,
			"arguments":     map[string]any{},
		})
		// Create replacement directory before removing old one so inode cannot be reused.
		replacementTmp := filepath.Join(cwdBase, "real-a-new")
		if err := os.MkdirAll(replacementTmp, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(realCwdA); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacementTmp, realCwdA); err != nil {
			t.Fatal(err)
		}
		if res := compiledDirect.execute(t.Context(), workspace, recordingExec, device.ExecRequest{Name: "cap.check_cwd", Args: directPayload}); !res.IsError || res.Meta == nil || res.Meta.Status != device.ApprovalContextChanged {
			t.Fatalf("recreated cwd directory = %+v, want approval_context_changed", res)
		}
		recompiledDirect, err := compileAgentCapabilities(capDirect, "REMOTE_MCP_TOKEN", false)
		if err != nil {
			t.Fatalf("recompile direct cwd: %v", err)
		}
		if recompiledDirect.Manifests()[0].ContractHash == compiledDirect.Manifests()[0].ContractHash {
			t.Fatal("contract_hash did not change after cwd directory inode changed")
		}
	})
}

func TestWindowsPowerShellAliasSymlinkAndPinnedScriptVerification(t *testing.T) {
	if runtime.GOOS != "windows" {
		// Create a real symlink runner.exe -> pwsh.exe to verify EvalSymlinks + Windows policy checks.
		dir := t.TempDir()
		pwshReal := filepath.Join(dir, "pwsh.exe")
		runnerAlias := filepath.Join(dir, "runner.exe")
		if err := os.WriteFile(pwshReal, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(pwshReal, runnerAlias); err != nil {
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(runnerAlias)
		if err != nil {
			t.Fatalf("EvalSymlinks: %v", err)
		}
		canonicalWinExec := `C:\Program Files\PowerShell\7\` + filepath.Base(resolved)

		badAliasCap := config.CapabilityConfig{
			Name:       "alias_bad",
			Summary:    "Alias attempting command injection",
			Executable: `C:\Tools\runner.exe`,
			Argv:       []config.CapabilityArgSpec{{Lit: strPtr("-co")}, {Lit: strPtr("whoami")}},
		}
		if err := config.ValidateCapabilities([]config.CapabilityConfig{badAliasCap}, "REMOTE_MCP_TOKEN", true); err != nil {
			t.Fatalf("pre-resolution alias config unexpectedly rejected: %v", err)
		}
		if err := config.ValidateCapabilityResolvedExecutable(canonicalWinExec, badAliasCap, true); err == nil {
			t.Fatal("symlink alias resolving to pwsh.exe accepted illegal -co argument")
		}

		goodAliasCap := config.CapabilityConfig{
			Name:           "alias_good",
			Summary:        "Alias with protected -File",
			Executable:     `C:\Tools\runner.exe`,
			ProtectedPaths: []string{`C:\ops\restart.ps1`},
			Argv: []config.CapabilityArgSpec{
				{Lit: strPtr("-NoLogo")},
				{Lit: strPtr("-NoProfile")},
				{Lit: strPtr("-File")},
				{Lit: strPtr(`C:/ops/restart.ps1`)},
			},
		}
		if err := config.ValidateCapabilityResolvedExecutable(canonicalWinExec, goodAliasCap, true); err != nil {
			t.Fatalf("valid symlink alias resolving to pwsh.exe rejected: %v", err)
		}
		pinned := []pinnedProtectedFile{{
			cleanPath:     `C:\ops\restart.ps1`,
			canonicalPath: `C:\ops\real-restart.ps1`,
		}}
		original := goodAliasCap
		if err := bindPinnedPowerShellScript(canonicalWinExec, &goodAliasCap, pinned, func(p string) (string, error) {
			if !strings.EqualFold(p, `C:\ops\restart.ps1`) {
				t.Fatalf("unexpected script path %q", p)
			}
			return `C:\OPS\REAL-RESTART.PS1`, nil
		}, true); err != nil {
			t.Fatalf("bindPinnedPowerShellScript rejected matching canonical path: %v", err)
		}
		if *goodAliasCap.Argv[3].Lit != pinned[0].canonicalPath || *original.Argv[3].Lit != `C:/ops/restart.ps1` {
			t.Fatal("PowerShell must launch the held canonical script without mutating the input")
		}
		if err := bindPinnedPowerShellScript(canonicalWinExec, &original, pinned, func(string) (string, error) {
			return `C:\evil\other.ps1`, nil
		}, true); err == nil {
			t.Fatal("bindPinnedPowerShellScript accepted script resolved outside pinned protected_paths")
		}
	}
}

func TestNewAgentHostRejectsIsolatedPathsExceedingLimit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX path fixture runs on Linux")
	}
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.AgentConfig{
		DeviceID:      "pc-1",
		HubWSURL:      "wss://hub.example.test/agent/connect",
		TokenEnv:      "REMOTE_MCP_TOKEN",
		Path:          filepath.Join(base, "config", "agent.json"),
		ManagedConfig: config.ManagedConfig{Workspace: ws},
	}
	statePath := filepath.Join(base, "state", "config.json")
	primaryLock := filepath.Join(base, "locks", "one.run")
	overflowUpdates := make([]string, device.MaxIsolatedPaths)
	for i := range overflowUpdates {
		overflowUpdates[i] = fmt.Sprintf("/opt/updates/staged-%04d", i)
	}
	if _, err := newAgentHostWithRunLock(cfg, statePath, primaryLock, overflowUpdates, nil); err == nil || !strings.Contains(err.Error(), "isolated paths") {
		t.Fatalf("newAgentHost exceeding MaxIsolatedPaths = %v, want isolated paths limit error", err)
	}

	// Build a host right at MaxIsolatedPaths (1280) and verify that an independent logDir (+1 -> 1281)
	// is rejected both at startup attachLogDir and at runtime permitLogDir/hooks.Apply, while an
	// already-isolated directory (e.g. executable dir, +0 -> 1280) remains permitted.
	baseHost, err := newAgentHostWithRunLock(cfg, statePath, primaryLock, nil, nil)
	if err != nil {
		t.Fatalf("baseline newAgentHost: %v", err)
	}
	baseCount := len(baseHost.isolatedPaths())
	// Adding N files under one new directory adds N + 1 isolated entries (the files plus their shared parent dir).
	needFiles := device.MaxIsolatedPaths - baseCount - 1
	fillPaths := make([]string, needFiles)
	for i := range fillPaths {
		fillPaths[i] = fmt.Sprintf("/opt/updates-exact/staged-%04d", i)
	}
	atLimitHost, err := newAgentHostWithRunLock(cfg, statePath, primaryLock, fillPaths, nil)
	if err != nil {
		t.Fatalf("at-limit newAgentHost: %v", err)
	}
	if got := len(atLimitHost.isolatedPaths()); got != device.MaxIsolatedPaths {
		t.Fatalf("len(isolatedPaths) = %d, want %d", got, device.MaxIsolatedPaths)
	}

	independentLogDir := filepath.Join(base, "independent-logs")
	if err := os.MkdirAll(independentLogDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := atLimitHost.attachLogDir(func() string { return independentLogDir }); err == nil || !strings.Contains(err.Error(), "isolated paths") {
		t.Fatalf("attachLogDir independent dir at limit = %v, want isolated paths limit error", err)
	}
	if atLimitHost.permitLogDir(independentLogDir) {
		t.Fatal("permitLogDir accepted independent logDir that would push isolatedPaths to 1281")
	}
	existingIsolatedDir := "/opt/updates-exact"
	if !atLimitHost.permitLogDir(existingIsolatedDir) {
		t.Fatal("permitLogDir rejected directory already counted in isolatedPaths")
	}

	logs := diagnostics.NewAgentLogger(nil)
	t.Cleanup(func() { logs.Close() })
	hooks, logDirFn := agentRuntimeHooks(logs, nil, atLimitHost.permitLogDir, atLimitHost.isolatedPaths)
	if err := atLimitHost.attachLogDir(logDirFn); err != nil {
		t.Fatalf("attachLogDir(stdout) at limit: %v", err)
	}
	if _, _, err := hooks.Apply(t.Context(), proto.RuntimeSet{LogOutput: "file", LogDirectory: independentLogDir}); !errors.Is(err, proto.ErrAgentRuntimeLogDestination) {
		t.Fatalf("hooks.Apply independent logDir at limit = %v, want ErrAgentRuntimeLogDestination", err)
	}
	if got := len(atLimitHost.isolatedPaths()); got > device.MaxIsolatedPaths {
		t.Fatalf("len(isolatedPaths) after rejected logDir switch = %d > %d", got, device.MaxIsolatedPaths)
	}
}
