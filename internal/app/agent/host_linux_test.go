//go:build linux

package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestControlPathsProtectAgentWithoutSelfUpdate(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	home := filepath.Join(base, "home")
	executable := filepath.Join(workspace, "agent")
	configPath := filepath.Join(base, "config", "agent.json")
	statePath := filepath.Join(base, "config", ".state", "config.json")
	primaryLock := filepath.Join(base, "locks", "one.run")
	credential := filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.env")
	updateFile := filepath.Join(workspace, ".agent.update", "staged")
	ordinary := filepath.Join(workspace, "notes.txt")
	for _, path := range []string{executable, configPath, credential, updateFile, ordinary, primaryLock} {
		testutil.NoError(t, os.MkdirAll(filepath.Dir(path), 0700))
		testutil.NoError(t, os.WriteFile(path, []byte("data"), 0600))
	}
	required, isolated := protectedControlPaths(configPath, statePath, executable, executable, "linux", []string{home}, primaryLock, nil)
	for _, path := range []string{executable, filepath.Dir(executable), credential, primaryLock, filepath.Dir(primaryLock)} {
		if !slices.Contains(isolated, path) {
			t.Errorf("isolated paths omit %q", path)
		}
	}
	files := testFileExecutor(t, executor.Config{Workspace: workspace, AllowedRoots: []string{workspace, home}, RequiredProtectedPaths: required})
	for _, path := range []string{executable, credential, updateFile} {
		checkFileAccess(t, files, path, true)
	}
	checkFileAccess(t, files, ordinary, false)
	if err := config.ValidateHost(config.ManagedConfig{Workspace: workspace}, nil, config.HostIsolation{Isolated: isolated}); err == nil {
		t.Fatal("managed configuration included the executable directory")
	}
	androidRequired, _ := protectedControlPaths(configPath, statePath, executable, executable, "android", []string{home}, primaryLock, nil)
	testutil.Require(t, slices.Contains(androidRequired, credential), "the documented Termux credential is not protected")
}

func TestSessionSocketScopesInstallationsAndHub(t *testing.T) {
	const dir = "/data/user/0/com.termux/files/usr/tmp/ha1bara-remote-mcp-run-10286"
	const hub = "wss://one.example/agent/connect"
	lock := filepath.Join(dir, "one.lock")
	socket := sessionSocket(lock, "installation", hub)
	if filepath.Dir(socket) != dir || len(socket) >= 108 || socket != sessionSocket(lock, "installation", hub) {
		t.Fatalf("expected a stable private Unix socket, got %q", socket)
	}
	for _, other := range []string{
		sessionSocket(filepath.Join(dir, "two.lock"), "installation", hub),
		sessionSocket(lock, "reinstalled", hub),
		sessionSocket(lock, "installation", "wss://two.example/agent/connect"),
	} {
		testutil.Require(t, socket != other, "different installations or Hubs shared a tmux socket")
	}
}

func TestHostChecksTerminalApprovalAgainstInstalledWorkspace(t *testing.T) {
	ctx := t.Context()
	before := config.ManagedConfig{Workspace: t.TempDir()}.Normalize()
	after := config.ManagedConfig{Workspace: t.TempDir()}.Normalize()
	h := &host{}
	closeHost, err := startHost(ctx, h, before, false, nil)
	testutil.NoError(t, err)
	t.Cleanup(closeHost)
	req := device.ExecRequest{Name: "run_command", Args: json.RawMessage(`{"command":"pwd"}`),
		ApprovalFingerprint: device.CaptureApprovalScope(runtime.GOOS, before.Workspace, h.reportedRoots()).Fingerprint()}
	if result := h.Execute(ctx, req); result.IsError {
		t.Fatalf("matching initial approval: %+v", result)
	}
	prepared, err := h.prepare(ctx, after, before, false)
	testutil.NoError(t, err)
	defer prepared.Discard()
	prepared.Install()
	result := h.Execute(ctx, req)
	if !result.IsError || result.Meta == nil || result.Meta.Status != device.ApprovalContextChanged {
		t.Fatalf("terminal accepted a stale approval: %+v", result)
	}
	req.ApprovalFingerprint = device.CaptureApprovalScope(runtime.GOOS, after.Workspace, h.reportedRoots()).Fingerprint()
	if result := h.Execute(ctx, req); result.IsError {
		t.Fatalf("matching new approval: %+v", result)
	}
}

func TestPersistentRunLockIsProtectedWithoutIsolatingHome(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	workspaceRoot := filepath.Join(home, "dev")
	lockDir := filepath.Join(home, ".remote-mcp-run")
	primary := filepath.Join(lockDir, "one.lock")
	for _, dir := range []string{workspaceRoot, lockDir} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	testutil.NoError(t, os.WriteFile(primary, nil, 0600))
	configPath := filepath.Join(base, "config", "agent.json")
	statePath := filepath.Join(base, "config", ".remote-mcp-state-x", "config.json")
	executable := filepath.Join(base, "bin", "agent")
	required, isolated := protectedControlPaths(configPath, statePath, executable, executable, "linux", []string{home}, primary, nil)
	for _, path := range []string{primary, lockDir} {
		if !slices.Contains(required, path) || slices.Contains(isolated, path) {
			t.Errorf("persistent lock %q: required=%v isolated=%v", path, required, isolated)
		}
	}
	credential := filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.env")
	testutil.Require(t, slices.Contains(required, credential) && slices.Contains(isolated, credential), "the Agent credential lost its existing protection")
	cfg := config.ManagedConfig{Workspace: home, Files: config.FilesConfig{AllowedRoots: []string{workspaceRoot}}}
	if err := config.ValidateHost(cfg, nil, config.HostIsolation{Isolated: isolated}); err != nil {
		t.Fatalf("home workspace with an unrelated allowed root: %v", err)
	}
	for _, root := range []string{home, lockDir} {
		files := testFileExecutor(t, executor.Config{Workspace: root, AllowedRoots: []string{root}, RequiredProtectedPaths: required})
		checkFileAccess(t, files, primary, true)
	}
}

func TestControlPathsProtectWindowsSupervisorFiles(t *testing.T) {
	base := t.TempDir()
	executable := filepath.Join(base, "ha1bara-remote-mcp-agent.exe")
	required, isolated := protectedControlPaths(filepath.Join(base, "agent.json"), filepath.Join(base, ".state", "config.json"),
		executable, executable, "windows", nil, filepath.Join(base, "locks", "one.run"), nil)
	for _, name := range []string{"agent.token.dpapi", "ha1bara-remote-mcp-agent-recovery.exe"} {
		path := filepath.Join(base, name)
		if !slices.Contains(required, path) || !slices.Contains(isolated, path) {
			t.Errorf("the Windows supervisor file %s is not protected", name)
		}
	}
}

func TestLinuxControlHomesIncludeAccountAndEnvironment(t *testing.T) {
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	testutil.NoError(t, err)
	envHome := t.TempDir()
	t.Setenv("HOME", envHome)
	homes, err := controlHomes("linux")
	if err != nil || !slices.Contains(homes, account.HomeDir) || !slices.Contains(homes, envHome) {
		t.Fatalf("Linux control homes = %v, %v; want account home %q and HOME %q", homes, err, account.HomeDir, envHome)
	}
	androidHomes, err := controlHomes("android")
	if err != nil || !slices.Equal(androidHomes, []string{envHome}) {
		t.Fatalf("Termux control homes = %v, %v; want HOME %q", androidHomes, err, envHome)
	}
	t.Setenv("HOME", "")
	homes, err = controlHomes("linux")
	testutil.Requiref(t, err == nil && slices.Contains(homes, account.HomeDir), "Linux account home missing with unset HOME: %v, %v", homes, err)
}

func TestControlPathsProtectBothLinuxCredentialLocations(t *testing.T) {
	base := t.TempDir()
	homes := []string{filepath.Join(base, "environment-home"), filepath.Join(base, "account-home")}
	for _, home := range homes {
		credential := filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.env")
		testutil.NoError(t, os.MkdirAll(filepath.Dir(credential), 0700))
		testutil.NoError(t, os.WriteFile(credential, []byte("token"), 0600))
	}
	executable := filepath.Join(base, "bin", "agent")
	required, isolated := protectedControlPaths(filepath.Join(base, "agent.json"), filepath.Join(base, ".state", "config.json"),
		executable, executable, "linux", append(slices.Clone(homes), homes[0]), filepath.Join(base, "locks", "one.run"), nil)
	files := testFileExecutor(t, executor.Config{Workspace: base, RequiredProtectedPaths: required})
	for _, home := range homes {
		credential := filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.env")
		count := 0
		for _, path := range required {
			if path == credential {
				count++
			}
		}
		if !slices.Contains(isolated, credential) || count != 1 {
			t.Errorf("credential path missing or duplicated in protection: %q", credential)
		}
		checkFileAccess(t, files, credential, true)
	}
}

func TestHoldAgentRunLockHandoff(t *testing.T) {
	t.Run("windows retries a temporary conflict", func(t *testing.T) {
		attempts, released := 0, false
		release, err := holdAgentRunLock(t.Context(), "state", true, func(string) (func(), error) {
			attempts++
			if attempts < 3 {
				return nil, agentconfig.ErrBusy
			}
			return func() { released = true }, nil
		})
		testutil.Requiref(t, err == nil && attempts == 3 && release != nil, "handoff: attempts=%d error=%v", attempts, err)
		release()
		testutil.Require(t, released, "run lock was not released")
	})
	t.Run("linux retains immediate conflict", func(t *testing.T) {
		attempts := 0
		_, err := holdAgentRunLock(t.Context(), "state", false, func(string) (func(), error) {
			attempts++
			return nil, agentconfig.ErrBusy
		})
		testutil.Requiref(t, errors.Is(err, agentconfig.ErrBusy) && attempts == 1, "non-Windows conflict: attempts=%d error=%v", attempts, err)
	})
	t.Run("handoff can be cancelled", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		_, err := holdAgentRunLock(ctx, "state", true, func(string) (func(), error) {
			return nil, agentconfig.ErrBusy
		})
		testutil.Requiref(t, errors.Is(err, context.DeadlineExceeded), "cancelled handoff: %v", err)
	})
}

func TestProtectedControlPathsDeduplicatePreservingOrder(t *testing.T) {
	base := t.TempDir()
	executable := filepath.Join(base, "bin", "agent")
	configPath := filepath.Join(base, "bin", "agent.json")
	statePath := filepath.Join(base, "bin", "config.json")
	primaryLock := configPath
	updatePaths := []string{
		filepath.Join(base, "bin", "staged-a"),
		filepath.Join(base, "bin", "staged-b"),
		filepath.Join(base, "bin", "staged-a"),
	}
	home := filepath.Join(base, "home")
	required, isolated := protectedControlPaths(configPath, statePath, executable, executable, "linux", []string{home, home}, primaryLock, updatePaths)
	assertUnique := func(label string, paths []string) {
		t.Helper()
		seen := make(map[string]bool, len(paths))
		for _, p := range paths {
			if seen[p] {
				t.Fatalf("%s contains duplicate path %q: %v", label, p, paths)
			}
			seen[p] = true
		}
	}
	assertUnique("required", required)
	assertUnique("isolated", isolated)

	h := &host{
		isolated: isolated,
		logDir:   func() string { return filepath.Dir(executable) },
	}
	withExistingLogDir := h.isolatedPaths()
	assertUnique("isolatedPaths(existing logDir)", withExistingLogDir)
	testutil.Requiref(t, len(withExistingLogDir) == len(isolated), "existing logDir appended duplicate: got %v, want %v", withExistingLogDir, isolated)
}
