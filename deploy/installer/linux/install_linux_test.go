//go:build linux && !android

package linux_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/deploy/installer"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"golang.org/x/sys/unix"
)

const fixtureToken = `fixture-0123456789-0123456789-0123456789$"\` + "`'"

type installerFixture struct {
	t           *testing.T
	root        string
	home        string
	shims       string
	config      string
	work        string
	binary      string
	tokenPath   string
	prefix      string
	platform    string
	arch        string
	state       string
	environment []string
}

func newInstallerFixture(t *testing.T, platform string) *installerFixture {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("installer requires a non-root test account")
	}
	for _, name := range []string{"bash", "jq", "flock", "realpath", "sha256sum", "timeout"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("installer dependency: %v", err)
		}
	}
	f := &installerFixture{t: t, root: t.TempDir(), platform: platform, arch: runtime.GOARCH}
	testutil.NoError(t, os.Chmod(f.root, 0700))
	f.home = filepath.Join(f.root, "home")
	f.shims = filepath.Join(f.root, "shims")
	f.config = filepath.Join(f.home, ".config", "ha1bara-remote-mcp", "agent.json")
	f.work = filepath.Join(f.root, "work space")
	f.binary = filepath.Join(f.home, ".local", "bin", "agent")
	f.tokenPath = filepath.Join(filepath.Dir(f.config), "agent.env")
	f.prefix = filepath.Join(f.root, "termux")
	f.state = "connected"
	if platform == "android" {
		f.arch = "arm64"
		mustMkdir(t, filepath.Join(f.prefix, "var", "service"))
		mustWrite(t, filepath.Join(f.shims, "uname"), []byte("#!/bin/sh\ncase $1 in -o) echo Android;; -m) echo aarch64;; esac\n"), 0700)
	}
	mustMkdir(t, f.work)
	f.writeConfig("fixture", f.work, nil)
	mustWrite(t, filepath.Join(f.shims, "systemctl"), []byte(systemctlShim), 0700)
	mustWrite(t, filepath.Join(f.shims, "sv"), []byte(runitShim), 0700)
	mustWrite(t, filepath.Join(f.shims, "loginctl"), []byte("#!/bin/sh\nprintf '%s\\n' no\n"), 0700)
	return f
}

func (f *installerFixture) offline(mode os.FileMode) string {
	f.t.Helper()
	path := filepath.Join(f.root, "offline-agent")
	mustWrite(f.t, path, f.agent(), mode)
	return path
}

func (f *installerFixture) writeConfig(device, workspace string, origins []string) {
	raw := map[string]any{
		"token_env": "REMOTE_MCP_AGENT_TOKEN", "device_id": device, "workspace": workspace,
		"hub_ws_url": "wss://hub.example/agent/connect", "allowed_release_origins": origins,
	}
	mustWrite(f.t, f.config, toJSON(f.t, raw), 0600)
}

func (f *installerFixture) agent() []byte {
	return f.agentBuild("v1.2.3", proto.Version)
}

func (f *installerFixture) agentBuild(version string, tunnelProto int) []byte {
	info := toJSON(f.t, map[string]any{
		"version": version, "os": f.platform, "arch": f.arch,
		"variant": "standard", "tunnel_proto": tunnelProto,
	})
	return []byte(fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nif [[ $1 == -build-info ]]; then printf '%%s\\n' '%s'; exit; fi\n%s", info, agentShim))
}

func (f *installerFixture) environ() []string {
	env := append(os.Environ(), "HOME="+f.home, "PATH="+f.shims+":"+os.Getenv("PATH"),
		"PREFIX="+f.prefix, "XDG_CONFIG_HOME="+filepath.Join(f.home, ".config"), "FIXTURE_ROOT="+f.root,
		"FIXTURE_STATE="+f.state, "REMOTE_MCP_AGENT_TOKEN=", "REMOTE_MCP_LEAK=fixture-leak", "AGENT_RELEASE_SIGNING_LEAK=fixture-leak")
	return append(env, f.environment...)
}

func (f *installerFixture) run(wantExit int, input string, args ...string) string {
	f.t.Helper()
	return f.runFrom(".", wantExit, input, args...)
}

func (f *installerFixture) runFrom(dir string, wantExit int, input string, args ...string) string {
	f.t.Helper()
	cmd := exec.CommandContext(f.t.Context(), "bash", append([]string{"./install.sh"}, args...)...)
	cmd.Dir = dir
	cmd.Env = f.environ()
	cmd.Stdin = strings.NewReader(input)
	raw, err := cmd.CombinedOutput()
	if _, exit := errors.AsType[*exec.ExitError](err); err != nil && !exit {
		f.t.Fatal(err)
	}
	out := string(raw)
	if strings.Contains(out, fixtureToken) || strings.Contains(out, "fixture-leak") {
		f.t.Fatal("installer printed a credential")
	}
	if got := cmd.ProcessState.ExitCode(); got != wantExit {
		f.t.Fatalf("install.sh %q exit = %d, want %d\n%s", args, got, wantExit, out)
	}
	return out
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	testutil.NoError(t, os.MkdirAll(path, 0700))
}

func mustWrite(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	mustMkdir(t, filepath.Dir(path))
	testutil.NoError(t, os.WriteFile(path, data, mode))
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	testutil.NoError(t, err)
	return data
}

func toJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	testutil.NoError(t, err)
	return data
}

func requireAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s should be absent: %v", path, err)
	}
}

func TestInstallerLocalLifecycle(t *testing.T) {
	f := newInstallerFixture(t, "linux")
	offline := f.offline(0600)
	tokenSource := filepath.Join(f.root, "token")
	mustWrite(t, tokenSource, []byte(fixtureToken+"\r\n"), 0400)
	f.writeConfig("fixture", filepath.Join(f.root, "CHANGE_ME"), nil)
	f.run(1, "", "--binary", offline, "--token-file", tokenSource)
	requireAbsent(t, f.binary)
	f.work = filepath.Join(f.root, "new workspace")
	f.writeConfig("fixture", f.work, nil)
	f.run(1, "", "--binary", offline, "--token-file", tokenSource)
	requireAbsent(t, f.work)
	if out := f.run(0, "", "--binary", offline, "--token-file", tokenSource, "--create-workspace", "--require-connected"); !strings.Contains(out, "connected to the Hub") || !strings.Contains(out, "enable-linger") {
		t.Fatalf("expected connection confirmation and linger guidance\n%s", out)
	}
	if data, err := os.ReadFile(tokenSource); err != nil || string(data) != fixtureToken+"\r\n" {
		t.Fatal("installer changed the source token file")
	}
	if info, err := os.Stat(f.tokenPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected a private saved credential, stat error: %v", err)
	}
	unit := filepath.Join(f.home, ".config", "systemd", "user", "ha1bara-remote-mcp-agent.service")
	contents := mustRead(t, unit)
	for _, directive := range []string{"KillMode=process", "TimeoutStopSec=15s", "NoNewPrivileges=true", "UMask=0077"} {
		testutil.Requiref(t, strings.Contains(string(contents), directive+"\n"), "missing systemd directive %q", directive)
	}
	testutil.Require(t, !strings.Contains(string(contents), "GOMEMLIMIT"), "service exports GOMEMLIMIT")
	f.state = "stale"
	f.run(3, "", "--require-connected", "--wait-timeout", "1s")
	for state, message := range map[string]string{"proto_mismatch": "protocols differ", "auth_rejected": "Hub rejected"} {
		f.state = state
		if out := f.run(1, "", "--require-connected"); !strings.Contains(out, message) {
			t.Fatal(out)
		}
	}
	f.state = "connected"
	newToken := "fixture-rotation-0123456789-0123456789"
	f.run(1, newToken, "--token-stdin")
	f.run(0, newToken+"\n", "--token-stdin", "--set-token", "--require-connected")
	workspace := filepath.Join(f.root, "other-workspace")
	mustMkdir(t, workspace)
	f.writeConfig("fixture", workspace, nil)
	f.environment = []string{"FIXTURE_MANAGED=1"}
	if out := f.run(0, "", "--wait-timeout", "0"); !strings.Contains(out, "startup_config drift") {
		t.Fatal(out)
	}
	state := agentconfig.Path(f.config, "fixture")
	mustWrite(t, state, []byte(`{"test":"retained"}`), 0600)
	f.run(0, "", "uninstall")
	requireAbsent(t, unit)
	requireAbsent(t, f.binary)
	if _, err := os.Stat(state); err != nil {
		t.Fatal("default uninstall removed managed state")
	}
	f.run(0, "", "uninstall", "--purge")
	for _, path := range []string{f.config, f.tokenPath, filepath.Dir(state)} {
		requireAbsent(t, path)
	}
}

func TestInstallerConflictAndStartupRollback(t *testing.T) {
	f := newInstallerFixture(t, "linux")
	f.run(0, fixtureToken, "--binary", f.offline(0700), "--token-stdin", "--service=none", "--wait-timeout", "0")
	oldConfig := f.config
	oldEnv := mustRead(t, f.tokenPath)
	f.config = filepath.Join(f.home, "alternate config.json")
	f.writeConfig("new-device", f.work, nil)
	f.run(1, "", "--config", f.config)
	f.environment = []string{"FIXTURE_CHECK_FAIL=1"}
	f.run(1, "replacement-0123456789-0123456789", "--config", f.config, "--replace", "--token-stdin")
	if got, err := os.ReadFile(f.tokenPath); err != nil || !bytes.Equal(oldEnv, got) {
		t.Fatal("failed preflight changed the saved token")
	}
	f.environment = nil
	f.run(0, "replacement-0123456789-0123456789", "--config", f.config, "--replace", "--token-stdin")
	f.run(0, "", "--wait-timeout", "0") // Adopt the alternate config and unmanaged service.
	f.run(0, "", "uninstall", "--purge")
	requireAbsent(t, f.config)
	if _, err := os.Stat(oldConfig); err != nil {
		t.Fatal("purging the new installation removed its prior config")
	}
}

func TestInstallerExplicitRotationRepairsCorruptCredential(t *testing.T) {
	f := newInstallerFixture(t, "linux")
	f.run(0, fixtureToken, "--binary", f.offline(0600), "--token-stdin", "--wait-timeout", "0")
	corrupt := []byte("invalid saved credential\n")
	mustWrite(t, f.tokenPath, corrupt, 0600)
	const newToken = "fixture-rotation-0123456789-0123456789"
	f.run(1, newToken, "--token-stdin")
	testutil.NoError(t, os.Chmod(f.tokenPath, 0644))
	f.run(1, newToken, "--set-token", "--token-stdin", "--wait-timeout", "0")
	testutil.NoError(t, os.Chmod(f.tokenPath, 0600))
	f.environment = []string{"FIXTURE_SERVICE_FAIL=1"}
	if out := f.run(1, newToken, "--set-token", "--token-stdin", "--wait-timeout", "0"); !strings.Contains(out, "fixture service failure") {
		t.Fatalf("rotation failed before exercising rollback: %s", out)
	}
	if got, err := os.ReadFile(f.tokenPath); err != nil || !bytes.Equal(corrupt, got) {
		t.Fatalf("failed service setup did not restore the previous credential file: %v", err)
	}
	f.environment = nil
	f.run(0, newToken, "--set-token", "--token-stdin", "--require-connected")
	if got, err := os.ReadFile(f.tokenPath); err != nil || string(got) != "REMOTE_MCP_AGENT_TOKEN=\""+newToken+"\"\n" {
		t.Fatalf("successful rotation did not replace the damaged credential: %v", err)
	}
}

func TestInstallerRollbackPreservesFailedBackup(t *testing.T) {
	f := newInstallerFixture(t, "linux")
	offline := f.offline(0600)
	f.run(0, fixtureToken, "--binary", offline, "--token-stdin", "--service=none", "--wait-timeout", "0")

	oldToken := mustRead(t, f.tokenPath)
	oldBinary := mustRead(t, f.binary)
	mustWrite(t, offline, f.agentBuild("v2.3.4", proto.Version), 0600)

	realMV, err := exec.LookPath("mv")
	testutil.NoError(t, err)
	mustWrite(t, filepath.Join(f.shims, "mv"), []byte(rollbackMVShim), 0700)
	f.environment = []string{
		"FIXTURE_REAL_MV=" + realMV,
		"FIXTURE_RECORD=" + filepath.Join(filepath.Dir(f.config), "install.json"),
		"FIXTURE_TOKEN=" + f.tokenPath,
	}
	const newToken = "replacement-0123456789-0123456789"
	out := f.run(37, newToken, "--binary", offline, "--set-token", "--token-stdin", "--service=none", "--wait-timeout", "0")
	testutil.Requiref(t, strings.Contains(out, "fixture publish failure"), "did not reach the intended failure: %s", out)
	if got, err := os.ReadFile(f.binary); err != nil || !bytes.Equal(got, oldBinary) {
		t.Fatalf("rollback did not restore the binary: %v", err)
	}

	var stages []string
	for _, dir := range []string{filepath.Dir(f.binary), filepath.Dir(f.tokenPath)} {
		entries, err := os.ReadDir(dir)
		testutil.NoError(t, err)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".remote-mcp-stage.") {
				stages = append(stages, filepath.Join(dir, entry.Name()))
			}
		}
	}
	if len(stages) != 1 || filepath.Dir(stages[0]) != filepath.Dir(f.tokenPath) {
		t.Fatalf("expected only the credential backup to remain, got %v; output: %s", stages, out)
	}
	backup := stages[0]
	if got, err := os.ReadFile(backup); err != nil || !bytes.Equal(got, oldToken) {
		t.Fatalf("credential backup contents changed: %v", err)
	}
	if info, err := os.Stat(backup); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("credential backup is not private: %v", err)
	}
	if !strings.Contains(out, "Could not restore "+f.tokenPath+". Backup retained at "+backup+".") {
		t.Fatalf("missing credential backup location: %s", out)
	}
}

func TestInstallerAndroidServiceOptIn(t *testing.T) {
	f := newInstallerFixture(t, "android")
	serviceDir := filepath.Join(f.prefix, "var", "service", "ha1bara-remote-mcp-agent")
	f.run(0, fixtureToken, "--binary", f.offline(0600), "--token-stdin", "--wait-timeout", "0")
	requireAbsent(t, serviceDir)
	if out := f.run(0, "", "--service=termux-services", "--require-connected"); !strings.Contains(out, "Termux:Boot") {
		t.Fatal(out)
	}
	run, err := os.ReadFile(filepath.Join(serviceDir, "run"))
	if err != nil || strings.Contains(string(run), "GOMEMLIMIT") || !strings.Contains(string(run), "AGENT_RELEASE_SIGNING_") {
		t.Fatalf("unexpected runit script: %v\n%s", err, run)
	}
	f.run(1, "", "--wait-timeout", "0") // Default must not take over an existing termux-services install.
	f.run(0, "", "uninstall")
	requireAbsent(t, serviceDir)
}

func TestInstallerAndroidProtectsRunitPaths(t *testing.T) {
	f := newInstallerFixture(t, "android")
	source := filepath.Join(f.prefix, "var", "service", "ha1bara-remote-mcp-agent", "down")
	mustWrite(t, source, []byte(fixtureToken), 0600)
	f.run(1, "", "--binary", f.offline(0600), "--service=termux-services", "--token-file", source)
	if data, err := os.ReadFile(source); err != nil || string(data) != fixtureToken {
		t.Fatal("Termux installation changed the source token")
	}
	requireAbsent(t, f.binary)
}

func TestInstallerAndroidDirectBootRunLock(t *testing.T) {
	f := newInstallerFixture(t, "android")
	// Map the Android device storage prefix to an isolated Linux fixture.
	script := mustRead(t, "install.sh")
	root := filepath.Join(f.root, "data", "local")
	mustWrite(t, filepath.Join(f.root, "install.sh"), bytes.ReplaceAll(script, []byte("/data/local/"), []byte(root+"/")), 0600)
	f.config = filepath.Join(root, "rmcp", "agent.json")
	f.writeConfig("fixture", f.work, nil)
	args := []string{"--config", f.config, "--binary", f.offline(0600), "--token-stdin", "--wait-timeout", "0"}
	state := agentconfig.Path(f.config, "fixture")
	lock := filepath.Join(filepath.Dir(f.config), ".remote-mcp-run", fmt.Sprintf("%x.lock", sha256.Sum256([]byte(state))))
	mustWrite(t, lock, nil, 0600)
	file, err := os.Open(lock)
	testutil.NoError(t, err)
	defer file.Close()
	whileRunning := func(input string, options ...string) {
		t.Helper()
		testutil.NoError(t, unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		if out := f.runFrom(f.root, 1, input, options...); !strings.Contains(out, "Agent is still running") {
			t.Fatalf("installer missed the Direct Boot lock: %s", out)
		}
		testutil.NoError(t, unix.Flock(int(file.Fd()), unix.LOCK_UN))
	}
	whileRunning(fixtureToken, args...)
	requireAbsent(t, f.binary)
	f.runFrom(f.root, 0, fixtureToken, args...)
	whileRunning("", "--wait-timeout", "0")
	whileRunning("", "uninstall", "--purge")
	f.runFrom(f.root, 0, "", "uninstall", "--purge")
	requireAbsent(t, lock)
}

func requireOnlineTools(t *testing.T) {
	t.Helper()
	for _, name := range []string{"curl", "gzip", "openssl"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("online installer dependency: %v", err)
		}
	}
	if output, err := exec.Command("openssl", "version").Output(); err != nil || !bytes.HasPrefix(output, []byte("OpenSSL 3.")) {
		t.Skip("online first install requires OpenSSL 3.x for signature verification")
	}
}

func TestInstallerSignedRelease(t *testing.T) {
	requireOnlineTools(t)
	for _, tc := range []struct {
		name     string
		wantExit int
		requests []string
	}{
		{"good", 0, []string{"index", "manifest", "asset"}},
		{"wrong_signature", 1, []string{"index", "manifest"}},
		{"missing_trust", 1, []string{"index", "manifest"}},
		{"wrong_index_schema", 1, []string{"index"}},
		{"wrong_manifest_schema", 1, []string{"index", "manifest"}},
		{"wrong_manifest_hash", 1, []string{"index", "manifest"}},
		{"wrong_origin", 1, nil},
		{"oversized_decoded_asset", 1, []string{"index", "manifest", "asset"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInstallerFixture(t, "linux")
			asset := f.agent()
			baseURL, verifyKey, requests := f.serveRelease(tc.name, asset, "v1.2.3", proto.Version)
			if tc.name == "wrong_origin" {
				f.writeConfig("fixture", f.work, []string{"https://elsewhere.example"})
			}
			args := []string{"--service=none", "--release-base-url", baseURL, "--version", "v1.2.3", "--token-stdin", "--wait-timeout", "0"}
			if tc.name != "missing_trust" {
				args = append(args, "--verify-key", verifyKey)
			}
			f.run(tc.wantExit, fixtureToken, args...)
			if got := requests(); !slices.Equal(got, tc.requests) {
				t.Fatalf("HTTP request sequence = %v, want %v", got, tc.requests)
			}
			if tc.wantExit == 0 {
				installed, err := os.ReadFile(f.binary)
				testutil.Requiref(t, err == nil && bytes.Equal(installed, asset), "installed bytes differ from verified release: %v", err)
			} else {
				requireAbsent(t, f.binary)
			}
		})
	}
}

func TestHubInstallerRunsFromDownloads(t *testing.T) {
	requireOnlineTools(t)
	if _, err := exec.LookPath("script"); err != nil {
		t.Skip("installer wizard requires a pseudo-terminal for the test")
	}
	f := newInstallerFixture(t, "linux")
	const version = "v1.2.10"
	nextProto := proto.Version + 1
	asset := f.agentBuild(version, nextProto)
	baseURL, key, requests := f.serveRelease("latest", asset, version, nextProto)
	downloads := writeHubInstaller(t, f.root, baseURL, key, nextProto)
	testutil.NoError(t, os.Remove(f.config))
	workspace := filepath.Join(f.root, "wizard workspace")
	roots := []string{f.work}
	mustWrite(t, filepath.Join(downloads, "agent.json"), []byte(`{"device_id":"fixture","hub_ws_url":"wss://hub.example/agent/connect","workspace":"CHANGE_ME","token_env":"REMOTE_MCP_AGENT_TOKEN"}`), 0600)
	output := f.runWizard(downloads, [][2]string{
		{"Absolute workspace directory: ", workspace},
		{"Additional allowed roots as a JSON string array (Enter for []): ", string(toJSON(t, roots))},
		{"Workspace does not exist. Create it? [y/N] ", "y"},
		{"Service mode (systemd/none) [systemd]: ", ""},
		{"Device token: ", fixtureToken},
	})
	if strings.Contains(output, fixtureToken) || !strings.Contains(output, "connected to the Hub") {
		t.Fatal("wizard printed the credential or failed to confirm the connection")
	}
	online := requests()
	if !slices.Equal(online, []string{"index", "manifest", "asset"}) {
		t.Fatalf("wizard selected the wrong release, HTTP requests: %v", online)
	}
	if data, err := os.ReadFile(f.binary); err != nil || !bytes.Equal(data, asset) {
		t.Fatalf("installed payload does not match selected release: %v", err)
	}
	var config struct {
		Workspace string `json:"workspace"`
		Files     struct {
			AllowedRoots []string `json:"allowed_roots"`
		} `json:"files"`
	}
	data := mustRead(t, f.config)
	if err := json.Unmarshal(data, &config); err != nil || config.Workspace != workspace || !slices.Equal(config.Files.AllowedRoots, roots) {
		t.Fatalf("wizard did not publish the generated config: %+v, %v", config, err)
	}
	unit := filepath.Join(f.home, ".config", "systemd", "user", "ha1bara-remote-mcp-agent.service")
	if unit, err := os.ReadFile(unit); err != nil || !strings.Contains(string(unit), "KillMode=process\n") {
		t.Fatalf("standalone installer did not install the embedded unit: %v", err)
	}
	// Explicit offline and rotation paths must leave the release source untouched.
	f.runFrom(downloads, 0, fixtureToken, "--set-token", "--token-stdin", "--wait-timeout", "0")
	f.runFrom(downloads, 0, fixtureToken, "--binary", f.binary, "--token-stdin", "--wait-timeout", "0")
	if got := requests(); !slices.Equal(got, online) {
		t.Fatalf("a local operation reached the online source: %v", got)
	}
}

func TestHubInstallerExplicitTrustOverride(t *testing.T) {
	requireOnlineTools(t)
	f := newInstallerFixture(t, "linux")
	baseURL, key, requests := f.serveRelease("good", f.agent(), "v1.2.3", proto.Version)
	_, wrongKey, _ := f.serveRelease("good", f.agent(), "v1.2.3", proto.Version)
	// serveRelease uses the same httptest certificate for both local servers.
	downloads := writeHubInstaller(t, f.root, "https://default.invalid/repo", wrongKey, proto.Version)
	f.runFrom(downloads, 1, fixtureToken, "--release-base-url", baseURL, "--service=none", "--token-stdin", "--non-interactive")
	requireAbsent(t, f.binary)
	f.runFrom(downloads, 0, fixtureToken, "--release-base-url", baseURL, "--verify-key", key,
		"--service=none", "--token-stdin", "--non-interactive", "--wait-timeout", "0")
	if got := requests(); !slices.Equal(got, []string{"index", "manifest", "index", "manifest", "asset"}) {
		t.Fatalf("explicit source and key did not override injected values: %v", got)
	}
}

func writeHubInstaller(t *testing.T, root, baseURL, key string, tunnelProto int) string {
	t.Helper()
	verifier, err := agentrelease.NewVerifier([]string{key})
	testutil.NoError(t, err)
	source, err := agentrelease.NewSource(baseURL, agentrelease.SourceOptions{ExpectedTunnelProto: tunnelProto, Verifier: verifier})
	testutil.NoError(t, err)
	name, script, err := installer.Render("linux", source)
	testutil.NoError(t, err)
	const marker = "tunnel_proto=%d # RMCP_INSTALL_PROTO"
	text := strings.Replace(script, fmt.Sprintf(marker, proto.Version), fmt.Sprintf(marker, tunnelProto), 1)
	dir := filepath.Join(root, "downloads")
	mustWrite(t, filepath.Join(dir, name), []byte(text), 0600)
	return dir
}

func (f *installerFixture) runWizard(dir string, answers [][2]string) string {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.t.Context(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "script", "-qefc", "bash install.sh", "/dev/null")
	cmd.Dir, cmd.Env = dir, append(f.environ(), "SHELL=/bin/bash")
	stdin, err := cmd.StdinPipe()
	testutil.NoError(f.t, err)
	stdout, err := cmd.StdoutPipe()
	testutil.NoError(f.t, err)
	testutil.NoError(f.t, cmd.Start())
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = stdin.Close()
			_ = cmd.Wait()
		}
	}()
	var transcript strings.Builder
	reader := bufio.NewReader(stdout)
	for _, step := range answers {
		for !strings.HasSuffix(transcript.String(), step[0]) {
			char, err := reader.ReadByte()
			if err != nil {
				f.t.Fatalf("installer did not prompt for %q: %v\n%s", step[0], err, strings.ReplaceAll(transcript.String(), fixtureToken, "[redacted]"))
			}
			transcript.WriteByte(char)
		}
		if _, err := io.WriteString(stdin, step[1]+"\n"); err != nil {
			f.t.Fatal(err)
		}
	}
	if _, err := io.Copy(&transcript, reader); err != nil {
		f.t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		f.t.Fatalf("wizard failed: %v\n%s", err, strings.ReplaceAll(transcript.String(), fixtureToken, "[redacted]"))
	}
	return transcript.String()
}

func (f *installerFixture) serveRelease(scenario string, asset []byte, version string, tunnelProto int) (url, verifyKey string, requests func() []string) {
	t := f.t
	t.Helper()
	entry := agentrelease.Asset{
		OS: f.platform, Arch: f.arch, Variant: "standard", Path: f.platform + "/" + f.arch + "/agent",
		Size: int64(len(asset)), SHA256: fmt.Sprintf("%x", sha256.Sum256(asset)),
	}
	key, private, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoError(t, err)
	claim, err := agentrelease.AssetClaim(version, tunnelProto, entry)
	testutil.NoError(t, err)
	signature := ed25519.Sign(private, claim)
	if scenario == "wrong_signature" {
		signature[0] ^= 1
	}
	entry.Signatures = []agentrelease.Signature{{KeyID: agentrelease.KeyID(key), Sig: base64.RawURLEncoding.EncodeToString(signature)}}
	published := time.Unix(1, 0).UTC()
	manifestSchema := agentrelease.SchemaVersion
	if scenario == "wrong_manifest_schema" {
		manifestSchema++
	}
	manifest := toJSON(t, agentrelease.Manifest{
		Schema: manifestSchema, Version: version, Commit: strings.Repeat("a", 40), TunnelProto: tunnelProto,
		Assets: []agentrelease.Asset{entry}, PublishedAt: published,
	})
	manifestHash := fmt.Sprintf("%x", sha256.Sum256(manifest))
	if scenario == "wrong_manifest_hash" {
		manifestHash = strings.Repeat("0", 64)
	}
	release := agentrelease.IndexEntry{
		Version: version, PublishedAt: published, TunnelProto: tunnelProto,
		ManifestPath: version + "/release.json", ManifestSHA256: manifestHash, ManifestSize: int64(len(manifest)),
		Targets: []string{entry.TargetKey()},
	}
	releases := []agentrelease.IndexEntry{release}
	if scenario == "latest" {
		for _, name := range []string{"v7.0.0-rc.1", "v3.0.0", "v2.0.0", "v1.2.9"} {
			other := release
			other.Version, other.ManifestPath = name, name+"/release.json"
			switch name {
			case "v7.0.0-rc.1":
				other.Prerelease = true
			case "v3.0.0":
				other.TunnelProto++
			case "v2.0.0":
				other.Targets = []string{"windows/amd64/standard"}
			}
			releases = append(releases, other)
		}
	}
	indexSchema := agentrelease.SchemaVersion
	if scenario == "wrong_index_schema" {
		indexSchema++
	}
	idx := toJSON(t, agentrelease.Index{Schema: indexSchema, GeneratedAt: published, Releases: releases})
	var zipped bytes.Buffer
	compress := gzip.NewWriter(&zipped)
	if scenario == "oversized_decoded_asset" {
		asset = append(slices.Clone(asset), bytes.Repeat([]byte{'x'}, 65<<10)...)
	}
	if _, err := compress.Write(asset); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, compress.Close())
	var mutex sync.Mutex
	var hits []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var key string
		var response []byte
		switch r.URL.Path {
		case "/repo/index.json":
			key, response = "index", idx
		case "/repo/" + version + "/release.json":
			key, response = "manifest", manifest
		case "/repo/" + version + "/" + entry.Path:
			key, response = "asset", zipped.Bytes()
			if r.Header.Get("Accept-Encoding") != "gzip" {
				t.Error("asset request did not negotiate gzip")
			}
			w.Header().Set("Content-Encoding", "gzip")
		default:
			http.NotFound(w, r)
			return
		}
		mutex.Lock()
		hits = append(hits, key)
		mutex.Unlock()
		_, _ = w.Write(response)
	}))
	t.Cleanup(server.Close)
	cert := filepath.Join(t.TempDir(), "test-ca.pem")
	mustWrite(t, cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	t.Setenv("CURL_CA_BUNDLE", cert)
	return server.URL + "/repo", "ed25519:" + base64.RawURLEncoding.EncodeToString(key), func() []string {
		mutex.Lock()
		defer mutex.Unlock()
		return slices.Clone(hits)
	}
}

const rollbackMVShim = `#!/usr/bin/env bash
set -euo pipefail
if [[ $# == 4 && $1 == -fT && $2 == -- ]]; then
  if [[ ! -e $FIXTURE_ROOT/rollback-started && $4 == "$FIXTURE_RECORD" ]]; then
    touch "$FIXTURE_ROOT/rollback-started"
    printf '%s\n' 'fixture publish failure' >&2
    exit 37
  fi
  if [[ -e $FIXTURE_ROOT/rollback-started && $4 == "$FIXTURE_TOKEN" ]]; then
    printf '%s\n' 'fixture restore failure' >&2
    exit 1
  fi
fi
exec "$FIXTURE_REAL_MV" "$@"
`

const systemctlShim = `#!/usr/bin/env bash
set -euo pipefail
[[ $1 == --user ]]
shift
case $1 in
  show|show-environment|daemon-reload) ;;
  enable|start)
    if [[ ${FIXTURE_SERVICE_FAIL-} == 1 && $1 == enable && $2 == --now ]]; then
      printf '%s\n' 'fixture service failure' >&2
      exit 1
    fi
    touch "$FIXTURE_ROOT/active"
    if [[ $FIXTURE_STATE != stale ]]; then
      date +%s%N > "$FIXTURE_ROOT/boot"
    fi
    ;;
  is-enabled|is-active) [[ -f $FIXTURE_ROOT/active ]] ;;
  stop|disable) rm -f "$FIXTURE_ROOT/active" ;;
  *) exit 1 ;;
esac
`

const runitShim = `#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == -w ]]; then shift 2; fi
case $1 in
  status)
    [[ -f $2/run ]]
    if [[ -f $FIXTURE_ROOT/active ]]; then echo 'run:'; else echo 'down:'; fi
    ;;
  up) touch "$FIXTURE_ROOT/active"; date +%s%N > "$FIXTURE_ROOT/boot" ;;
  down|exit) rm -f "$FIXTURE_ROOT/active" ;;
  *) exit 1 ;;
esac
`

const agentShim = `
[[ -z ${REMOTE_MCP_LEAK-} && -z ${AGENT_RELEASE_SIGNING_LEAK-} ]]
if [[ $1 == config && $2 == check && $3 == -config && $5 == --json ]]; then
  if [[ ${FIXTURE_CHECK_FAIL-} == 1 || -z ${REMOTE_MCP_AGENT_TOKEN-} ]]; then
    printf '%s\n' '{"ok":false,"errors":["fixture check failure"]}'
    exit 1
  fi
  jq --arg path "$4" --arg managed "${FIXTURE_MANAGED-}" '{ok: true, config_path: $path, device_id, state_dir: "", has_managed_config: ($managed == "1"), can_update: true, errors: [], warnings: []}' "$4"
elif [[ $1 == status && $2 == -config && $4 == --json ]]; then
  [[ -z ${REMOTE_MCP_AGENT_TOKEN-} ]]
  if [[ ! -f $FIXTURE_ROOT/boot ]]; then
    printf '%s\n' '{"running":false,"status":null}'
    exit
  fi
  running=false
  if [[ -f $FIXTURE_ROOT/active ]]; then running=true; fi
  boot=$(< "$FIXTURE_ROOT/boot")
  saved=$HOME/.config/ha1bara-remote-mcp/agent.env
  hash=none
  if [[ -f $saved ]]; then
    . "$saved"
    hash=$(printf '%s' "$REMOTE_MCP_AGENT_TOKEN" | sha256sum)
    hash=${hash%% *}
  fi
  state=$FIXTURE_STATE
  if [[ $state == stale ]]; then state=connected; fi
  jq --argjson running "$running" --arg boot "$boot" --arg hash "$hash" --arg state "$state" '
    {running: $running, status: {device_id, hub_ws_url, boot_id: $boot, token_hash: $hash, state: $state, conn_id: 1}}' "$3"
else
  exit 2
fi
`
