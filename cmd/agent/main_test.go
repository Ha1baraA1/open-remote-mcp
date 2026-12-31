//go:build linux || windows || darwin

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func requireNoLocalState(t *testing.T, statePath string) {
	t.Helper()
	primary, err := agentconfig.PrimaryRunLockPath(statePath)
	testutil.NoError(t, err)
	for _, path := range []string{filepath.Dir(statePath), primary} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected local state or lock at %q: %v", path, err)
		}
	}
}

func TestResetRejectsIdentityBeforeCreatingLocks(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	testutil.NoError(t, os.WriteFile(configPath, []byte(`{"device_id":"pc"}`), 0600))
	checked := false
	code := resetManagedConfig([]string{"-config", configPath}, io.Discard, io.Discard, func() error {
		checked = true
		return errors.New("disallowed user")
	})
	testutil.Requiref(t, code == 1 && checked, "reset exit code = %d, identity checked = %v", code, checked)
	requireNoLocalState(t, agentconfig.Path(configPath, "pc"))
}

func TestValidateResetIdentity(t *testing.T) {
	for _, tc := range []struct {
		platform string
		euid     int
		valid    bool
	}{
		{"linux", 1000, true},
		{"darwin", 501, true},
		{"android", 10001, true},
		{"windows", -1, true},
		{"linux", 0, false},
		{"darwin", 0, false},
		{"android", 0, false},
	} {
		err := validateResetIdentity(tc.platform, tc.euid)
		if (err == nil) != tc.valid {
			t.Errorf("validateResetIdentity(%s, %d) = %v, want valid %v", tc.platform, tc.euid, err, tc.valid)
		}
	}
}

func TestResetRejectsMissingDeviceBeforeCreatingLocks(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.json")
	testutil.NoError(t, os.WriteFile(configPath, []byte(`{}`), 0600))
	if code := run(t.Context(), []string{"config", "reset", "-config", configPath}, io.Discard, io.Discard); code != 1 {
		t.Fatalf("reset exit code = %d, want 1", code)
	}
	requireNoLocalState(t, agentconfig.Path(configPath, ""))
}

func resetFixture(t *testing.T) (string, string, *agentconfig.Store) {
	t.Helper()
	if validateResetIdentity(runtime.GOOS, os.Geteuid()) != nil {
		t.Skip("reset rejects root")
	}
	configPath, statePath := localConfig(t, `{"device_id":"pc"}`)
	return configPath, statePath, testConfigStore(t, statePath)
}

func testConfigStore(t *testing.T, statePath string) *agentconfig.Store {
	t.Helper()
	store, err := agentconfig.Open(statePath, func(string) bool { return false }, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func initTestStatus(t *testing.T, store *agentconfig.Store) (*agentconfig.AgentLocalStatus, error) {
	return store.InitStatus(t.Context(), "pc", "ws://127.0.0.1:8081/agent/connect", strings.Repeat("a", 64), time.Now())
}

func TestResetKeepsStatusAndInstance(t *testing.T) {
	configPath, statePath, store := resetFixture(t)
	record := []byte(`{"saved":"managed config"}`)
	testutil.NoError(t, store.Write(t.Context(), nil, record))
	saved, err := initTestStatus(t, store)
	testutil.NoError(t, err)
	args := []string{"config", "reset", "-config", configPath}
	release, err := agentconfig.Hold(statePath)
	testutil.NoError(t, err)
	busyCode := run(t.Context(), args, io.Discard, io.Discard)
	release()
	testutil.Requiref(t, busyCode == 1, "reset with a held run lock = %d, want 1", busyCode)
	stillPresent, err := store.Read()
	testutil.Requiref(t, err == nil && bytes.Equal(stillPresent, record), "reset with a held run lock changed the record: %q, %v", stillPresent, err)
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("reset with incomplete startup config = %d: %s", code, &stderr)
	}
	backups, err := filepath.Glob(statePath + ".bak-*")
	testutil.Requiref(t, err == nil && len(backups) == 1, "expected one managed configuration backup, got %v, %v", backups, err)
	backup, err := os.ReadFile(backups[0])
	testutil.Requiref(t, err == nil && bytes.Equal(backup, record), "backup = %q, %v", backup, err)
	if remaining, err := store.Read(); err != nil || remaining != nil {
		t.Fatalf("managed record after reset = %q, %v", remaining, err)
	}
	after, err := store.ReadStatus()
	if err != nil || after == nil || after.InstanceID != saved.InstanceID || after.BootID != saved.BootID {
		t.Fatalf("status changed after reset: %+v, %v", after, err)
	}
}

func TestResetRepairsCorruptStatusWithoutRemovingManagedConfig(t *testing.T) {
	configPath, statePath, store := resetFixture(t)
	managed := []byte(`{"settings":"managed"}`)
	testutil.NoError(t, store.Write(t.Context(), nil, managed))
	if _, err := initTestStatus(t, store); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(filepath.Dir(statePath), "status.json")
	damaged := []byte(`{"version":1,"device_id":"pc"`)
	testutil.NoError(t, os.WriteFile(statusPath, damaged, 0600))
	if _, err := initTestStatus(t, store); err == nil {
		t.Fatal("start accepted a corrupt receipt")
	}
	args := []string{"config", "reset", "--repair-status", "-config", configPath}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), args, &stdout, &stderr); code != 0 {
		t.Fatalf("request to repair a corrupt receipt = %d: %s", code, &stderr)
	}
	backups, err := filepath.Glob(statusPath + ".bak-*")
	if err != nil || len(backups) != 1 || !strings.Contains(stdout.String(), backups[0]) {
		t.Fatalf("expected a reported status backup, got %v, %v, %s", backups, err, &stdout)
	}
	if saved, err := os.ReadFile(backups[0]); err != nil || !bytes.Equal(saved, damaged) {
		t.Fatalf("corrupt status backup = %q, %v", saved, err)
	}
	if have, err := store.Read(); err != nil || !bytes.Equal(have, managed) {
		t.Fatalf("managed config after status repair = %q, %v", have, err)
	}
	if saved, err := store.ReadStatus(); err != nil || saved != nil {
		t.Fatalf("status after repair = %+v, %v", saved, err)
	}
	boot, err := initTestStatus(t, store)
	testutil.Requiref(t, err == nil, "start after status repair: %v", err)
	if code := run(t.Context(), args, io.Discard, &stderr); code != 0 {
		t.Fatalf("repair with a healthy receipt = %d: %s", code, &stderr)
	}
	if current, err := store.ReadStatus(); err != nil || current == nil || *current != *boot {
		t.Fatalf("repair modified a healthy receipt: %+v, %v", current, err)
	}
}

func TestStatusRepairPreservesUntrustedAndFutureReceipts(t *testing.T) {
	for name, original := range map[string][]byte{
		"future version":   []byte(`{"version":2,"future_field":true}`),
		"different device": []byte(`{"version":1,"device_id":"another-device"}`),
		"hard link":        []byte(`invalid JSON`),
	} {
		t.Run(name, func(t *testing.T) {
			configPath, statePath, store := resetFixture(t)
			if _, err := initTestStatus(t, store); err != nil {
				t.Fatal(err)
			}
			statusPath := filepath.Join(filepath.Dir(statePath), "status.json")
			testutil.NoError(t, os.WriteFile(statusPath, original, 0600))
			if name == "hard link" {
				testutil.NoError(t, os.Link(statusPath, filepath.Join(filepath.Dir(statePath), "alias")))
			}
			args := []string{"config", "reset", "--repair-status", "-config", configPath}
			if code := run(t.Context(), args, io.Discard, io.Discard); code != 1 {
				t.Fatalf("repair exit code = %d", code)
			}
			if got, err := os.ReadFile(statusPath); err != nil || !bytes.Equal(got, original) {
				t.Fatalf("original status changed: %q, %v", got, err)
			}
			if backups, err := filepath.Glob(statusPath + ".bak-*"); err != nil || len(backups) != 0 {
				t.Fatalf("unexpected repair backups: %v, %v", backups, err)
			}
		})
	}
}

func TestBuildInfoAndVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-version"}, &stdout, &stderr); code != 0 || stdout.String() != buildinfo.Version+"\n" || stderr.Len() != 0 {
		t.Fatalf("-version = %d, stdout %q, stderr %q", code, &stdout, &stderr)
	}
	stdout.Reset()
	if code := run(t.Context(), []string{"-build-info"}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("-build-info = %d, stderr %q", code, &stderr)
	}
	want, err := json.Marshal(agentBuildInfo{buildinfo.Version, runtime.GOOS, runtime.GOARCH, buildinfo.Variant, proto.Version})
	testutil.NoError(t, err)
	if !bytes.Equal(bytes.TrimSpace(stdout.Bytes()), want) {
		t.Fatalf("-build-info output = %s, want %s", &stdout, want)
	}
}

func TestStatusProbesExistingLocksWithoutCreatingFiles(t *testing.T) {
	configPath, statePath := localConfig(t, `{"device_id":"pc"}`)
	assertStatus := func(wantRunning bool) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(t.Context(), []string{"status", "-config", configPath, "--json"}, &stdout, &stderr); code != 0 {
			t.Fatalf("status = %d, stderr %q", code, &stderr)
		}
		var output map[string]json.RawMessage
		testutil.NoError(t, json.Unmarshal(stdout.Bytes(), &output))
		path, err := json.Marshal(configPath)
		testutil.NoError(t, err)
		if len(output) != 3 || string(output["config_path"]) != string(path) ||
			string(output["running"]) != strconv.FormatBool(wantRunning) || string(output["status"]) != "null" {
			t.Fatalf("unexpected status output %s (running = %t)", &stdout, wantRunning)
		}
	}
	assertStatus(false)
	requireNoLocalState(t, statePath)

	release, err := agentconfig.Hold(statePath)
	testutil.NoError(t, err)
	func() {
		defer release()
		assertStatus(true)
	}()
	assertStatus(false)
}

func TestConfigCheckReportsJSONWithoutTakingRunLock(t *testing.T) {
	if validateResetIdentity(runtime.GOOS, os.Geteuid()) != nil {
		t.Skip("config check rejects root")
	}
	t.Setenv("REMOTE_MCP_AGENT_TOKEN", "short")
	configData, err := json.Marshal(map[string]string{
		"workspace": t.TempDir(), "token_env": "REMOTE_MCP_AGENT_TOKEN",
		"hub_ws_url": "ws://127.0.0.1:8081/agent/connect", "device_id": "pc",
	})
	testutil.NoError(t, err)
	configPath, statePath := localConfig(t, string(configData))
	release, err := agentconfig.Hold(statePath)
	testutil.NoError(t, err)
	defer release()

	args := []string{"config", "check", "-config", configPath, "--json"}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), args, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "at least 32 bytes") {
		t.Fatalf("invalid token result = %d, stdout %s, stderr %s", code, &stdout, &stderr)
	}
	stdout.Reset()
	if code := run(t.Context(), append(args, "--skip-token"), &stdout, &stderr); code != 0 {
		t.Fatalf("config check with held run lock = %d, stdout %s, stderr %s", code, &stdout, &stderr)
	}
	var fields map[string]json.RawMessage
	testutil.NoError(t, json.Unmarshal(stdout.Bytes(), &fields))
	want := []string{"ok", "config_path", "device_id", "state_dir", "has_managed_config", "can_update", "errors", "warnings"}
	for _, name := range want {
		if _, ok := fields[name]; !ok {
			t.Fatalf("config check is missing field %q: %s", name, &stdout)
		}
	}
	if len(fields) != len(want) || string(fields["ok"]) != "true" ||
		string(fields["has_managed_config"]) != "false" || string(fields["errors"]) != "[]" {
		t.Fatalf("unexpected config check output: %s", &stdout)
	}
	if _, err := os.Lstat(filepath.Dir(statePath)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config check created state directory or could not check it: %v", err)
	}
}

func localConfig(t *testing.T, content string) (configPath, statePath string) {
	t.Helper()
	configPath = filepath.Join(t.TempDir(), "agent.json")
	testutil.NoError(t, os.WriteFile(configPath, []byte(content), 0600))
	configPath, err := filepath.EvalSymlinks(configPath)
	testutil.NoError(t, err)
	statePath = agentconfig.Path(configPath, "pc")
	primary, err := agentconfig.PrimaryRunLockPath(statePath)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(primary) })
	return configPath, statePath
}
