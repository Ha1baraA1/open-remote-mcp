package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func TestWindowsAgentConfigPermissions(t *testing.T) {
	user, err := winsec.AgentUserSID()
	if err != nil {
		t.Skipf("Agent identity unavailable: %v", err)
	}
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	path := filepath.Join(base, "agent.json")
	raw, err := json.Marshal(config.AgentConfig{
		DeviceID: "acl-test", HubWSURL: "ws://127.0.0.1:8081/agent/connect", TokenEnv: "AGENT_TOKEN",
		ManagedConfig: config.ManagedConfig{Workspace: workspace},
	})
	testutil.NoError(t, err)
	testutil.NoError(t, os.WriteFile(path, raw, 0600))
	private := "D:P(A;;FA;;;SY)(A;;FA;;;" + user.String() + ")"
	for _, tc := range []struct {
		name, descriptor string
		wantError        bool
	}{
		{"everyone can read", private + "(A;;GR;;;WD)", false},
		{"everyone can write", private + "(A;;GW;;;WD)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.descriptor)
			testutil.NoError(t, err)
			dacl, _, err := sd.DACL()
			testutil.NoError(t, err)
			testutil.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
			if _, err := config.LoadAgent(path); (err != nil) != tc.wantError {
				t.Fatalf("LoadAgent: %v, want error %v", err, tc.wantError)
			}
		})
	}
}

func TestWindowsAgentExecutorPolicyInstall(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	testutil.NoError(t, os.MkdirAll(ws, 0755))
	cfgPath := filepath.Join(base, "agent.json")
	testutil.NoError(t, os.WriteFile(cfgPath, []byte(`{}`), 0600))
	secret := filepath.Join(ws, "dyn.txt")
	testutil.NoError(t, os.WriteFile(secret, []byte("hello"), 0600))

	files := testFileExecutor(t, executor.Config{Workspace: ws, RequiredProtectedPaths: []string{cfgPath}})

	// Log directory inside allowed_roots must be rejected.
	testutil.Require(t, files.InsideAllowedRoots(strings.ToLower(filepath.Join(ws, "logs"))), "InsideAllowedRoots did not match workspace subdirectory")
	testutil.Require(t, !files.InsideAllowedRoots(filepath.Join(base, "logs")), "InsideAllowedRoots matched directory outside workspace")

	// Installing a policy with deny_paths must immediately block read_file.
	checkFileAccess(t, files, "dyn.txt", false)
	prepared, err := files.Prepare(executor.Config{Workspace: ws, RequiredProtectedPaths: []string{cfgPath}, DenyPaths: []string{secret}}, false)
	testutil.Requiref(t, err == nil, "Prepare failed: %v", err)
	prepared.Install()
	checkFileAccess(t, files, "dyn.txt", true)
}

func TestWindowsManagedConfigMissingPathInShortNameAllowedRoot(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	root := filepath.Join(base, "a sufficiently long allowed directory name")
	for _, dir := range []string{workspace, root} {
		testutil.NoError(t, os.Mkdir(dir, 0700))
	}
	ptr, err := windows.UTF16PtrFromString(root)
	testutil.NoError(t, err)
	buf := make([]uint16, 32768)
	n, err := windows.GetShortPathName(ptr, &buf[0], uint32(len(buf)))
	if errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		t.Skipf("volume does not support short names: %v", err)
	}
	if err != nil || n == 0 || n >= uint32(len(buf)) {
		t.Fatalf("GetShortPathName returned length %d, error %v", n, err)
	}
	shortRoot := windows.UTF16ToString(buf[:n])
	if strings.EqualFold(filepath.Base(shortRoot), filepath.Base(root)) {
		t.Skip("volume did not generate a short name for the allowed directory")
	}
	files := testFileExecutor(t, executor.Config{Workspace: workspace, AllowedRoots: []string{root}})
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "missing file in root", path: "config.json"},
		{name: "missing directory under root", path: filepath.Join("state", "config.json")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := agentconfig.Open(filepath.Join(shortRoot, tc.path), files.InsideAllowedRoots, nil)
			testutil.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			if _, err := store.Read(); err == nil || !strings.Contains(err.Error(), "must be outside allowed_roots") {
				t.Fatalf("read using short allowed-root alias returned %v", err)
			}
		})
	}
}
