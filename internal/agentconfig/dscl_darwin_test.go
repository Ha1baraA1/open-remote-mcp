//go:build darwin

package agentconfig

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCleanEnvDsclHomeAndPrimaryRunLock(t *testing.T) {
	if os.Getenv("RMCP_TEST_CLEAN_ENV_DSCL") == "1" {
		account, err := hostfs.LookupUID(os.Geteuid())
		if err != nil || !filepath.IsAbs(account.HomeDir) || account.Username == "" {
			t.Fatalf("clean env LookupUID(%d) = (%+v, %v)", os.Geteuid(), account, err)
		}
		dir, err := primaryRunLockDir("")
		if err != nil || !strings.HasSuffix(dir, string(filepath.Separator)+".remote-mcp-run") {
			t.Fatalf("clean env primaryRunLockDir = (%q, %v)", dir, err)
		}
		fmt.Printf("OK:%s\n", dir)
		return
	}

	exe, err := os.Executable()
	testutil.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestCleanEnvDsclHomeAndPrimaryRunLock$")
	// Empty environment except the test selector: proves OpenDirectory lookup
	// never relies on $HOME or /etc/passwd under CGO_ENABLED=0.
	cmd.Env = []string{"RMCP_TEST_CLEAN_ENV_DSCL=1"}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK:") {
		t.Fatalf("clean env subprocess failed: err=%v out=%s", err, out)
	}

	statePath := Path(filepath.Join(t.TempDir(), "agent.json"), "mac-dev")
	release, err := Hold(statePath)
	testutil.NoError(t, err)
	defer release()

	if _, err := Hold(statePath); !errors.Is(err, ErrBusy) {
		t.Fatalf("second concurrent Hold = %v, want ErrBusy", err)
	}
	if running, err := Running(statePath); err != nil || !running {
		t.Fatalf("Running() = (%v, %v) while primary run lock is held", running, err)
	}
}
