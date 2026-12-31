//go:build darwin

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestDarwinOSUserControlHomesAndPtraceDenyAttach(t *testing.T) {
	if os.Getenv("RMCP_TEST_PTRACE_DENY_CHILD") == "1" {
		if err := unix.PtraceDenyAttach(); err != nil {
			os.Exit(12)
		}
		_, _ = os.Stdout.WriteString("PTRACE_DENY_OK\n")
		os.Exit(0)
	}

	user, err := agentOSUser()
	testutil.NoError(t, err)
	if user == "" || strings.HasPrefix(user, "uid:0") {
		t.Fatalf("unexpected agentOSUser() = %q", user)
	}

	homes, err := controlHomes("darwin")
	testutil.NoError(t, err)
	hasAbs := false
	for _, h := range homes {
		if filepath.IsAbs(h) {
			hasAbs = true
		}
	}
	if !hasAbs {
		t.Fatalf("controlHomes(darwin) returned no absolute home: %v", homes)
	}

	dir, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)
	if err := agentDirectoryWritable(dir, true); err != nil {
		t.Fatalf("agentDirectoryWritable(%q) = %v", dir, err)
	}

	exe, err := os.Executable()
	testutil.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestDarwinOSUserControlHomesAndPtraceDenyAttach$")
	cmd.Env = append(os.Environ(), "RMCP_TEST_PTRACE_DENY_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PTRACE_DENY_OK") {
		t.Fatalf("PtraceDenyAttach child failed: err=%v out=%s", err, out)
	}
}
