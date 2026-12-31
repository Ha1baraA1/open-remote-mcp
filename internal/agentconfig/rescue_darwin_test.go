//go:build darwin

package agentconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func pauseRunLockProbe(t *testing.T, path string) func() {
	t.Helper()
	f, err := os.Open(path)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	fd := int(f.Fd())
	testutil.NoError(t, unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB))
	return func() {
		testutil.NoError(t, unix.Flock(fd, unix.LOCK_UN))
	}
}

func TestPrimaryRunLockUsesOpenDirectoryHomeAndFoldsCase(t *testing.T) {
	account, err := hostfs.LookupUID(os.Geteuid())
	testutil.NoError(t, err)
	home, err := filepath.EvalSymlinks(account.HomeDir)
	testutil.NoError(t, err)
	cfgLower := filepath.Join(t.TempDir(), "agent.json")
	cfgUpper := filepath.Join(filepath.Dir(cfgLower), "AGENT.JSON")
	lockLower, err := PrimaryRunLockPath(Path(cfgLower, "pc"))
	testutil.NoError(t, err)
	lockUpper, err := PrimaryRunLockPath(Path(cfgUpper, "pc"))
	testutil.NoError(t, err)
	if lockLower != lockUpper || !strings.EqualFold(filepath.Dir(lockLower), filepath.Join(home, ".remote-mcp-run")) {
		t.Fatalf("darwin run locks diverged: lower=%q upper=%q home=%q", lockLower, lockUpper, home)
	}
}

func TestHoldWorksWithReadOnlyConfigDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write through directory permission bits")
	}
	base := t.TempDir()
	path := Path(filepath.Join(base, "agent.json"), "pc")
	removeFixtureRunLock(t, path)
	testutil.NoError(t, os.Chmod(base, 0555))
	t.Cleanup(func() { _ = os.Chmod(base, 0700) })
	testReadOnlyRunLock(t, path)
}

func TestResetBackupAndMarkerArePrivate(t *testing.T) {
	for _, name := range resetFixtureFiles(t) {
		info, err := os.Stat(name)
		testutil.Requiref(t, err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0, "file %q is not private: %v, %v", name, info, err)
	}
}
