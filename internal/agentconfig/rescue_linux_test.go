//go:build linux

package agentconfig

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestAndroidRunLockLocation(t *testing.T) {
	const termux = "/data/user/0/com.termux/files/usr/tmp/ha1bara-remote-mcp-run-10286"
	for _, tc := range []struct {
		config string
		uid    int
		want   string
	}{
		{"/data/local/rmcp/agent.json", 10286, "/data/local/rmcp/.remote-mcp-run"},
		{"/data/user_de/10/example/files/agent.json", 1010286, "/data/user_de/10/example/files/.remote-mcp-run"},
		{"/data/data/com.termux/files/home/agent.json", 10286, termux},
		{"/data/local-other/agent.json", 10286, termux},
		{"/data/user/10/com.termux/files/home/agent.json", 1010286, "/data/user/10/com.termux/files/usr/tmp/ha1bara-remote-mcp-run-1010286"},
	} {
		if got := androidRunLockDir(Path(tc.config, "pc"), tc.uid); got != tc.want {
			t.Errorf("Android run lock for %q: %q, want %q", tc.config, got, tc.want)
		}
	}
}

func TestPersistentRunLockDirectory(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("Termux uses its application-private directory")
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	testutil.NoError(t, err)
	base, err := os.MkdirTemp(account.HomeDir, ".remote-mcp-lock-test-")
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	home := filepath.Join(base, "home")
	testutil.NoError(t, os.Mkdir(home, 0700))
	alias := filepath.Join(base, "home-alias")
	testutil.NoError(t, os.Symlink(home, alias))
	realHome, err := filepath.EvalSymlinks(home)
	testutil.NoError(t, err)
	got, err := persistentRunLockDir(alias, uint32(os.Geteuid()))
	testutil.Requiref(t, err == nil && got == filepath.Join(realHome, ".remote-mcp-run"), "persistent lock directory = %q, %v", got, err)
	if _, err := persistentRunLockDir(home, uint32(os.Geteuid())+1); err == nil {
		t.Fatal("accepted a home owned by another user")
	}
	testutil.NoError(t, os.Chmod(home, 0777))
	if _, err := persistentRunLockDir(home, uint32(os.Geteuid())); err == nil {
		t.Fatal("accepted a home writable by other users")
	}
}

func TestPrimaryRunLockUsesAccountHome(t *testing.T) {
	if runtime.GOOS == "android" {
		t.Skip("Termux uses its application-private directory")
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	testutil.NoError(t, err)
	home, err := filepath.EvalSymlinks(account.HomeDir)
	testutil.NoError(t, err)
	state := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
	lock, err := PrimaryRunLockPath(state)
	testutil.NoError(t, err)
	if got, want := filepath.Dir(lock), filepath.Join(home, ".remote-mcp-run"); got != want {
		t.Fatalf("lock directory = %q, want %q", got, want)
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

func TestResetBackupAndMarkerArePrivate(t *testing.T) {
	for _, name := range resetFixtureFiles(t) {
		info, err := os.Stat(name)
		testutil.Requiref(t, err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0, "file %q is not private: %v, %v", name, info, err)
	}
}
