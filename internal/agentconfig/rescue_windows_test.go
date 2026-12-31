//go:build windows

package agentconfig

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func pauseRunLockProbe(t *testing.T, path string) func() {
	t.Helper()
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	testutil.NoError(t, err)
	f, err := windows.CreateFile(name, windows.GENERIC_READ, winsec.ShareAll, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = windows.CloseHandle(f) })
	var overlapped windows.Overlapped
	testutil.NoError(t, windows.LockFileEx(f, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped))
	return func() {
		testutil.NoError(t, windows.UnlockFileEx(f, 0, 1, 0, &overlapped))
	}
}

func TestWindowsHoldWorksWithReadOnlyConfigDirectory(t *testing.T) {
	base := t.TempDir()
	path := Path(filepath.Join(base, "agent.json"), "pc")
	removeFixtureRunLock(t, path)
	denyManagedDirectoryWrites(t, base)
	testReadOnlyRunLock(t, path)
}

func TestWindowsResetAndRunLocksHavePrivateACLs(t *testing.T) {
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	for _, name := range resetFixtureFiles(t) {
		f, err := os.Open(name)
		testutil.NoError(t, err)
		id, err := winsec.StatFile(f)
		if err != nil || !id.IsRegular() || id.Nlink != 1 {
			f.Close()
			t.Fatalf("file %q is not singly linked and regular: %v, %v", name, id, err)
		}
		err = winsec.VerifyHandleSecurity(windows.Handle(f.Fd()), user, winsec.SecPrivate, false, name)
		runtime.KeepAlive(f)
		f.Close()
		testutil.Requiref(t, err == nil, "file %q has an insecure ACL: %v", name, err)
	}
}
