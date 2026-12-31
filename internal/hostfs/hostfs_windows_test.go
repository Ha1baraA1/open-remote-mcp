//go:build windows

package hostfs_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func TestWindowsDirectoryTraversalWithoutACLAccess(t *testing.T) {
	parent := openTempDir(t)
	path := filepath.Join(parent.Path(), "limited")
	testutil.NoError(t, os.Mkdir(path, 0700))
	testutil.NoError(t, os.WriteFile(filepath.Join(path, "file.txt"), []byte("ok"), 0600))
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	testutil.NoError(t, err)
	h, err := windows.CreateFile(name, windows.WRITE_DAC|windows.READ_CONTROL, winsec.ShareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	userAccess := "(A;OICI;FA;;;" + user.String() + ")"
	t.Cleanup(func() {
		defer windows.CloseHandle(h)
		setDirectoryDACL(t, h, "D:P"+userAccess)
	})
	// OWNER RIGHTS makes the same denial effective while running as the owner.
	setDirectoryDACL(t, h, "D:P(D;CI;RC;;;OW)(D;CI;RC;;;WD)"+userAccess)
	check, err := windows.CreateFile(name, windows.READ_CONTROL, winsec.ShareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == nil {
		_ = windows.CloseHandle(check)
	}
	testutil.Requiref(t, errors.Is(err, windows.ERROR_ACCESS_DENIED), "fixture READ_CONTROL = %v, want access denied", err)
	for _, tc := range []struct {
		name string
		open func() (*hostfs.Dir, error)
	}{
		{name: "absolute", open: func() (*hostfs.Dir, error) { return hostfs.OpenDirNoFollow(path) }},
		{name: "resolved", open: func() (*hostfs.Dir, error) { return hostfs.OpenDirResolved(path) }},
		{name: "relative", open: func() (*hostfs.Dir, error) {
			dir, _, err := parent.OpenDirNoFollow("limited")
			return dir, err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := tc.open()
			testutil.NoError(t, err)
			defer dir.Close()
			f, _, _, err := dir.OpenFileReadNoFollow("file.txt")
			testutil.NoError(t, err)
			_ = f.Close()
			reopened, _, err := dir.Reopen()
			testutil.NoError(t, err)
			defer reopened.Close()
			if entries, err := reopened.ReadDir(-1); err != nil || len(entries) == 0 {
				t.Fatalf("ReadDir = %v, %v", entries, err)
			}
			if err := dir.VerifySecurity(hostfs.SecRestricted, "test directory"); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				t.Fatalf("VerifySecurity = %v, want access denied", err)
			}
			child, err := dir.CreateDirNoFollow("created-"+tc.name, hostfs.SecDefault)
			testutil.NoError(t, err)
			_ = child.Close()
		})
	}
}

func setDirectoryDACL(t *testing.T, h windows.Handle, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	testutil.NoError(t, err)
	acl, _, err := sd.DACL()
	testutil.NoError(t, err)
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	runtime.KeepAlive(sd)
	testutil.NoError(t, err)
}

func TestWindowsDirectoryACLAndIndependentCursor(t *testing.T) {
	parent := openTempDir(t)
	dir := createDir(t, parent, "state", hostfs.SecPrivate)
	for _, name := range []string{"first", "second"} {
		f, err := dir.CreateFileNoFollow(name, hostfs.SecPrivate, hostfs.CreateExclusive)
		testutil.NoError(t, err)
		testutil.NoError(t, f.Close())
	}
	opened, meta, err := parent.OpenDirNoFollow("state")
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = opened.Close() })
	if err := opened.VerifySecurity(hostfs.SecPrivate, "test state"); err != nil {
		t.Fatalf("verify the opened directory security: %v", err)
	}
	first, err := opened.ReadDir(1)
	testutil.Requiref(t, err == nil && len(first) == 1, "ReadDir(1) = %v, %v", first, err)
	reopened, reopenedMeta, err := opened.Reopen()
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	if !meta.ID.Valid() || reopenedMeta.ID != meta.ID || !hostfs.SamePath(reopened.Path(), opened.Path()) {
		t.Fatalf("reopened directory changed identity: %+v %q, want %+v %q", reopenedMeta.ID, reopened.Path(), meta.ID, opened.Path())
	}
	if err := reopened.VerifySecurity(hostfs.SecPrivate, "test state"); err != nil {
		t.Fatalf("verify the reopened directory security: %v", err)
	}
	entries, err := reopened.ReadDir(-1)
	testutil.Requiref(t, err == nil && len(entries) == 2, "reopened directory shared the original read cursor: %v, %v", entries, err)
}

func TestWindowsDirectorySyncKeepsOpenedIdentity(t *testing.T) {
	parent := openTempDir(t)
	dir := createDir(t, parent, "state", hostfs.SecPrivate)
	openedAt := dir.Path()
	moved := filepath.Join(parent.Path(), "moved")
	testutil.NoError(t, os.Rename(openedAt, moved))
	if _, err := hostfs.StatNoFollow(openedAt); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("old directory path: %v", err)
	}
	if got, err := dir.CurrentPath(); err != nil || !hostfs.SamePath(got, moved) || dir.Path() != openedAt {
		t.Fatalf("directory current path %q, opened path %q, error %v", got, dir.Path(), err)
	}
	testutil.NoError(t, os.Mkdir(openedAt, 0700))
	original, err := dir.Stat()
	testutil.NoError(t, err)
	reopened, meta, err := dir.Reopen()
	testutil.NoError(t, err)
	defer reopened.Close()
	if meta.ID != original.ID || !hostfs.SamePath(reopened.Path(), moved) {
		t.Fatalf("reopened directory = %+v %q, want %+v %q", meta.ID, reopened.Path(), original.ID, moved)
	}
	if err := dir.VerifySecurity(hostfs.SecPrivate, "renamed state directory"); err != nil {
		t.Fatalf("verify the renamed directory security: %v", err)
	}

	// A direct writable handle to the renamed directory establishes this
	// filesystem's flush behavior for the current user.
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(moved))
	testutil.NoError(t, err)
	h, want := windows.CreateFile(name, windows.GENERIC_WRITE, winsec.ShareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if want == nil {
		want = windows.FlushFileBuffers(h)
		testutil.NoError(t, windows.CloseHandle(h))
	}
	if errors.Is(want, windows.ERROR_ACCESS_DENIED) || errors.Is(want, windows.ERROR_INVALID_FUNCTION) {
		want = hostfs.ErrDirSyncUnsupported
	}
	if got := dir.Sync(); !errors.Is(got, want) {
		t.Fatalf("Sync of renamed directory = %v, want %v from writable directory handle", got, want)
	}
}

func TestWindowsNoFollowRejectsRedirectedDirectory(t *testing.T) {
	root := openTempDir(t)
	target := filepath.Join(root.Path(), "target")
	testutil.NoError(t, os.MkdirAll(filepath.Join(target, "child"), 0700))
	alias := filepath.Join(root.Path(), "alias")
	if err := os.Symlink(target, alias); err != nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			t.Skip("Windows symbolic link creation requires Developer Mode or the symbolic-link privilege")
		}
		t.Fatal(err)
	}
	meta, err := hostfs.StatNoFollow(alias)
	testutil.Requiref(t, err == nil && meta.IsReparse && !meta.IsDir && !meta.IsRegular, "StatNoFollow(alias) = %+v, %v", meta, err)
	path := filepath.Join(alias, "child")
	dir, err := hostfs.OpenDirNoFollow(path)
	if dir != nil {
		_ = dir.Close()
	}
	testutil.Requiref(t, errors.Is(err, hostfs.ErrReparsePoint), "OpenDirNoFollow through ancestor alias = %v", err)
	resolved, err := hostfs.OpenDirResolved(path)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = resolved.Close() })
	if want := filepath.Join(target, "child"); !hostfs.SamePath(resolved.Path(), want) {
		t.Fatalf("OpenDirResolved returned %q, want %q", resolved.Path(), want)
	}
}
