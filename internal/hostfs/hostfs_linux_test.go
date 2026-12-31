package hostfs_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestNoFollowChecksRelativeAndAbsolutePaths(t *testing.T) {
	dir := openTempDir(t)
	real := createDir(t, dir, "target", hostfs.SecDefault)
	nested := createDir(t, real, "nested", hostfs.SecDefault)
	alias := filepath.Join(dir.Path(), "alias")
	testutil.NoError(t, os.Symlink(real.Path(), alias))
	meta, err := hostfs.StatNoFollow(alias + "/")
	testutil.Requiref(t, err == nil && meta.IsReparse && !meta.IsDir && meta.Mode&fs.ModeSymlink != 0, "symlink metadata: %+v, %v", meta, err)
	if d, err := hostfs.OpenDirNoFollow(alias); !errors.Is(err, hostfs.ErrReparsePoint) {
		if d != nil {
			d.Close()
		}
		t.Fatalf("absolute open of alias: %v", err)
	}
	if d, err := hostfs.OpenDirNoFollow(filepath.Join(alias, "nested")); !errors.Is(err, hostfs.ErrReparsePoint) {
		if d != nil {
			d.Close()
		}
		t.Fatalf("absolute open through alias: %v", err)
	}
	if d, _, err := dir.OpenDirNoFollow("alias"); !errors.Is(err, hostfs.ErrReparsePoint) {
		if d != nil {
			d.Close()
		}
		t.Fatalf("relative directory open of alias: %v", err)
	}
	if f, _, _, err := dir.OpenEntryNoFollow("alias"); !errors.Is(err, hostfs.ErrReparsePoint) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("relative entry open of alias: %v", err)
	}
	if err := dir.DeleteNoFollow("alias"); !errors.Is(err, hostfs.ErrReparsePoint) {
		t.Fatalf("relative delete of alias: %v", err)
	}
	if err := dir.RenameNoFollow("alias", dir, "renamed", false); !errors.Is(err, hostfs.ErrReparsePoint) {
		t.Fatalf("relative rename of alias: %v", err)
	}
	resolved, err := hostfs.OpenDirResolved(filepath.Join(alias, "nested"))
	testutil.NoError(t, err)
	defer resolved.Close()
	if resolved.Path() != nested.Path() {
		t.Fatalf("resolved path = %q, want %q", resolved.Path(), nested.Path())
	}
}

func TestDirectoryRemainsAnchoredAfterRename(t *testing.T) {
	parent := openTempDir(t)
	original := createDir(t, parent, "original", hostfs.SecDefault)
	openedAt := original.Path()
	moved := filepath.Join(parent.Path(), "moved")
	testutil.NoError(t, os.Rename(openedAt, moved))
	testutil.NoError(t, os.Mkdir(openedAt, 0700))
	if got, err := original.CurrentPath(); err != nil || !hostfs.SamePath(got, moved) || original.Path() != openedAt {
		t.Fatalf("directory current path %q, opened path %q, error %v", got, original.Path(), err)
	}
	id := createFile(t, original, "written", "through open directory")
	if _, err := os.Stat(filepath.Join(original.Path(), "written")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("mutated replacement directory: %v", err)
	}
	meta, err := hostfs.StatNoFollow(filepath.Join(moved, "written"))
	testutil.Requiref(t, err == nil && meta.ID == id, "object in moved directory: %+v, %v", meta, err)
	reopened, _, err := original.Reopen()
	testutil.NoError(t, err)
	defer reopened.Close()
	entries, err := reopened.ReadDir(-1)
	testutil.Requiref(t, err == nil && len(entries) == 1 && entries[0].Name() == "written", "reopened moved directory: %v, %v", entries, err)
}

func TestDirectoryOpenNeedsOnlySearchAccessOnAncestors(t *testing.T) {
	root := openTempDir(t).Path()
	ancestor := filepath.Join(root, "search-only")
	child := filepath.Join(ancestor, "child")
	testutil.NoError(t, os.MkdirAll(child, 0700))
	testutil.NoError(t, os.Chmod(ancestor, 0100))
	t.Cleanup(func() { _ = os.Chmod(ancestor, 0700) })
	dir, err := hostfs.OpenDirNoFollow(child)
	testutil.NoError(t, err)
	defer dir.Close()
	if entries, err := dir.ReadDir(-1); err != nil || len(entries) != 0 {
		t.Fatalf("opened directory is not readable: %v, %v", entries, err)
	}
}

func TestOpenFileReadRejectsFIFO(t *testing.T) {
	dir := openTempDir(t)
	testutil.NoError(t, unix.Mkfifo(filepath.Join(dir.Path(), "pipe"), 0600))
	if f, _, _, err := dir.OpenFileReadNoFollow("pipe"); !errors.Is(err, hostfs.ErrNotRegular) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("FIFO read open: %v", err)
	}
	f, meta, _, err := dir.OpenEntryNoFollow("pipe")
	testutil.NoError(t, err)
	defer f.Close()
	testutil.Requiref(t, meta.Mode&fs.ModeNamedPipe != 0 && !meta.IsRegular, "FIFO metadata: %+v", meta)
}

func TestVerifyFileModeFromHandle(t *testing.T) {
	dir := openTempDir(t)
	f, err := dir.CreateFileNoFollow("file", hostfs.SecPrivate, hostfs.CreateExclusive)
	testutil.NoError(t, err)
	defer f.Close()
	for _, tc := range []struct {
		mode       fs.FileMode
		private    bool
		restricted bool
	}{
		{0600, true, true},
		{0644, false, true},
		{0664, false, false},
	} {
		testutil.NoError(t, f.Chmod(tc.mode))
		if err := hostfs.VerifySecurity(f, hostfs.SecPrivate, false, "file"); (err == nil) != tc.private {
			t.Fatalf("private check for %o: %v", tc.mode, err)
		}
		if err := hostfs.VerifySecurity(f, hostfs.SecRestricted, false, "file"); (err == nil) != tc.restricted {
			t.Fatalf("restricted check for %o: %v", tc.mode, err)
		}
	}
}

func TestDefaultLogDirectoryFromStateOrHome(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "home")
	state := filepath.Join(root, "state")
	t.Setenv("HOME", home)
	for _, tc := range []struct{ env, base string }{
		{state, state},
		{"", filepath.Join(home, ".local", "state")},
		{"relative", filepath.Join(home, ".local", "state")},
	} {
		t.Setenv("XDG_STATE_HOME", tc.env)
		if got, want := hostfs.DefaultLogDir("remote-agent"), filepath.Join(tc.base, "remote-agent", "logs"); got != want {
			t.Fatalf("DefaultLogDir with XDG_STATE_HOME=%q: got %q, want %q", tc.env, got, want)
		}
	}
}
