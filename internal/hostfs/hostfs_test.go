//go:build linux || windows || darwin

package hostfs_test

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func openTempDir(t *testing.T) *hostfs.Dir {
	t.Helper()
	dir, err := hostfs.OpenDirResolved(t.TempDir())
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func createDir(t *testing.T, parent *hostfs.Dir, name string, sec hostfs.SecurityLevel) *hostfs.Dir {
	t.Helper()
	dir, err := parent.CreateDirNoFollow(name, sec)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func createFile(t *testing.T, dir *hostfs.Dir, name, data string) hostfs.FileID {
	t.Helper()
	f, err := dir.CreateFileNoFollow(name, hostfs.SecPrivate, hostfs.CreateExclusive)
	testutil.NoError(t, err)
	defer f.Close()
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
	meta, err := hostfs.StatFile(f)
	testutil.NoError(t, err)
	return meta.ID
}

func TestFileCreationAndVersion(t *testing.T) {
	dir := openTempDir(t)
	child := createDir(t, dir, "private", hostfs.SecPrivate)
	testutil.NoError(t, child.VerifySecurity(hostfs.SecPrivate, "test directory"))
	id := createFile(t, child, "status", "old")
	conflict, err := child.CreateFileNoFollow("status", hostfs.SecPrivate, hostfs.CreateExclusive)
	if conflict != nil {
		_ = conflict.Close()
		t.Fatal("exclusive creation opened an existing file")
	}
	testutil.Requiref(t, errors.Is(err, fs.ErrExist), "exclusive creation error = %v", err)
	f, err := child.CreateFileNoFollow("status", hostfs.SecPrivate, hostfs.CreateOrOpen)
	testutil.NoError(t, err)
	defer f.Close()
	testutil.NoError(t, hostfs.VerifyPersistentSecurity(f))
	before, err := hostfs.CaptureVersion(f)
	testutil.NoError(t, err)
	testutil.Requiref(t, id.Valid() && before.ID == id && before.Size == 3 && before.Nlink == 1, "unexpected previous version %+v", before)
	initial, err := io.ReadAll(f)
	testutil.Requiref(t, err == nil && string(initial) == "old", "CreateOrOpen lost existing contents: %q, %v", initial, err)
	if _, err := f.WriteString(" new"); err != nil {
		t.Fatal(err)
	}
	after, err := hostfs.CaptureVersion(f)
	testutil.Requiref(t, err == nil && after.ID == id && after.Size == 7 && !before.Equal(after), "capture after write = %+v, %v", after, err)
	unchanged, err := hostfs.CaptureVersion(f)
	testutil.Requiref(t, err == nil && unchanged.Equal(after), "unchanged file version = %+v, previous %+v, %v", unchanged, after, err)
	testutil.NoError(t, f.Close())
	quick, meta, path, err := child.OpenEntryNoFollow("status")
	testutil.NoError(t, err)
	quick.Close()
	if meta.ID != id || !meta.IsRegular || meta.Nlink != 1 || !hostfs.SamePath(path, filepath.Join(child.Path(), "status")) {
		t.Fatalf("entry metadata = %+v, path = %q", meta, path)
	}
	if err := child.Sync(); err != nil && !errors.Is(err, hostfs.ErrDirSyncUnsupported) {
		t.Fatal(err)
	}
}

func TestIndependentDirectoryCursor(t *testing.T) {
	dir := openTempDir(t)
	createFile(t, dir, "a", "")
	createFile(t, dir, "b", "")
	entries, err := dir.ReadDir(1)
	testutil.Requiref(t, err == nil && len(entries) == 1, "first entry: %v, %v", entries, err)
	reopened, meta, err := dir.Reopen()
	testutil.NoError(t, err)
	defer reopened.Close()
	original, err := dir.Stat()
	if err != nil || !meta.IsDir || !meta.ID.Valid() || meta.ID != original.ID {
		t.Fatalf("reopened directory metadata: %+v, original %+v, %v", meta, original, err)
	}
	entries, err = reopened.ReadDir(-1)
	testutil.Requiref(t, err == nil && len(entries) == 2, "reopened entries: %v, %v", entries, err)
	entries, err = dir.ReadDir(-1)
	testutil.Requiref(t, err == nil && len(entries) == 1, "remaining entries: %v, %v", entries, err)
}

func TestAtomicRenameAndVerifiedDeletion(t *testing.T) {
	dir := openTempDir(t)
	srcID := createFile(t, dir, "src", "new")
	dstID := createFile(t, dir, "dst", "old")
	if err := dir.RenameNoFollow("src", dir, "dst", false); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("non-replacing rename: %v", err)
	}
	if err := dir.DeleteVerified("dst", srcID); !errors.Is(err, hostfs.ErrIdentityChanged) {
		t.Fatalf("delete with different identity: %v", err)
	}
	meta, err := hostfs.StatNoFollow(filepath.Join(dir.Path(), "dst"))
	testutil.Requiref(t, err == nil && meta.ID == dstID, "failed mutations changed target: %+v, %v", meta, err)
	testutil.NoError(t, dir.RenameNoFollow("src", dir, "dst", true))
	f, meta, path, err := dir.OpenFileReadNoFollow("dst")
	testutil.NoError(t, err)
	defer f.Close()
	payload, err := io.ReadAll(f)
	if err != nil || string(payload) != "new" || meta.ID != srcID || !hostfs.SamePath(path, filepath.Join(dir.Path(), "dst")) {
		t.Fatalf("replacement: %q, %+v, %q, %v", payload, meta, path, err)
	}
	testutil.NoError(t, f.Close())
	testutil.NoError(t, dir.DeleteVerified("dst", srcID))
	if _, err := hostfs.StatNoFollow(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("verified deletion left the file: %v", err)
	}
	createFile(t, dir, "plain", "remove")
	testutil.NoError(t, dir.DeleteNoFollow("plain"))
}

func TestRenameDirRejectsSourceReplacement(t *testing.T) {
	parent := openTempDir(t)
	path := filepath.Join(parent.Path(), "source")
	testutil.NoError(t, os.Mkdir(path, 0700))
	original := filepath.Join(parent.Path(), "original")
	err := parent.RenameDirNoFollow("source", func(meta hostfs.FileMeta, opened string) (*hostfs.Dir, string, error) {
		testutil.Requiref(t, meta.IsDir && hostfs.SamePath(opened, path), "unexpected source: %q %+v", opened, meta)
		if err := os.Rename(path, original); err != nil {
			if errors.Is(err, fs.ErrPermission) {
				t.Skipf("filesystem prevented moving the open directory: %v", err)
			}
			t.Fatal(err)
		}
		testutil.NoError(t, os.Mkdir(path, 0700))
		dst, _, err := parent.Reopen()
		return dst, "moved", err
	})
	testutil.Requiref(t, errors.Is(err, hostfs.ErrIdentityChanged), "rename after replacement: %v", err)
	if _, err := os.Stat(filepath.Join(parent.Path(), "moved")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected destination after failed rename: %v", err)
	}
}

func TestLockFileCompetingHandles(t *testing.T) {
	dir := openTempDir(t)
	first, err := dir.LockFile("lock", hostfs.SecPrivate)
	testutil.NoError(t, err)
	defer first.Close()
	meta, err := hostfs.StatFile(first)
	testutil.NoError(t, err)
	if second, err := dir.LockFile("lock", hostfs.SecPrivate); second != nil || !errors.Is(err, hostfs.ErrBusy) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("competing lock: %v", err)
	}
	testutil.NoError(t, first.Close())
	second, err := dir.LockFile("lock", hostfs.SecPrivate)
	testutil.NoError(t, err)
	defer second.Close()
	got, err := hostfs.StatFile(second)
	testutil.Requiref(t, err == nil && got.ID == meta.ID, "lock after release: %+v, %v", got, err)
}

func TestSingleLinkRequiredForWritableHandles(t *testing.T) {
	dir := openTempDir(t)
	id := createFile(t, dir, "original", "")
	testutil.NoError(t, os.Link(filepath.Join(dir.Path(), "original"), filepath.Join(dir.Path(), "alias")))
	if f, err := dir.CreateFileNoFollow("alias", hostfs.SecPrivate, hostfs.CreateOrOpen); !errors.Is(err, hostfs.ErrHardLink) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("writable hard link: %v", err)
	}
	if f, err := dir.LockFile("alias", hostfs.SecPrivate); !errors.Is(err, hostfs.ErrHardLink) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("hard-linked lock: %v", err)
	}
	if err := dir.RenameNoFollow("alias", dir, "moved", false); !errors.Is(err, hostfs.ErrHardLink) {
		t.Fatalf("hard-linked rename: %v", err)
	}
	f, meta, _, err := dir.OpenFileReadNoFollow("alias")
	testutil.NoError(t, err)
	defer f.Close()
	testutil.Requiref(t, meta.ID == id && meta.Nlink == 2, "read metadata did not expose shared file identity: %+v", meta)
}

func TestRelativeOperationsRejectAmbiguousNames(t *testing.T) {
	dir := openTempDir(t)
	for _, name := range []string{"", ".", "..", "nested/file", "/root", "nul\x00name"} {
		t.Run(name, func(t *testing.T) {
			if child, _, err := dir.OpenDirNoFollow(name); err == nil {
				child.Close()
				t.Fatal("directory open accepted an invalid component")
			}
			if f, err := dir.CreateFileNoFollow(name, hostfs.SecPrivate, hostfs.CreateExclusive); err == nil {
				f.Close()
				t.Fatal("file create accepted an invalid component")
			}
			testutil.Require(t, dir.DeleteNoFollow(name) != nil, "file deletion accepted an invalid component")
		})
	}
}
