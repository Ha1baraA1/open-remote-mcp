//go:build darwin

package hostfs_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestOpenDirNoFollowRejectsSymlinksAndResolvesCurrentPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)

	realDir := filepath.Join(base, "real", "sub")
	testutil.NoError(t, os.MkdirAll(realDir, 0o700))
	midLink := filepath.Join(base, "mid-link")
	testutil.NoError(t, os.Symlink(filepath.Join(base, "real"), midLink))
	leafLink := filepath.Join(base, "leaf-link")
	testutil.NoError(t, os.Symlink(realDir, leafLink))

	for _, bad := range []string{midLink, filepath.Join(midLink, "sub"), leafLink} {
		dir, err := hostfs.OpenDirNoFollow(bad)
		if dir != nil {
			_ = dir.Close()
		}
		if !errors.Is(err, hostfs.ErrReparsePoint) {
			t.Fatalf("OpenDirNoFollow(%q) = %v, want ErrReparsePoint", bad, err)
		}
	}

	dir, err := hostfs.OpenDirNoFollow(realDir)
	testutil.NoError(t, err)
	defer dir.Close()

	cur, err := dir.CurrentPath()
	testutil.NoError(t, err)
	if !hostfs.SamePath(cur, realDir) {
		t.Fatalf("dir.CurrentPath() = %q, want %q", cur, realDir)
	}
}

func TestOpenEntryNoFollowSymlinkAndReaderlessFIFONonBlocking(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)

	target := filepath.Join(base, "target.txt")
	testutil.NoError(t, os.WriteFile(target, []byte("hello"), 0o600))
	link := filepath.Join(base, "link.txt")
	testutil.NoError(t, os.Symlink(target, link))
	fifo := filepath.Join(base, "pipe.fifo")
	testutil.NoError(t, unix.Mkfifo(fifo, 0o600))

	dir, err := hostfs.OpenDirNoFollow(base)
	testutil.NoError(t, err)
	defer dir.Close()

	linkFile, _, _, err := dir.OpenEntryNoFollow("link.txt")
	if linkFile != nil {
		_ = linkFile.Close()
	}
	if !errors.Is(err, hostfs.ErrReparsePoint) {
		t.Fatalf("OpenEntryNoFollow(symlink) = %v, want ErrReparsePoint", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		fifoFile, fifoMeta, _, fifoErr := dir.OpenEntryNoFollow("pipe.fifo")
		if fifoFile != nil {
			_ = fifoFile.Close()
		}
		if fifoErr != nil || fifoMeta.IsRegular || fifoMeta.IsDir {
			t.Errorf("FIFO OpenEntryNoFollow = (%+v, %v), want non-blocking special file", fifoMeta, fifoErr)
		}
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("OpenEntryNoFollow blocked on a readerless FIFO")
	}
}

func TestRenameNoFollowExclAndRenameStagedFilePreservesMode(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)

	dir, err := hostfs.OpenDirNoFollow(base)
	testutil.NoError(t, err)
	defer dir.Close()

	// 1. RenameNoFollow(..., replace=false) uses RenameatxNp(RENAME_EXCL) and refuses overwrite.
	dstPath := filepath.Join(base, "script.sh")
	testutil.NoError(t, os.WriteFile(dstPath, []byte("v1"), 0o750))
	testutil.NoError(t, os.Chmod(dstPath, 0o750)) // Ensure 0750 even when test suite runs under umask 077.
	testutil.NoError(t, os.WriteFile(filepath.Join(base, "other.sh"), []byte("other"), 0o600))
	if err := dir.RenameNoFollow("other.sh", dir, "script.sh", false); !errors.Is(err, os.ErrExist) {
		t.Fatalf("RenameNoFollow(replace=false) over existing file = %v, want os.ErrExist", err)
	}

	// 2. RenameStagedFile without extended ACL (exercises ENOATTR clean path) preserves 0750 mode.
	dstEntry, dstMeta, _, err := dir.OpenEntryNoFollow("script.sh")
	testutil.NoError(t, err)
	dstVer, err := hostfs.CaptureVersion(dstEntry)
	testutil.NoError(t, err)
	testutil.NoError(t, hostfs.CheckWriteMode(dstEntry, dstVer, 0))

	stage1, err := dir.CreateFileNoFollow(".stage-1", hostfs.SecDefault, hostfs.CreateExclusive)
	testutil.NoError(t, err)
	_, err = stage1.WriteString("v2")
	testutil.NoError(t, err)
	testutil.NoError(t, stage1.Sync())
	testutil.NoError(t, stage1.Close())
	stage1Entry, stage1Meta, _, err := dir.OpenEntryNoFollow(".stage-1")
	testutil.NoError(t, err)

	err = dir.RenameStagedFile(".stage-1", "script.sh", stage1Meta, dstEntry, stage1Entry, 0)
	_ = stage1Entry.Close()
	_ = dstEntry.Close()
	testutil.NoError(t, err)

	info, err := os.Lstat(dstPath)
	testutil.NoError(t, err)
	if info.Mode().Perm() != 0o750 || dstMeta.Mode.Perm() != 0o750 {
		t.Fatalf("mode after RenameStagedFile = %o, want 0750", info.Mode().Perm())
	}
	gotBody, err := os.ReadFile(dstPath)
	if err != nil || !strings.EqualFold(string(gotBody), "v2") {
		t.Fatalf("replaced content = %q, %v", gotBody, err)
	}

	// 3. RenameStagedFile creating a new file with an explicit mode applies mode cleanly.
	stage2, err := dir.CreateFileNoFollow(".stage-2", hostfs.SecDefault, hostfs.CreateExclusive)
	testutil.NoError(t, err)
	_, err = stage2.WriteString("created-with-mode")
	testutil.NoError(t, err)
	stage2Meta, err := hostfs.StatFile(stage2)
	testutil.NoError(t, err)
	err = dir.RenameStagedFile(".stage-2", "created.sh", stage2Meta, nil, stage2, 0o755)
	_ = stage2.Close()
	testutil.NoError(t, err)
	createdInfo, err := os.Lstat(filepath.Join(base, "created.sh"))
	testutil.NoError(t, err)
	if createdInfo.Mode().Perm() != 0o755 {
		t.Fatalf("created mode = %o, want 0755", createdInfo.Mode().Perm())
	}
}
