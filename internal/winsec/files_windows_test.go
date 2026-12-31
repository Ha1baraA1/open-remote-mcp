//go:build windows

package winsec

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/windows"
)

func TestValidateRawPathRejectsDangerousForms(t *testing.T) {
	bad := []string{
		"",
		"a\x00b",
		"file?.txt",
		"file\x1f.txt",
		"COM¹.txt",
		"LPT²",
		`\\server\share\file.txt`,
		`//server/share/file.txt`,
		`\\?\C:\dev\file.txt`,
		`\\.\C:\dev\file.txt`,
		`\\.\PhysicalDrive0`,
		`C:relative.txt`,
		`\Windows\win.ini`,
		`/etc/passwd`,
		`file.txt:hidden`,
		`C:\dev\file.txt:ads`,
		`dir:stream\file.txt`,
		`CON`,
		`con.txt`,
		`CONIN$`,
		`conout$.txt`,
		`NUL`,
		`nul.json`,
		`sub\AUX.log`,
		`COM1`,
		`LPT9.txt`,
		`file.`,
		`file `,
		`.env.`,
		`.env `,
		`dir \file.txt`,
		`dir.\file.txt`,
	}
	for _, p := range bad {
		if err := ValidateRawPath(p); err == nil {
			t.Errorf("ValidateRawPath(%q) = nil, want error", p)
		}
	}
}

func TestValidateRawPathAcceptsValidPaths(t *testing.T) {
	good := []string{
		".",
		`file.txt`,
		`sub\dir\file.go`,
		`sub/dir/file.go`,
		`.env`,
		`C:\dev\project\main.go`,
		`c:/dev/中文/文件.md`,
		`C:\dev`,
	}
	for _, p := range good {
		if err := ValidateRawPath(p); err != nil {
			t.Errorf("ValidateRawPath(%q) = %v, want nil", p, err)
		}
	}
}

func TestFinalPathByFileLongAndConcurrent(t *testing.T) {
	path := t.TempDir()
	for len(path) < 600 {
		path = filepath.Join(path, strings.Repeat("longname", 8))
	}
	testutil.NoError(t, os.MkdirAll(path, 0755))
	f, _, err := OpenDirNoFollow(path)
	testutil.NoError(t, err)
	defer f.Close()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				got, err := FinalPathByFile(f)
				if err != nil || !strings.EqualFold(got, path) {
					t.Errorf("FinalPathByFile = %q, %v; want %q", got, err, path)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestOpenRelativeNoFollowRejectsJunctionAndDetectsHardLink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		testutil.NoError(t, os.MkdirAll(d, 0755))
	}
	testutil.NoError(t, os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0600))
	junction := filepath.Join(root, "escape")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}

	rootHandle, _, err := OpenDirNoFollow(root)
	testutil.NoError(t, err)
	defer rootHandle.Close()

	if id, err := StatPathNoFollow(junction); err != nil || !id.IsReparsePoint() {
		t.Fatalf("StatPathNoFollow did not report the directory junction: %+v, %v", id, err)
	}
	if f, _, _, err := OpenRelativeNoFollow(rootHandle, "escape", windows.FILE_GENERIC_READ, 0); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("OpenRelativeNoFollow on junction returned %v", err)
	}

	// Hard link check: NumberOfLinks must be 2.
	target := filepath.Join(outside, "hardtarget.txt")
	testutil.NoError(t, os.WriteFile(target, []byte("data"), 0600))
	linked := filepath.Join(root, "linked.txt")
	if err := os.Link(target, linked); err != nil {
		t.Fatalf("os.Link failed: %v", err)
	}
	f, id, _, err := OpenRelativeNoFollow(rootHandle, "linked.txt", windows.FILE_GENERIC_READ, 0)
	testutil.Requiref(t, err == nil, "OpenRelativeNoFollow hardlink: %v", err)
	defer f.Close()
	if id.Nlink != 2 {
		t.Fatalf("hardlink Nlink = %d, want 2", id.Nlink)
	}
}

func TestRenameRelativeNoFollowAndCanonicalName(t *testing.T) {
	base := t.TempDir()
	dirA := filepath.Join(base, "dirA")
	dirB := filepath.Join(base, "dirB")
	for _, d := range []string{dirA, dirB} {
		testutil.NoError(t, os.MkdirAll(d, 0755))
	}
	// A legitimate file whose canonical long name contains '~' must remain accessible.
	tildeName := "note~1.txt"
	testutil.NoError(t, os.WriteFile(filepath.Join(dirA, tildeName), []byte("ok"), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(dirA, "src.txt"), []byte("v1"), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(dirB, "existing.txt"), []byte("keep"), 0600))

	hA, _, err := OpenDirNoFollow(dirA)
	testutil.NoError(t, err)
	defer hA.Close()
	hB, _, err := OpenDirNoFollow(dirB)
	testutil.NoError(t, err)
	defer hB.Close()

	f, _, fp, err := OpenRelativeNoFollow(hA, tildeName, windows.FILE_GENERIC_READ, 0)
	testutil.Requiref(t, err == nil, "OpenRelativeNoFollow(%q) failed: %v", tildeName, err)
	f.Close()
	if !filepath.IsAbs(fp) || !strings.EqualFold(filepath.Base(fp), tildeName) {
		t.Fatalf("OpenRelativeNoFollow returned unexpected canonical path %q", fp)
	}

	// replace=false must fail when destination exists.
	if err := RenameRelativeNoFollow(hA, "src.txt", hB, "existing.txt", false); err == nil {
		t.Fatal("RenameRelativeNoFollow(replace=false) overwrote existing file")
	}
	// replace=true must atomically replace destination across pinned directories.
	if err := RenameRelativeNoFollow(hA, "src.txt", hB, "existing.txt", true); err != nil {
		t.Fatalf("RenameRelativeNoFollow(replace=true) failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dirB, "existing.txt"))
	testutil.Requiref(t, err == nil && string(got) == "v1", "replaced content = %q, err = %v", got, err)
	if _, err := os.Stat(filepath.Join(dirA, "src.txt")); !os.IsNotExist(err) {
		t.Fatalf("source still exists after rename: %v", err)
	}

	// If the volume creates 8.3 short names, OpenRelativeNoFollow must reject them.
	longFile := filepath.Join(dirA, "credentials-long-name.json")
	testutil.NoError(t, os.WriteFile(longFile, []byte("secret"), 0600))
	in, err := windows.UTF16PtrFromString(longFile)
	testutil.NoError(t, err)
	buf := make([]uint16, 512)
	if n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf))); err == nil && n > 0 && int(n) < len(buf) {
		shortBase := filepath.Base(windows.UTF16ToString(buf[:n]))
		if !strings.EqualFold(shortBase, "credentials-long-name.json") {
			if f, _, _, err := OpenRelativeNoFollow(hA, shortBase, windows.FILE_GENERIC_READ, 0); err == nil {
				f.Close()
				t.Fatalf("OpenRelativeNoFollow allowed 8.3 short name %q", shortBase)
			}
		}
	}
}

func TestRenameRelativeNoFollowRejectsHardLinkedSource(t *testing.T) {
	base := t.TempDir()
	source := filepath.Join(base, "source.txt")
	alias := filepath.Join(base, "alias.txt")
	destination := filepath.Join(base, "destination.txt")
	testutil.NoError(t, os.WriteFile(source, []byte("original"), 0600))
	if err := os.Link(source, alias); err != nil {
		t.Fatalf("create hard link: %v", err)
	}
	dir, _, err := OpenDirNoFollow(base)
	testutil.NoError(t, err)
	defer dir.Close()
	if err := RenameRelativeNoFollow(dir, "source.txt", dir, "destination.txt", false); !errors.Is(err, ErrHardLink) {
		t.Fatalf("rename with a hard link returned %v", err)
	}
	for _, path := range []string{source, alias} {
		data, err := os.ReadFile(path)
		testutil.Requiref(t, err == nil && string(data) == "original", "source %s after rejected rename = %q, %v", path, data, err)
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatalf("destination after rejected rename: %v", err)
	}
	testutil.NoError(t, os.Remove(alias))
	if err := RenameRelativeNoFollow(dir, "source.txt", dir, "destination.txt", false); err != nil {
		t.Fatalf("rename after removing hard link: %v", err)
	}
}

func TestDeleteRelativeVerifiedChecksIdentityAndPreservesOpenReader(t *testing.T) {
	base := t.TempDir()
	for _, name := range []string{"selected.txt", "other.txt"} {
		testutil.NoError(t, os.WriteFile(filepath.Join(base, name), []byte(name), 0600))
	}
	dir, _, err := OpenDirNoFollow(base)
	testutil.NoError(t, err)
	defer dir.Close()
	f, selected, canonicalPath, err := OpenRelativeNoFollow(dir, "selected.txt", windows.FILE_GENERIC_READ, windows.FILE_NON_DIRECTORY_FILE)
	testutil.NoError(t, err)
	defer f.Close()

	other, err := StatPathNoFollow(filepath.Join(base, "other.txt"))
	testutil.NoError(t, err)
	if err := DeleteRelativeVerified(dir, "selected.txt", other); !errors.Is(err, ErrIdentityChanged) {
		t.Fatalf("delete with stale identity: %v", err)
	}
	if _, err := os.Stat(canonicalPath); err != nil {
		t.Fatalf("file missing after stale identity: %v", err)
	}
	if err := DeleteRelativeVerified(dir, "selected.txt", selected); err != nil {
		t.Fatalf("delete selected file: %v", err)
	}
	if _, err := os.Stat(canonicalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("namespace lookup after delete: %v", err)
	}
	data, err := io.ReadAll(f)
	testutil.Requiref(t, err == nil && string(data) == "selected.txt", "existing handle after POSIX delete: %q, %v", data, err)
}

func TestCreatePrivateRelativeRejectsInsecureExistingFile(t *testing.T) {
	user, err := CurrentUserSID()
	testutil.NoError(t, err)
	dir, _, err := OpenDirNoFollow(t.TempDir())
	testutil.NoError(t, err)
	defer dir.Close()
	const access = windows.GENERIC_READ | windows.GENERIC_WRITE | windows.WRITE_DAC
	const options = windows.FILE_NON_DIRECTORY_FILE
	const name = "state.json"
	open := func(disposition uint32) (*os.File, error) {
		return CreatePrivateRelative(dir, name, user, access, ShareAll, disposition, options, windows.FILE_ATTRIBUTE_NORMAL)
	}
	f, err := open(windows.FILE_CREATE)
	testutil.NoError(t, err)
	defer f.Close()
	h := windows.Handle(f.Fd())
	testutil.NoError(t, CheckPersistentACLs(h))
	if err := VerifyHandleSecurity(h, user, SecPrivate, false, "state file"); err != nil {
		t.Fatalf("created file is not private: %v", err)
	}
	opened, err := open(windows.FILE_OPEN_IF)
	testutil.Requiref(t, err == nil, "reopen private file: %v", err)
	opened.Close()
	setHandleDACL(t, h, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+user.String()+")(A;;GR;;;WD)")
	if opened, err := open(windows.FILE_OPEN_IF); err == nil {
		opened.Close()
		t.Fatal("reopened an existing file readable by untrusted users")
	}
}

func TestPinPathChecksIdentityAndKeepsParentOpen(t *testing.T) {
	dir, _, err := OpenDirNoFollow(t.TempDir())
	testutil.NoError(t, err)
	defer dir.Close()
	base, err := FinalPathByFile(dir)
	testutil.NoError(t, err)
	child := filepath.Join(base, "child")
	testutil.NoError(t, os.Mkdir(child, 0700))
	path := filepath.Join(child, "target.txt")
	testutil.NoError(t, os.WriteFile(path, []byte("target"), 0600))
	if _, _, err := PinPath(context.Background(), path, nil, PinOpts{Checked: dir}); !errors.Is(err, ErrIdentityChanged) {
		t.Fatalf("PinPath returned %v for a different handle", err)
	}
	pins, release, err := PinPath(context.Background(), path, nil, PinOpts{})
	testutil.NoError(t, err)
	defer release()
	if !strings.EqualFold(pins[len(pins)-1].Name(), path) {
		t.Fatalf("unexpected final path %q", pins[len(pins)-1].Name())
	}
	name, err := windows.UTF16PtrFromString(child)
	testutil.NoError(t, err)
	openForDelete := func() error {
		h, err := windows.CreateFile(name, windows.DELETE, ShareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			return err
		}
		return windows.CloseHandle(h)
	}
	if err := openForDelete(); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Fatalf("open pinned parent for deletion: %v", err)
	}
	release()
	if err := openForDelete(); err != nil {
		t.Fatalf("open released parent for deletion: %v", err)
	}

	_, releaseDenyWrite, err := PinPath(context.Background(), path, nil, PinOpts{DenyWrite: true})
	testutil.NoError(t, err)
	defer releaseDenyWrite()
	filePtr, err := windows.UTF16PtrFromString(path)
	testutil.NoError(t, err)
	readHandle, err := windows.CreateFile(filePtr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	testutil.NoError(t, err)
	_ = windows.CloseHandle(readHandle)
	if writeHandle, err := windows.CreateFile(filePtr, windows.GENERIC_WRITE, ShareAll, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		if err == nil {
			_ = windows.CloseHandle(writeHandle)
		}
		t.Fatalf("open DenyWrite-pinned leaf for write = %v, want ERROR_SHARING_VIOLATION", err)
	}
	releaseDenyWrite()
	writeHandle, err := windows.CreateFile(filePtr, windows.GENERIC_WRITE, ShareAll, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	testutil.NoError(t, err)
	_ = windows.CloseHandle(writeHandle)
}
