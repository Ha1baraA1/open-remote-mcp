//go:build windows

package agentconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func TestWindowsManagedConfigPrivateStorageAndCrossInstanceCAS(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "device")
	first := testStore(t, path)
	if raw, err := first.Read(); err != nil || raw != nil {
		t.Fatalf("missing state returned %q, %v", raw, err)
	}
	if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup created state directory: %v", err)
	}
	initial := []byte(`{"revision":"first"}`)
	testutil.NoError(t, first.Write(context.Background(), nil, initial))
	second := testStore(t, path)
	raw, err := second.Read()
	testutil.Requiref(t, err == nil && bytes.Equal(raw, initial), "restart read %q, %v", raw, err)
	unlock, err := first.lock(first.name)
	testutil.NoError(t, err)
	if err := second.Write(context.Background(), initial, []byte("next")); !errors.Is(err, ErrBusy) {
		unlock()
		t.Fatalf("concurrent writer returned %v", err)
	}
	unlock()
	if err := second.Write(context.Background(), nil, []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale writer returned %v", err)
	}
	updated := []byte(`{"revision":"second"}`)
	testutil.NoError(t, second.Write(context.Background(), initial, updated))
	got, err := first.Read()
	testutil.Requiref(t, err == nil && bytes.Equal(got, updated), "published state = %q, %v", got, err)
}

func TestWindowsManagedConfigRejectsInheritableDirectoryAccess(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "device")
	store := testStore(t, path)
	testutil.NoError(t, store.Write(context.Background(), nil, []byte("{}")))
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(filepath.Dir(path)))
	testutil.NoError(t, err)
	h, err := windows.CreateFile(name, windows.WRITE_DAC|windows.READ_CONTROL, winsec.ShareAll, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	defer windows.CloseHandle(h)
	for _, tc := range []struct {
		rights, want string
	}{
		{rights: "GR", want: "must not be accessible"},
		{rights: "GW", want: "must not be writable"},
	} {
		t.Run(tc.rights, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.String() + ")(A;OICIIO;" + tc.rights + ";;;WD)")
			testutil.NoError(t, err)
			testutil.NoError(t, setTestDACL(h, sd))
			if _, err := store.Read(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("read with inheritable %s returned %v", tc.rights, err)
			}
		})
	}
}

func setTestDACL(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(sd)
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func denyManagedDirectoryWrites(t *testing.T, dir string) func() error {
	t.Helper()
	return denyTestWrites(t, dir, windows.FILE_FLAG_BACKUP_SEMANTICS)
}

// Access mask 0x2 denies FILE_ADD_FILE on directories, FILE_WRITE_DATA on files.
func denyTestWrites(t *testing.T, path string, flags uint32) func() error {
	t.Helper()
	ptr, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	testutil.NoError(t, err)
	h, err := windows.CreateFile(ptr, windows.READ_CONTROL|windows.WRITE_DAC, winsec.ShareAll, nil,
		windows.OPEN_EXISTING, flags|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	original, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	restored := false
	restore := func() error {
		if restored {
			return nil
		}
		if err := setTestDACL(h, original); err != nil {
			return err
		}
		restored = true
		return nil
	}
	t.Cleanup(func() {
		if err := restore(); err != nil {
			t.Errorf("restore %q ACL: %v", path, err)
		}
		_ = windows.CloseHandle(h)
	})
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	restricted, err := windows.SecurityDescriptorFromString(fmt.Sprintf(
		"D:P(D;;0x00000002;;;%s)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;%s)", user, user))
	testutil.NoError(t, err)
	testutil.NoError(t, setTestDACL(h, restricted))
	return restore
}

func TestWindowsManagedConfigParentWithoutWriteAccess(t *testing.T) {
	for _, existing := range []bool{false, true} {
		name := "new directory"
		if existing {
			name = "existing directory"
		}
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			path := Path(filepath.Join(parent, "agent.json"), "device")
			var initial []byte
			if existing {
				initial = []byte(`{"revision":"first"}`)
				testutil.NoError(t, writeTestState(t, path, initial).Close())
			}
			denyManagedDirectoryWrites(t, parent)
			ptr, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(parent))
			testutil.NoError(t, err)
			h, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE, winsec.ShareAll, nil,
				windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
			if err == nil {
				windows.CloseHandle(h)
			}
			testutil.Requiref(t, errors.Is(err, windows.ERROR_ACCESS_DENIED), "open parent with write access returned %v", err)
			store := testStore(t, path)
			published := []byte(`{"revision":"published"}`)
			if err := store.Write(context.Background(), initial, published); err != nil {
				t.Fatalf("write with restricted parent returned %v", err)
			}
			if got, err := store.Read(); err != nil || !bytes.Equal(got, published) {
				t.Fatalf("published config = %q, %v", got, err)
			}
		})
	}
}

func openReadOnlyStore(t *testing.T) (*Store, []byte, func() error) {
	t.Helper()
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "device")
	initial := []byte(`{"revision":"first"}`)
	testutil.NoError(t, writeTestState(t, path, initial).Close())
	restore := denyManagedDirectoryWrites(t, filepath.Dir(path))
	store := testStore(t, path)
	if raw, err := store.Read(); err != nil || !bytes.Equal(raw, initial) {
		t.Fatalf("read from read-only directory = %q, %v", raw, err)
	}
	return store, initial, restore
}

func TestWindowsManagedConfigReadOnlyDirectory(t *testing.T) {
	store, initial, restore := openReadOnlyStore(t)
	updated := []byte(`{"revision":"second"}`)
	if err := store.Write(context.Background(), initial, updated); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("write without directory permission returned %v", err)
	}
	testutil.NoError(t, restore())
	testutil.NoError(t, store.Write(context.Background(), initial, updated))
	if raw, err := store.Read(); err != nil || !bytes.Equal(raw, updated) {
		t.Fatalf("read after restoring write access = %q, %v", raw, err)
	}
}

func TestWindowsManagedConfigRejectsReplacedDirectory(t *testing.T) {
	store, initial, restore := openReadOnlyStore(t)
	path := store.path
	testutil.NoError(t, restore())
	dir := filepath.Dir(path)
	moved := dir + "-moved"
	testutil.NoError(t, os.Rename(dir, moved))
	testutil.NoError(t, os.Mkdir(dir, 0700))
	if err := store.Write(context.Background(), initial, []byte("replacement")); err == nil || !strings.Contains(err.Error(), "directory changed") {
		t.Fatalf("write to a replaced directory returned %v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(moved, filepath.Base(path))); err != nil || !bytes.Equal(raw, initial) {
		t.Fatalf("original config changed: %q, %v", raw, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected config in replacement directory: %v", err)
	}
}

func TestWindowsManagedConfigRejectsDanglingFinalJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	testutil.NoError(t, os.Mkdir(target, 0700))
	dir := filepath.Join(base, "state")
	if output, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Fatalf("create test junction: %v (%s)", err, output)
	}
	testutil.NoError(t, os.Remove(target))
	store := testStore(t, filepath.Join(dir, "config.json"))
	if _, err := store.Read(); !errors.Is(err, hostfs.ErrReparsePoint) {
		t.Fatalf("Read with a final junction = %v", err)
	}
	if _, err := store.ReadStatus(); !errors.Is(err, hostfs.ErrReparsePoint) {
		t.Fatalf("ReadStatus with a final junction = %v", err)
	}
	testutil.Require(t, store.Write(t.Context(), nil, []byte("{}")) != nil, "Write accepted a final junction")
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Write changed the target directory: %v", err)
	}
}
