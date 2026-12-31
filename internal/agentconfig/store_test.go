//go:build linux || windows || darwin

package agentconfig

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func testStore(t *testing.T, path string) *Store {
	t.Helper()
	store, err := Open(path, func(string) bool { return false }, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func createManagedTestSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.Errno(1314))) {
			t.Skipf("creating symbolic links requires Windows permission: %v", err)
		}
		t.Fatal(err)
	}
}

func TestManagedConfigRejectsLinkedStateDirectory(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "target")
	testutil.NoError(t, os.Mkdir(target, 0700))
	createManagedTestSymlink(t, target, filepath.Join(base, "state"))
	store := testStore(t, filepath.Join(base, "state", "config.json"))
	if _, err := store.Read(); err == nil {
		t.Fatal("missing config in a linked state directory was accepted")
	}
	testutil.Require(t, store.Write(context.Background(), nil, []byte("{}")) != nil, "saved into a linked state directory")
}

func TestManagedConfigCloseResetsHandleAndAllowsReopen(t *testing.T) {
	for _, alreadyClosed := range []bool{false, true} {
		name := "open handle"
		if alreadyClosed {
			name = "handle closed externally"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state", "config.json")
			original := []byte(`{"revision":"first"}`)
			store := writeTestState(t, path, original)
			dir := store.dir
			if alreadyClosed {
				testutil.NoError(t, dir.Close())
			}
			err := store.Close()
			testutil.Requiref(t, (!alreadyClosed || errors.Is(err, os.ErrClosed)) && (alreadyClosed || err == nil), "first Close returned %v", err)
			testutil.Require(t, store.dir == nil, "Close retained the directory handle")
			if _, err := dir.Stat(); err == nil {
				t.Fatal("old directory handle remains open")
			}
			if err := store.Close(); err != nil {
				t.Fatalf("second Close returned %v", err)
			}
			got, err := store.Read()
			testutil.Requiref(t, err == nil && bytes.Equal(got, original), "read after Close returned %q, %v", got, err)
			updated := []byte(`{"revision":"second"}`)
			if err := store.Write(context.Background(), original, updated); err != nil {
				t.Fatalf("write after reopen: %v", err)
			}
		})
	}
}

func TestManagedAgentConfigPathSeparatesDevicesAndConfigFiles(t *testing.T) {
	a := Path("/config/agent.json", "device-a")
	if a == Path("/config/agent.json", "device-b") || a == Path("/config/other.json", "device-a") {
		t.Fatal("different devices or startup configs share a sidecar")
	}
	testutil.Require(t, a == Path("/config/agent.json", "device-a"), "sidecar path is not stable")
}

func TestManagedAgentConfigPathRemainsCompatible(t *testing.T) {
	configPath := "/config/agent.json"
	digest := "d2d17ffa2a96db64d3579230adcfe7c091f298172c9f7e31edf43618cbe551f1"
	if runtime.GOOS == "windows" {
		configPath = `C:\config\agent.json`
		digest = "202e70ec87db8153ea918ab9c10b673752c31802876b60f66c8a85b937cafadf"
	}
	want := filepath.Join(filepath.Dir(configPath), ".remote-mcp-state-"+digest, "config.json")
	if got := Path(configPath, "device-a"); got != want {
		t.Fatalf("sidecar path = %q, want %q", got, want)
	}
	if (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && !strings.EqualFold(Path(strings.ToUpper(configPath), "device-a"), want) {
		t.Fatal("case-insensitive config path casing changed the sidecar identity")
	}
}

func TestManagedConfigDistinguishesAbsentAndEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "config.json")
	store := writeTestState(t, path, []byte{})
	got, err := store.Read()
	testutil.Requiref(t, err == nil && got != nil && len(got) == 0, "read empty record = %q, %v", got, err)
	if err := store.Write(context.Background(), nil, []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("absent expectation matched an empty record: %v", err)
	}
}

func TestManagedConfigReadSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "config.json")
	maximum := bytes.Repeat([]byte("x"), MaxBytes)
	store := writeTestState(t, path, maximum)
	if got, err := store.Read(); err != nil || !bytes.Equal(got, maximum) {
		t.Fatalf("reading maximum-sized record failed: length=%d error=%v", len(got), err)
	}
	testutil.NoError(t, os.WriteFile(path, append(maximum, 'x'), 0600))
	if _, err := store.Read(); err == nil {
		t.Fatal("oversized record was accepted")
	}
}

func TestManagedConfigReportsDirectoryFlushOutcome(t *testing.T) {
	failed := errors.New("directory write failed")
	for _, tc := range []struct {
		name        string
		parentErr   error
		dirErr      error
		unconfirmed bool
		warn        error
	}{
		{name: "success"},
		{name: "unsupported parent", parentErr: hostfs.ErrDirSyncUnsupported, warn: hostfs.ErrDirSyncUnsupported},
		{name: "unsupported state directory", dirErr: hostfs.ErrDirSyncUnsupported, warn: hostfs.ErrDirSyncUnsupported},
		{
			name: "unsupported on both directories", parentErr: hostfs.ErrDirSyncUnsupported,
			dirErr: hostfs.ErrDirSyncUnsupported, warn: hostfs.ErrDirSyncUnsupported,
		},
		{name: "parent failure", parentErr: failed, unconfirmed: true, warn: failed},
		{name: "state directory failure", dirErr: failed, unconfirmed: true, warn: failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state", "config.json")
			var warnings []error
			store, err := Open(path, func(string) bool { return false }, func(err error) { warnings = append(warnings, err) })
			testutil.NoError(t, err)
			defer store.Close()
			store.flushDir = func(dir *hostfs.Dir) error {
				if filepath.Base(dir.Path()) == "state" {
					return tc.dirErr
				}
				return tc.parentErr
			}
			published := []byte(`{"revision":"published"}`)
			err = store.Write(t.Context(), nil, published)
			if tc.unconfirmed && !errors.Is(err, ErrUnconfirmed) || !tc.unconfirmed && err != nil {
				t.Fatalf("Write = %v, want unconfirmed %t", err, tc.unconfirmed)
			}
			if tc.warn == nil && len(warnings) != 0 || tc.warn != nil && (len(warnings) != 1 || !errors.Is(warnings[0], tc.warn)) {
				t.Fatalf("warnings = %v, want %v", warnings, tc.warn)
			}
			if got, err := store.Read(); err != nil || !bytes.Equal(got, published) {
				t.Fatalf("published state = %q, %v", got, err)
			}
		})
	}
}

func TestManagedConfigRetainsParentFlushFailureUntilPublication(t *testing.T) {
	failed := errors.New("parent directory write failed")
	path := filepath.Join(t.TempDir(), "state", "config.json")
	store := testStore(t, path)
	store.flushDir = func(dir *hostfs.Dir) error {
		if filepath.Base(dir.Path()) != "state" {
			return failed
		}
		return nil
	}
	if err := store.Write(t.Context(), []byte("stale"), []byte("ignored")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Write = %v", err)
	}
	testutil.NoError(t, store.Close())
	if err := store.Write(t.Context(), nil, []byte("published")); !errors.Is(err, ErrUnconfirmed) || !errors.Is(err, failed) {
		t.Fatalf("Write after reopening = %v", err)
	}
	if raw, err := store.Read(); err != nil || string(raw) != "published" {
		t.Fatalf("unconfirmed record = %q, %v", raw, err)
	}
	store.flushDir = func(*hostfs.Dir) error { return nil }
	if err := store.Write(t.Context(), []byte("published"), []byte("confirmed")); err != nil {
		t.Fatalf("Write after restoring sync = %v", err)
	}
}
