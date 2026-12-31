//go:build linux

package agentconfig

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestManagedAgentConfigStorageRequiresSafeExistingFileAndDirectory(t *testing.T) {
	t.Run("existing agent can start without sidecar in unsafe directory", func(t *testing.T) {
		dir := t.TempDir()
		testutil.NoError(t, os.Chmod(dir, 0777))
		t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
		path := filepath.Join(dir, "agent.json.managed.json")
		storage := testStore(t, path)
		if raw, err := storage.Read(); err != nil || raw != nil {
			t.Fatalf("missing sidecar should be optional: %q, %v", raw, err)
		}
		testutil.Require(t, storage.Write(context.Background(), nil, []byte("{}")) != nil, "saved state in unsafe directory")
		testutil.NoError(t, os.WriteFile(path, []byte("{}"), 0600))
		if _, err := storage.Read(); err == nil {
			t.Fatal("read existing state in unsafe directory")
		}
	})
	t.Run("reject outside policy and links", func(t *testing.T) {
		dir := t.TempDir()
		testutil.NoError(t, os.Chmod(dir, 0700))
		path := filepath.Join(dir, "agent.json.managed.json")
		blocked, err := Open(path, func(string) bool { return true }, nil)
		testutil.NoError(t, err)
		testutil.Require(t, blocked.Write(context.Background(), nil, []byte("{}")) != nil, "saved inside allowed root")
		blocked.Close()
		target := filepath.Join(dir, "target")
		testutil.NoError(t, os.WriteFile(target, []byte("original"), 0600))
		for _, link := range []func(string, string) error{os.Symlink, os.Link} {
			testutil.NoError(t, link(target, path))
			storage := testStore(t, path)
			if _, err := storage.Read(); err == nil {
				t.Fatal("accepted linked sidecar")
			}
			testutil.Require(t, storage.Write(context.Background(), nil, []byte("replacement")) != nil, "replaced linked sidecar")
			storage.Close()
			testutil.NoError(t, os.Remove(path))
			contents, err := os.ReadFile(target)
			testutil.Require(t, err == nil && string(contents) == "original", "link target was changed")
		}
	})
	t.Run("permissions and canceled publication", func(t *testing.T) {
		dir := t.TempDir()
		testutil.NoError(t, os.Chmod(dir, 0700))
		path := filepath.Join(dir, "agent.json.managed.json")
		testutil.NoError(t, os.WriteFile(path, []byte("old"), 0644))
		testutil.NoError(t, os.Chmod(path, 0644))
		storage := testStore(t, path)
		if _, err := storage.Read(); err == nil {
			t.Fatal("accepted a world-readable sidecar")
		}
		testutil.NoError(t, os.Chmod(path, 0600))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := storage.Write(ctx, []byte("old"), []byte("new")); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled save returned %v", err)
		}
		contents, err := os.ReadFile(path)
		testutil.Require(t, err == nil && string(contents) == "old", "canceled save changed the sidecar")
		entries, err := os.ReadDir(dir)
		testutil.Requiref(t, err == nil && len(entries) == 1, "canceled save left temporary files: %v, %v", entries, err)
	})
}

func TestManagedAgentConfigCreatesPrivateStateUnderSharedConfigDirectory(t *testing.T) {
	parent := t.TempDir()
	testutil.NoError(t, os.Chmod(parent, 0775))
	path := Path(filepath.Join(parent, "agent.json"), "device")
	storage := testStore(t, path)
	if raw, err := storage.Read(); err != nil || raw != nil {
		t.Fatalf("optional state was not absent: %q, %v", raw, err)
	}
	if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("startup unexpectedly created state directory: %v", err)
	}
	testutil.NoError(t, storage.Write(context.Background(), nil, []byte("{}")))
	info, err := os.Stat(filepath.Dir(path))
	testutil.Requiref(t, err == nil && info.Mode().Perm() == 0700, "state directory is not private: %v, %v", info, err)
	info, err = os.Stat(parent)
	testutil.Requiref(t, err == nil && info.Mode().Perm() == 0775, "config directory permissions changed: %v, %v", info, err)
}

func TestManagedConfigSerializesAcrossStores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "config.json")
	first := testStore(t, path)
	second := testStore(t, path)
	testutil.NoError(t, first.openDirectory(true))
	unlock, err := first.lock(first.name)
	testutil.NoError(t, err)
	if err := second.Write(context.Background(), nil, []byte("next")); !errors.Is(err, ErrBusy) {
		unlock()
		t.Fatalf("concurrent writer returned %v", err)
	}
	unlock()
	testutil.NoError(t, first.Write(context.Background(), nil, []byte("first")))
	if err := second.Write(context.Background(), nil, []byte("stale")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale writer returned %v", err)
	}
}
