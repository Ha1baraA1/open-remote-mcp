//go:build linux || windows || darwin

package agentconfig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func writeTestState(t *testing.T, path string, raw []byte) *Store {
	t.Helper()
	store := testStore(t, path)
	testutil.NoError(t, store.Write(context.Background(), nil, raw))
	return store
}

// Each fixture gets its own key in the account's stable lock directory.
func removeFixtureRunLock(t *testing.T, path string) {
	t.Helper()
	lock, err := PrimaryRunLockPath(path)
	testutil.NoError(t, err)
	t.Cleanup(func() {
		if err := os.Remove(lock); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("remove fixture run lock: %v", err)
		}
	})
}

func testReadOnlyRunLock(t *testing.T, path string) {
	t.Helper()
	release, err := Hold(path)
	testutil.NoError(t, err)
	if _, err := Hold(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("second hold = %v", err)
	}
	if _, err := Reset(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("reset while held = %v", err)
	}
	release()
	if backup, err := Reset(path); err != nil || backup != "" {
		t.Fatalf("reset absent state = %q, %v", backup, err)
	}
}

func resetFixtureFiles(t *testing.T) []string {
	t.Helper()
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
	removeFixtureRunLock(t, path)
	writeTestState(t, path, []byte("secret"))
	backup, err := Reset(path)
	if err != nil && !(runtime.GOOS == "windows" && errors.Is(err, ErrUnconfirmed)) {
		t.Fatal(err)
	}
	primary, err := PrimaryRunLockPath(path)
	testutil.NoError(t, err)
	return []string{backup, ResetMarkerPath(path), primary}
}

func TestStartAndResetWaitForSharedRunLockProbe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		action func(string) error
	}{
		{
			name: "startup",
			action: func(path string) error {
				release, err := Hold(path)
				if err == nil {
					release()
				}
				return err
			},
		},
		{
			name: "reset",
			action: func(path string) error {
				_, err := Reset(path)
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
			removeFixtureRunLock(t, path)
			writeTestState(t, path, []byte("managed"))
			release, err := Hold(path)
			testutil.NoError(t, err)
			release()
			lock, err := PrimaryRunLockPath(path)
			testutil.NoError(t, err)
			// Pause a read-only lock probe long enough to overlap the writer.
			resume := pauseRunLockProbe(t, lock)
			if running, err := Running(path); err != nil || running {
				t.Fatalf("running during a shared probe = %v, %v", running, err)
			}
			result := make(chan error, 1)
			go func() { result <- tc.action(path) }()
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("shared status probe prevented %s: %v", tc.name, err)
				}
				return
			case <-time.After(25 * time.Millisecond):
			}
			resume()
			if err := <-result; err != nil {
				t.Fatalf("%s after probe finished: %v", tc.name, err)
			}
		})
	}
}

func TestResetKeepsBackupAndRefusesWhileHeld(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
	removeFixtureRunLock(t, path)
	if backup, err := Reset(path); err != nil || backup != "" {
		t.Fatalf("reset without a record: %q %v", backup, err)
	}
	store := writeTestState(t, path, []byte(`{"version":1}`))
	status, err := store.InitStatus(t.Context(), "pc", statusTestHub, strings.Repeat("a", 64), time.Now())
	testutil.NoError(t, err)
	release, err := Hold(path)
	testutil.NoError(t, err)
	if _, err := Hold(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("second hold: %v", err)
	}
	if _, err := Reset(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("reset while an Agent runs: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("a refused reset removed the record")
	}
	release()
	backup, err := Reset(path)
	testutil.Requiref(t, (err == nil || (runtime.GOOS == "windows" && errors.Is(err, ErrUnconfirmed))) && backup != "", "reset: %q %v", backup, err)
	if kept, err := os.ReadFile(backup); err != nil || string(kept) != `{"version":1}` {
		t.Fatalf("backup: %q %v", kept, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || !ResetMarked(path) {
		t.Fatal("record still exists or the reset is not marked")
	}
	ClearResetMarker(path)
	testutil.Require(t, !ResetMarked(path), "marker was not cleared")
	if got, err := store.ReadStatus(); err != nil || got == nil || *got != *status {
		t.Fatalf("reset changed the status receipt: %+v, %v", got, err)
	}
}

func TestResetRemovalFailureRestoresMarkerAndRetainsState(t *testing.T) {
	for _, existingMarker := range []bool{false, true} {
		t.Run(fmt.Sprint(existingMarker), func(t *testing.T) {
			path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
			raw := []byte(`{"secret":"value"}`)
			store := writeTestState(t, path, raw)
			if existingMarker {
				if _, err := store.ensureResetMarker(filepath.Base(ResetMarkerPath(path))); err != nil {
					t.Fatal(err)
				}
			}
			failure := errors.New("removal failed")
			backup, err := store.resetWithOps(func(string) error { return failure }, store.syncResetDirectory)
			testutil.Requiref(t, backup == "" && errors.Is(err, failure), "reset = %q, %v", backup, err)
			got, err := store.Read()
			testutil.Requiref(t, err == nil && bytes.Equal(got, raw), "state = %q, %v", got, err)
			if got := ResetMarked(path); got != existingMarker {
				t.Fatalf("marker = %v, want %v", got, existingMarker)
			}
			backups, err := filepath.Glob(path + ".bak-*")
			testutil.Requiref(t, err == nil && len(backups) == 0, "failed reset left backups: %v, %v", backups, err)
		})
	}
}

func TestResetUnconfirmedRemovalRetainsBackupAndMarker(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
	raw := []byte(`{"secret":"value"}`)
	store := writeTestState(t, path, raw)
	backup, err := store.resetWithOps(func(name string) error {
		if err := store.removeResetFile(name); err != nil {
			return err
		}
		return errors.New("completion could not be confirmed")
	}, store.syncResetDirectory)
	testutil.Requiref(t, errors.Is(err, ErrUnconfirmed) && backup != "", "reset = %q, %v", backup, err)
	got, readErr := os.ReadFile(backup)
	testutil.Requiref(t, readErr == nil && bytes.Equal(got, raw), "backup = %q, %v", got, readErr)
	if state, err := store.Read(); err != nil || state != nil || !ResetMarked(path) {
		t.Fatalf("state = %q, %v, marker %v", state, err, ResetMarked(path))
	}
}

func TestResetDirectorySyncFailure(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		t.Run(fmt.Sprint(failAt), func(t *testing.T) {
			path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
			raw := []byte("secret")
			store := writeTestState(t, path, raw)
			syncs := 0
			failure := errors.New("directory sync failed")
			backup, err := store.resetWithOps(store.removeResetFile, func() error {
				syncs++
				if syncs == failAt {
					return failure
				}
				return store.syncResetDirectory()
			})
			if failAt == 1 {
				if !errors.Is(err, failure) || backup != "" || ResetMarked(path) {
					t.Fatalf("pre-removal sync = %q, %v, marker %v", backup, err, ResetMarked(path))
				}
				if got, readErr := store.Read(); readErr != nil || !bytes.Equal(got, raw) {
					t.Fatalf("state = %q, %v", got, readErr)
				}
				return
			}
			if !errors.Is(err, ErrUnconfirmed) || backup == "" || !ResetMarked(path) {
				t.Fatalf("post-removal sync = %q, %v, marker %v", backup, err, ResetMarked(path))
			}
			if got, readErr := os.ReadFile(backup); readErr != nil || !bytes.Equal(got, raw) {
				t.Fatalf("backup = %q, %v", got, readErr)
			}
		})
	}
}

func TestResetRejectsOversizedState(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
	removeFixtureRunLock(t, path)
	writeTestState(t, path, []byte("old"))
	testutil.NoError(t, os.WriteFile(path, bytes.Repeat([]byte{'x'}, MaxBytes+1), 0600))
	if backup, err := Reset(path); err == nil || backup != "" {
		t.Fatalf("oversized reset = %q, %v", backup, err)
	}
	testutil.Require(t, !ResetMarked(path), "oversized state left a reset marker")
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestResetRejectsLinkedStateAndMarker(t *testing.T) {
	for _, linkedMarker := range []bool{false, true} {
		t.Run(fmt.Sprint(linkedMarker), func(t *testing.T) {
			base := t.TempDir()
			path := Path(filepath.Join(base, "agent.json"), "pc")
			removeFixtureRunLock(t, path)
			raw := []byte(`{"secret":"value"}`)
			store := writeTestState(t, path, raw)
			target := filepath.Join(base, "target")
			testutil.NoError(t, os.WriteFile(target, []byte("target"), 0600))
			link := path
			if linkedMarker {
				link = ResetMarkerPath(path)
			} else if err := store.removeResetFile(filepath.Base(path)); err != nil {
				t.Fatal(err)
			}
			createManagedTestSymlink(t, target, link)
			if backup, err := Reset(path); err == nil || backup != "" {
				t.Fatalf("linked reset = %q, %v", backup, err)
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != "target" {
				t.Fatalf("link target changed: %q, %v", got, err)
			}
			if linkedMarker {
				if got, err := store.Read(); err != nil || !bytes.Equal(got, raw) {
					t.Fatalf("state changed: %q, %v", got, err)
				}
			}
		})
	}
}

func TestPrimaryRunLockPathIndependentOfEnvironment(t *testing.T) {
	path := Path(filepath.Join(t.TempDir(), "agent.json"), "pc")
	first, err := PrimaryRunLockPath(path)
	testutil.NoError(t, err)
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	second, err := PrimaryRunLockPath(path)
	testutil.Requiref(t, err == nil && second == first && filepath.IsAbs(first), "lock path changed: %q, %q, %v", first, second, err)
}

func TestRunLocksAreScopedToStatePath(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "agent.json")
	first := Path(configPath, "first")
	second := Path(configPath, "second")
	removeFixtureRunLock(t, first)
	removeFixtureRunLock(t, second)
	firstLock, err := PrimaryRunLockPath(first)
	testutil.NoError(t, err)
	secondLock, err := PrimaryRunLockPath(second)
	testutil.NoError(t, err)
	testutil.Require(t, firstLock != secondLock, "different device states share the same run lock")
	releaseFirst, err := Hold(first)
	testutil.NoError(t, err)
	defer releaseFirst()
	releaseSecond, err := Hold(second)
	testutil.Requiref(t, err == nil, "different device states must run independently: %v", err)
	defer releaseSecond()
}
