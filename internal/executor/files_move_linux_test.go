package executor

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestMoveCheckedRevalidatesSource(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  func(t *testing.T, workspace string)
		wantErr string
	}{
		{name: "unchanged"},
		{
			name: "content changed",
			change: func(t *testing.T, workspace string) {
				t.Helper()
				testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "source"), []byte("changed content"), 0600))
			},
			wantErr: "source changed during move",
		},
		{
			name: "source replaced",
			change: func(t *testing.T, workspace string) {
				t.Helper()
				testutil.NoError(t, os.Rename(filepath.Join(workspace, "source"), filepath.Join(workspace, "original")))
				testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "source"), []byte("original"), 0600))
			},
			wantErr: "source changed during move",
		},
		{
			name: "source replaced by symlink",
			change: func(t *testing.T, workspace string) {
				t.Helper()
				testutil.NoError(t, os.Rename(filepath.Join(workspace, "source"), filepath.Join(workspace, "original")))
				testutil.NoError(t, os.Symlink("original", filepath.Join(workspace, "source")))
			},
			wantErr: "source changed during move",
		},
		{
			name: "source gains hard link",
			change: func(t *testing.T, workspace string) {
				t.Helper()
				testutil.NoError(t, os.Link(filepath.Join(workspace, "source"), filepath.Join(workspace, "link")))
			},
			wantErr: "hard-linked files are not permitted",
		},
		{
			name: "protected path retargeted to source",
			change: func(t *testing.T, workspace string) {
				t.Helper()
				protected := filepath.Join(workspace, "protected")
				testutil.NoError(t, os.Remove(protected))
				testutil.NoError(t, os.Symlink("source", protected))
			},
			wantErr: "file aliases a protected path",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			source := filepath.Join(workspace, "source")
			protected := filepath.Join(workspace, "protected")
			testutil.NoError(t, os.WriteFile(source, []byte("original"), 0600))
			testutil.NoError(t, os.WriteFile(protected, []byte("protected"), 0600))
			e := testExecutor(t, Config{Workspace: workspace, DenyPaths: []string{protected}})
			s := e.acquire()
			defer e.release(s)
			src, f, meta, err := s.openRead("source", true)
			testutil.NoError(t, err)
			defer f.Close()
			version, err := hostfs.CaptureVersion(f)
			testutil.NoError(t, err)
			dst, err := s.policy.Resolve("destination")
			testutil.NoError(t, err)
			if tc.change != nil {
				tc.change(t, workspace)
			}
			err = s.moveChecked(t.Context(), src, dst, f, version)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("moveChecked error = %v, want %q", err, tc.wantErr)
				}
				if _, err := os.Lstat(filepath.Join(workspace, "destination")); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("destination was created: %v", err)
				}
				return
			}
			testutil.NoError(t, err)
			moved, err := hostfs.StatNoFollow(filepath.Join(workspace, "destination"))
			testutil.Requiref(t, err == nil && meta.ID == moved.ID, "destination is not the opened source: info=%v, err=%v", moved, err)
			if _, err := os.Lstat(source); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("source still exists: %v", err)
			}
		})
	}
}

func TestMoveCheckedPreservesExistingDestination(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "source"), "source")
	testWrite(t, filepath.Join(workspace, "destination"), "destination")
	e := testExecutor(t, Config{Workspace: workspace})
	result := callFileTool(t, t.Context(), e, "move_file", map[string]any{"source": "source", "destination": "destination"})
	if !result.IsError {
		t.Fatalf("move to existing destination succeeded: %v", result.Value)
	}
	for name, want := range map[string]string{"source": "source", "destination": "destination"} {
		data, err := os.ReadFile(filepath.Join(workspace, name))
		if err != nil || string(data) != want {
			t.Errorf("%s = %q, %v; want %q", name, data, err, want)
		}
	}
}

func TestMoveCheckedRejectsDifferentDirectoryEntry(t *testing.T) {
	for _, symlink := range []bool{false, true} {
		name := "different file"
		if symlink {
			name = "symlink to opened file"
		}
		t.Run(name, func(t *testing.T) {
			workspace := t.TempDir()
			source := filepath.Join(workspace, "source")
			testWrite(t, source, "content")
			e := testExecutor(t, Config{Workspace: workspace})
			s := e.acquire()
			defer e.release(s)
			src, f, _, err := s.openRead("source", true)
			testutil.NoError(t, err)
			defer f.Close()
			testutil.NoError(t, os.Rename(source, filepath.Join(workspace, "original")))
			if symlink {
				err = os.Symlink("original", source)
			} else {
				err = os.WriteFile(source, []byte("content"), 0600)
			}
			testutil.NoError(t, err)
			// Use a fresh snapshot of the opened file so this exercises the
			// parent-relative directory entry check independently of version changes.
			version, err := hostfs.CaptureVersion(f)
			testutil.NoError(t, err)
			dst, err := s.policy.Resolve("destination")
			testutil.NoError(t, err)
			if err := s.moveChecked(t.Context(), src, dst, f, version); err == nil || !strings.Contains(err.Error(), "source changed during move") {
				t.Fatalf("moveChecked error = %v, want source changed", err)
			}
			if _, err := os.Lstat(filepath.Join(workspace, "destination")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("destination was created: %v", err)
			}
		})
	}
}

func makeMoveDirLink(t *testing.T, target, name string) {
	t.Helper()
	testutil.NoError(t, os.Symlink(target, name))
}
