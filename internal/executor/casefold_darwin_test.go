//go:build darwin

package executor

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDarwinAPFSCaseVariantDenyReadonlyAndConcurrentWriteLock(t *testing.T) {
	ws, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)

	testWrite(t, filepath.Join(ws, ".env"), "SECRET=1\n")
	testWrite(t, filepath.Join(ws, "Secret", "key.txt"), "private\n")
	testWrite(t, filepath.Join(ws, "ReadOnly", "doc.txt"), "immutable\n")
	testWrite(t, filepath.Join(ws, "Shared.txt"), "seed\n")

	e := testExecutor(t, Config{
		Workspace:     ws,
		DenyNames:     []string{".env"},
		DenyPaths:     []string{filepath.Join(ws, "secret")},
		ReadonlyPaths: []string{filepath.Join(ws, "readonly")},
	})

	for _, deniedRead := range []string{".ENV", ".Env", "SECRET/KEY.TXT", "secret/key.txt"} {
		res := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": deniedRead})
		if !res.IsError {
			t.Fatalf("read_file(%q) unexpectedly succeeded: %+v", deniedRead, res.Value)
		}
	}

	roRead := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "READONLY/DOC.TXT"})
	if _, err := os.Stat(filepath.Join(ws, "READONLY", "DOC.TXT")); err == nil && roRead.IsError {
		t.Fatalf("read_file on case-insensitive APFS readonly file failed: %+v", roRead.Value)
	}
	for _, deniedWrite := range []string{"READONLY/DOC.TXT", "readonly/new.txt", ".ENV", "SECRET/new.txt"} {
		res := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": deniedWrite, "content": "tamper", "if_absent": true})
		if !res.IsError {
			t.Fatalf("write_file(%q) unexpectedly succeeded: %+v", deniedWrite, res.Value)
		}
	}

	// Concurrent writes across case variants must serialize cleanly via folded lock keys.
	if _, err := os.Stat(filepath.Join(ws, "shared.txt")); err == nil {
		var wg sync.WaitGroup
		variants := []string{"Shared.txt", "shared.txt", "SHARED.TXT", "sHaReD.tXt"}
		revision := readFileRevision(t, e, variants[0])
		for _, name := range variants[1:] {
			if readFileRevision(t, e, name) != revision {
				t.Fatalf("%q resolved to a different revision", name)
			}
		}
		var results [16]device.Result
		for i := range results {
			wg.Go(func() {
				results[i] = callFileTool(t, t.Context(), e, "write_file", map[string]any{
					"path": variants[i%len(variants)], "if_revision": revision,
					"content": fmt.Sprintf("payload-%02d\n", i),
				})
			})
		}
		wg.Wait()
		wins := 0
		for _, result := range results {
			if result.IsError {
				requireFileConflict(t, result, "file_changed")
				continue
			}
			wins++
			testutil.Require(t, requireCommittedRevision(t, result) == readFileRevision(t, e, "Shared.txt"), "unexpected winning revision")
		}
		testutil.Requiref(t, wins == 1, "got %d successful writes across case variants", wins)
	}

	// Explicit mode on create and preservation across atomic replace.
	res := callFileTool(t, t.Context(), e, "write_file", map[string]any{
		"path": "run.sh", "content": "#!/bin/sh\necho 1\n", "mode": "0755", "if_absent": true,
	})
	if res.IsError {
		t.Fatalf("write_file with mode 0755 failed: %+v", res.Value)
	}
	res = callFileTool(t, t.Context(), e, "write_file", map[string]any{
		"path": "run.sh", "content": "#!/bin/sh\necho 2\n", "if_revision": requireCommittedRevision(t, res),
	})
	if res.IsError {
		t.Fatalf("atomic replace write_file failed: %+v", res.Value)
	}
	info, err := os.Lstat(filepath.Join(ws, "run.sh"))
	testutil.NoError(t, err)
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("mode after atomic replace = %o, want 0755", info.Mode().Perm())
	}
}
