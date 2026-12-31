//go:build linux || windows || darwin

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func requireCommittedRevision(t testing.TB, result device.Result) string {
	t.Helper()
	if result.IsError {
		t.Fatal(result.Value)
	}
	revision, ok := result.Value.(map[string]any)["file_revision"].(string)
	if !ok || len(revision) != 46 || !strings.HasPrefix(revision, "r1.") {
		t.Fatalf("missing or malformed file_revision: %q", revision)
	}
	return revision
}

func requireFileConflict(t testing.TB, result device.Result, status string) {
	t.Helper()
	fields, ok := result.Value.(map[string]any)
	_, hasRevision := fields["file_revision"]
	if !ok || !result.IsError || result.Meta == nil || result.Meta.Status != status || fields["status"] != status || hasRevision {
		t.Fatalf("want %s without a replacement revision, got %+v", status, result)
	}
}

func TestConcurrentFileMutations(t *testing.T) {
	const initial = "x=1\ny=1\n"
	for _, tc := range []struct {
		name, tool, conflict string
		otherGrant           bool
		old, new, want       [2]string
	}{
		{name: "race to create", tool: "write_file", conflict: "file_exists", want: [2]string{"one", "two"}},
		{name: "overwrite from same revision", tool: "write_file", conflict: "file_changed", want: [2]string{"x=2\ny=1\n", "x=1\ny=2\n"}},
		{name: "edit same line", tool: "edit_file", conflict: "file_changed",
			old: [2]string{"x=1\n", "x=1\n"}, new: [2]string{"x=2\n", "x=3\n"}, want: [2]string{"x=2\ny=1\n", "x=3\ny=1\n"}},
		{name: "edit different lines", tool: "edit_file", conflict: "file_changed",
			old: [2]string{"x=1\n", "y=1\n"}, new: [2]string{"x=2\n", "y=3\n"}, want: [2]string{"x=2\ny=1\n", "x=1\ny=3\n"}},
		{name: "different grants", tool: "write_file", otherGrant: true, conflict: "file_changed", want: [2]string{"one", "two"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Workspace: t.TempDir()}
			executors := [2]*Executor{testExecutor(t, cfg), testExecutor(t, cfg)}
			ws, _ := executors[0].PinnedPaths()
			paths := [2]string{"a", filepath.Join(ws, "a")}
			if tc.conflict != "file_exists" {
				testWrite(t, filepath.Join(ws, "a"), initial)
			}
			grants := [2]string{"first", "first"}
			if tc.otherGrant {
				grants[1] = "second"
			}
			var contexts [2]context.Context
			var requests [2]device.ExecRequest
			var revisions [2]string
			for i, e := range executors {
				ctx := device.WithCallInfo(t.Context(), device.CallInfo{GrantID: grants[i]})
				contexts[i] = ctx
				args := map[string]any{"path": paths[i]}
				if tc.conflict == "file_exists" {
					args["if_absent"] = true
				} else {
					revisions[i] = requireCommittedRevision(t, callFileTool(t, ctx, e, "read_file", args))
					args["if_revision"] = revisions[i]
				}
				if tc.tool == "write_file" {
					args["content"] = tc.want[i]
				} else {
					args["old_text"], args["new_text"] = tc.old[i], tc.new[i]
				}
				requests[i] = device.ExecRequest{Name: tc.tool, Args: testArgs(t, args)}
			}
			if (revisions[0] != revisions[1]) != tc.otherGrant {
				t.Fatal("unexpected revision equality across paths or grants")
			}

			start := make(chan struct{})
			var results [2]device.Result
			var wg sync.WaitGroup
			for i, e := range executors {
				wg.Go(func() {
					<-start
					results[i] = e.Execute(contexts[i], requests[i])
				})
			}
			close(start)
			wg.Wait()

			if results[0].IsError == results[1].IsError {
				t.Fatalf("expected exactly one commit: %+v", results)
			}
			for i, result := range results {
				if result.IsError {
					requireFileConflict(t, result, tc.conflict)
					continue
				}
				revision := requireCommittedRevision(t, result)
				if tc.tool == "write_file" && result.Value.(map[string]any)["created"] != (tc.conflict == "file_exists") {
					t.Fatalf("wrong creation flag: %+v", result.Value)
				}
				read := callFileTool(t, contexts[i], executors[1-i], "read_file", map[string]any{"path": paths[i]})
				if got := requireCommittedRevision(t, read); got != revision || read.Value.(map[string]any)["content"] != tc.want[i] {
					t.Fatalf("committed revision or content differs from winner %d: %+v", i, read.Value)
				}
			}
		})
	}
}

func TestIndependentPathsDuringFileCommit(t *testing.T) {
	cfg := Config{Workspace: t.TempDir()}
	a, b := testExecutor(t, cfg), testExecutor(t, cfg)
	testWrite(t, filepath.Join(cfg.Workspace, "a"), "base")
	ctx := device.WithCallInfo(t.Context(), device.CallInfo{GrantID: "shared"})
	base := requireCommittedRevision(t, callFileTool(t, ctx, a, "read_file", map[string]any{"path": "a"}))
	write := device.ExecRequest{Name: "write_file", Args: testArgs(t, map[string]any{
		"path": "a", "if_revision": base, "content": "committed",
	})}
	edit := device.ExecRequest{Name: "edit_file", Args: testArgs(t, map[string]any{
		"path": "a", "if_revision": base, "old_text": "base", "new_text": "stale",
	})}
	synctest.Test(t, func(t *testing.T) {
		// Pause after rename while the path lock still protects the first commit.
		release := make(chan struct{})
		a.current.syncDir = func(dir *hostfs.Dir) error {
			<-release
			return dir.Sync()
		}
		first, same := make(chan device.Result, 1), make(chan device.Result, 1)
		go func() { first <- a.Execute(ctx, write) }()
		synctest.Wait()
		go func() { same <- b.Execute(ctx, edit) }()
		synctest.Wait()
		other := callFileTool(t, ctx, b, "write_file", map[string]any{"path": "b", "if_absent": true, "content": "independent"})
		waiting := len(first) == 0 && len(same) == 0
		published := callFileTool(t, ctx, b, "read_file", map[string]any{"path": "a"})
		// An external writer can change the file even before the first call returns.
		err := os.WriteFile(filepath.Join(cfg.Workspace, "a"), []byte("external"), 0600)
		close(release)
		testutil.NoError(t, err)
		committed := requireCommittedRevision(t, <-first)
		if committed != requireCommittedRevision(t, published) || published.Value.(map[string]any)["content"] != "committed" {
			t.Fatal("write_file returned a revision for a later change")
		}
		requireFileConflict(t, <-same, "file_changed")
		requireCommittedRevision(t, other)
		testutil.Require(t, waiting, "same-path mutation passed an in-flight commit")
	})
}

func TestStaleFileEditsRequireReview(t *testing.T) {
	cfg := Config{Workspace: t.TempDir()}
	a, b := testExecutor(t, cfg), testExecutor(t, cfg)
	ctx := device.WithCallInfo(t.Context(), device.CallInfo{GrantID: "shared"})
	path := filepath.Join(cfg.Workspace, "notes")
	testWrite(t, path, "begin\nx=1\nend\n")
	base := requireCommittedRevision(t, callFileTool(t, ctx, b, "read_file", map[string]any{"path": "notes"}))
	committed := requireCommittedRevision(t, callFileTool(t, ctx, a, "edit_file", map[string]any{
		"path": "notes", "if_revision": base, "old_text": "x=1", "new_text": "x=10",
	}))
	for _, draft := range []map[string]any{
		{"old_text": "x=1", "new_text": "x=2"},
		{"start_line": 1, "end_line": 3, "expected_start_prefix": "begin", "expected_end_prefix": "end", "new_text": "replacement"},
		{"edits": []map[string]string{{"old_text": "begin", "new_text": "start"}, {"old_text": "end", "new_text": "stop"}}},
	} {
		draft["path"], draft["if_revision"] = "notes", base
		requireFileConflict(t, callFileTool(t, ctx, b, "edit_file", draft), "file_changed")
	}
	got, err := os.ReadFile(path)
	testutil.NoError(t, err)
	testutil.Requiref(t, string(got) == "begin\nx=10\nend\n", "stale edit changed the file to %q", got)
	next := requireCommittedRevision(t, callFileTool(t, ctx, b, "write_file", map[string]any{
		"path": "notes", "if_revision": committed, "content": "begin\nx=11\nend\n",
	}))
	requireCommittedRevision(t, callFileTool(t, ctx, a, "edit_file", map[string]any{
		"path": "notes", "if_revision": next, "old_text": "x=11", "new_text": "x=12",
	}))
}

func TestFileRevisionBoundToGrantPathAndObject(t *testing.T) {
	ws := t.TempDir()
	e := testExecutor(t, Config{Workspace: ws})
	a := device.WithCallInfo(t.Context(), device.CallInfo{GrantID: "a"})
	b := device.WithCallInfo(t.Context(), device.CallInfo{GrantID: "b"})
	path := filepath.Join(ws, "dir", "a")
	moved := filepath.Join(ws, "b")
	testWrite(t, path, "same")
	revision := requireCommittedRevision(t, callFileTool(t, a, e, "read_file", map[string]any{"path": path}))
	reject := func(ctx context.Context, target string) {
		t.Helper()
		requireFileConflict(t, callFileTool(t, ctx, e, "write_file", map[string]any{
			"path": target, "if_revision": revision, "content": "overwrite",
		}), "file_changed")
		requireFileConflict(t, callFileTool(t, ctx, e, "edit_file", map[string]any{
			"path": target, "if_revision": revision, "old_text": "same", "new_text": "replace",
		}), "file_changed")
	}
	reject(b, path)
	testutil.NoError(t, os.Rename(path, moved))
	reject(a, moved)
	reject(a, path)
	// Keep the original object alive so its ID cannot be reused.
	testWrite(t, path, "same")
	reject(a, path)
	for _, p := range []string{path, moved} {
		data, err := os.ReadFile(p)
		testutil.NoError(t, err)
		testutil.Requiref(t, string(data) == "same", "changed %s to %q", p, data)
	}
	testutil.NoError(t, os.Remove(path))
	testutil.NoError(t, os.Mkdir(path, 0700))
	reject(a, path)
	testutil.NoError(t, os.Remove(path))
	testutil.NoError(t, os.Remove(filepath.Dir(path)))
	reject(a, path)
	_, err := os.Stat(filepath.Dir(path))
	testutil.Requiref(t, errors.Is(err, os.ErrNotExist), "stale overwrite recreated a missing parent: %v", err)
	testWrite(t, filepath.Dir(path), "new file")
	reject(a, path)
}

func TestFileRevisionIncludesBytesBeyondReadPage(t *testing.T) {
	ws := t.TempDir()
	e := testExecutor(t, Config{Workspace: ws})
	ctx := device.WithCallInfo(t.Context(), device.CallInfo{GrantID: "a"})
	path := filepath.Join(ws, "notes")
	prefix := "first\r\nsecond\n" + strings.Repeat("界", 32<<10)
	created := requireCommittedRevision(t, callFileTool(t, ctx, e, "write_file", map[string]any{
		"path": path, "if_absent": true, "content": prefix + "1",
	}))
	info, err := os.Stat(path)
	testutil.NoError(t, err)
	firstPage := func() string {
		t.Helper()
		page := callFileTool(t, ctx, e, "read_file", map[string]any{"path": path, "end_line": 1})
		revision := requireCommittedRevision(t, page)
		testutil.Require(t, page.Value.(map[string]any)["content"] == "first\r\n", "first page changed")
		return revision
	}
	base := firstPage()
	testutil.Require(t, base == created, "streamed page revision differs from the published bytes")
	tail := callFileTool(t, ctx, e, "read_file", map[string]any{"path": path, "tail_lines": 1})
	testutil.Require(t, requireCommittedRevision(t, tail) == base, "tail and first page gave different revisions")
	testWrite(t, path, prefix+"2")
	testutil.NoError(t, os.Chtimes(path, info.ModTime(), info.ModTime()))
	testutil.Require(t, firstPage() != base, "same-size off-page mutation left the revision unchanged")
	requireFileConflict(t, callFileTool(t, ctx, e, "edit_file", map[string]any{
		"path": path, "if_revision": base, "old_text": "first", "new_text": "changed",
	}), "file_changed")
}
