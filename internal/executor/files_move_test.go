//go:build linux || windows || darwin

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestMoveFileAndDirectoryCreateParents(t *testing.T) {
	for _, source := range []string{"file", "tree"} {
		t.Run(source, func(t *testing.T) {
			ws := t.TempDir()
			src := filepath.Join(ws, source)
			if source == "tree" {
				testWrite(t, filepath.Join(src, "sub", "hidden"), "payload")
			} else {
				testWrite(t, src, "payload")
			}
			before, err := hostfs.StatNoFollow(src)
			testutil.NoError(t, err)
			e := testExecutor(t, Config{Workspace: ws, DenyNames: []string{"hidden"}})
			dst := filepath.Join("new", "sub", "moved")
			args := map[string]any{"source": source, "destination": dst}
			result := callFileTool(t, t.Context(), e, "move_file", args)
			_, err = os.Stat(filepath.Join(ws, "new"))
			testutil.Requiref(t, result.IsError && errors.Is(err, os.ErrNotExist), "implicit parent creation: %+v, stat = %v", result, err)

			args["create_parents"] = true
			result = callFileTool(t, t.Context(), e, "move_file", args)
			testutil.Requiref(t, !result.IsError, "move_file: %v", result.Value)
			after, err := hostfs.StatNoFollow(filepath.Join(ws, dst))
			testutil.Requiref(t, err == nil && before.ID == after.ID, "destination identity changed: %v", err)
			_, err = os.Stat(src)
			testutil.Requiref(t, errors.Is(err, os.ErrNotExist), "source still exists: %v", err)
			if source == "tree" {
				hidden := filepath.Join(dst, "sub", "hidden")
				data, err := os.ReadFile(filepath.Join(ws, hidden))
				testutil.Requiref(t, err == nil && string(data) == "payload", "moved child = %q, %v", data, err)
				read := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": hidden})
				testutil.Require(t, read.IsError, "move exposed a denied child")
			}
		})
	}
}

func TestMoveDirectoryPreservesExistingDestinations(t *testing.T) {
	ws := t.TempDir()
	testWrite(t, filepath.Join(ws, "tree", "child"), "payload")
	testWrite(t, filepath.Join(ws, "file"), "keep")
	testutil.NoError(t, os.Mkdir(filepath.Join(ws, "empty"), 0700))
	e := testExecutor(t, Config{Workspace: ws})
	for _, destination := range []string{"file", "empty"} {
		path := filepath.Join(ws, destination)
		before, err := hostfs.StatNoFollow(path)
		testutil.NoError(t, err)
		res := callFileTool(t, t.Context(), e, "move_file", map[string]any{"source": "tree", "destination": destination})
		after, err := hostfs.StatNoFollow(path)
		if !res.IsError || err != nil || before.ID != after.ID {
			t.Fatalf("overwrote %s: %+v, stat = %v", destination, res, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(ws, "tree", "child"))
	testutil.Requiref(t, err == nil && string(data) == "payload", "source child = %q, %v", data, err)
}

func TestMoveDirectoryRejectsInvalidTargets(t *testing.T) {
	ws := t.TempDir()
	testutil.NoError(t, os.Mkdir(filepath.Join(ws, "tree"), 0700))
	e := testExecutor(t, Config{Workspace: ws, ReadonlyPaths: []string{filepath.Join(ws, "output", "target", "protected")}})
	same := "tree"
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		same = "TREE"
	}
	res := callFileTool(t, t.Context(), e, "move_file", map[string]any{"source": "tree", "destination": same})
	testutil.Requiref(t, res.IsError && strings.Contains(res.Value.(map[string]string)["error"], "intermediate"), "same path: %+v", res)
	res = callFileTool(t, t.Context(), e, "move_file", map[string]any{"source": "tree", "destination": "other", "create_parents": nil})
	testutil.Require(t, res.IsError, "accepted create_parents: null")
	for _, parent := range []string{filepath.Join("tree", "sub"), "output"} {
		res := callFileTool(t, t.Context(), e, "move_file", map[string]any{
			"source": "tree", "destination": filepath.Join(parent, "target"), "create_parents": true,
		})
		_, err := os.Stat(filepath.Join(ws, parent))
		testutil.Requiref(t, res.IsError && errors.Is(err, os.ErrNotExist), "invalid destination under %s: %+v, stat = %v", parent, res, err)
	}
}

func TestMoveValidatesSourceBeforeCreatingParents(t *testing.T) {
	base := t.TempDir()
	for _, dir := range []string{"work/real", "root/real", "work-alias", "root-alias", "denied", "readonly", "required", "initial", "live/child", "free"} {
		testutil.NoError(t, os.MkdirAll(filepath.Join(base, dir), 0700))
	}
	workspace := filepath.Join(base, "work-alias", "link")
	root := filepath.Join(base, "root-alias", "link")
	protected := filepath.Join(base, "protected")
	makeMoveDirLink(t, filepath.Join(base, "work", "real"), workspace)
	makeMoveDirLink(t, filepath.Join(base, "root", "real"), root)
	makeMoveDirLink(t, filepath.Join(base, "initial"), protected)
	makeMoveDirLink(t, filepath.Join(base, "free"), filepath.Join(base, "untrusted"))
	testWrite(t, filepath.Join(base, "file"), "payload")
	testutil.NoError(t, os.Link(filepath.Join(base, "file"), filepath.Join(base, "hardlink")))
	e := testExecutor(t, Config{
		Workspace:              workspace,
		AllowedRoots:           []string{base, root},
		DenyPaths:              []string{filepath.Join(base, "denied", "child"), protected},
		ReadonlyPaths:          []string{filepath.Join(base, "readonly", "child")},
		RequiredProtectedPaths: []string{filepath.Join(base, "required", "child")},
	})
	testutil.NoError(t, os.Remove(protected))
	makeMoveDirLink(t, filepath.Join(base, "live", "child"), protected)
	parent := filepath.Join(base, "new")
	move := func(source string) device.Result {
		return callFileTool(t, t.Context(), e, "move_file", map[string]any{
			"source": filepath.Join(base, source), "destination": filepath.Join(parent, "moved"), "create_parents": true,
		})
	}
	for _, source := range []string{
		"missing", "untrusted", "hardlink", "denied", "readonly", "required", "live",
		"work", "work/real", "work-alias", "root", "root/real", "root-alias",
	} {
		res := move(source)
		_, err := os.Stat(parent)
		testutil.Requiref(t, res.IsError && errors.Is(err, os.ErrNotExist), "moving %s: %+v, destination parent stat = %v", source, res, err)
	}
	if res := move("free"); res.IsError {
		t.Fatalf("unrelated directory move failed: %v", res.Value)
	}
}

func TestMoveFileReportsCreatedParentsOnError(t *testing.T) {
	ws := t.TempDir()
	testutil.NoError(t, os.Mkdir(filepath.Join(ws, "tree"), 0700))
	e := testExecutor(t, Config{Workspace: ws})
	parent := filepath.Join("created", "nested")
	res := callFileTool(t, t.Context(), e, "move_file", map[string]any{
		"source": "tree", "destination": filepath.Join(parent, strings.Repeat("x", 256)), "create_parents": true,
	})
	testutil.Require(t, res.IsError, "moved directory to an oversized name")
	message := res.Value.(map[string]string)["error"]
	if !strings.Contains(message, strconv.Quote("created")) || !strings.Contains(message, strconv.Quote(parent)) || strings.Contains(message, ws) {
		t.Fatalf("expected only created request paths in error: %q", message)
	}
	entries, err := os.ReadDir(filepath.Join(ws, parent))
	testutil.Requiref(t, err == nil && len(entries) == 0, "retained parent = %v, %v", entries, err)
}

func TestMoveDirectoryAcrossFilesystems(t *testing.T) {
	ws := t.TempDir()
	other := "/dev/shm"
	if runtime.GOOS == "windows" {
		var err error
		other, err = os.UserCacheDir()
		testutil.NoError(t, err)
	}
	local, err := hostfs.StatNoFollow(ws)
	testutil.NoError(t, err)
	remote, err := hostfs.StatNoFollow(other)
	if err != nil || remote.ID.Dev == local.ID.Dev {
		t.Skipf("no second filesystem at %q: %v", other, err)
	}
	root, err := os.MkdirTemp(other, "remote-mcp-move-")
	if err != nil {
		t.Skipf("second filesystem not writable: %v", err)
	}
	t.Cleanup(func() { testutil.NoError(t, os.RemoveAll(root)) })
	testWrite(t, filepath.Join(ws, "tree", "child"), "payload")
	e := testExecutor(t, Config{Workspace: ws, AllowedRoots: []string{ws, root}})
	dst := filepath.Join(root, "moved")
	res := callFileTool(t, t.Context(), e, "move_file", map[string]any{"source": "tree", "destination": dst})
	testutil.Requiref(t, res.IsError && strings.Contains(res.Value.(map[string]string)["error"], "filesystem boundaries"), "cross-device move: %+v", res)
	_, err = os.Stat(dst)
	testutil.Requiref(t, errors.Is(err, os.ErrNotExist), "destination exists: %v", err)
	data, err := os.ReadFile(filepath.Join(ws, "tree", "child"))
	testutil.Requiref(t, err == nil && string(data) == "payload", "source child = %q, %v", data, err)
}
