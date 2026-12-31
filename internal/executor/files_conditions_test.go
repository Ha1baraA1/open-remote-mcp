//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/google/jsonschema-go/jsonschema"
)

func fileToolSchema(t *testing.T, name string) *jsonschema.Resolved {
	t.Helper()
	for _, tool := range Tools() {
		if tool.Name == name {
			var schema jsonschema.Schema
			testutil.NoError(t, json.Unmarshal(testArgs(t, tool.InputSchema), &schema))
			resolved, err := schema.Resolve(nil)
			testutil.NoError(t, err)
			return resolved
		}
	}
	t.Fatalf("missing tool %q", name)
	return nil
}

func TestFileMutationConditionsRejectedBeforeFilesystemChanges(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	file := filepath.Join(workspace, "f")
	testWrite(t, file, "before")
	base := readFileRevision(t, e, "f")
	schemas := map[string]*jsonschema.Resolved{
		"write_file": fileToolSchema(t, "write_file"),
		"edit_file":  fileToolSchema(t, "edit_file"),
	}
	testutil.NoError(t, schemas["write_file"].Validate(map[string]any{"path": "new/f", "if_absent": true, "content": "after"}))
	testutil.NoError(t, schemas["write_file"].Validate(map[string]any{"path": "f", "if_revision": base, "content": "after"}))
	for _, tc := range []struct {
		name, tool string
		args       map[string]any
	}{
		{"old write", "write_file", map[string]any{}},
		{"both", "write_file", map[string]any{"if_absent": true, "if_revision": base}},
		{"false", "write_file", map[string]any{"if_absent": false}},
		{"false with revision", "write_file", map[string]any{"if_absent": false, "if_revision": base}},
		{"null absent", "write_file", map[string]any{"if_absent": nil, "if_revision": base}},
		{"null revision", "write_file", map[string]any{"if_absent": true, "if_revision": nil}},
		{"noncanonical suffix", "write_file", map[string]any{"if_revision": base[:45] + "B"}},
		{"padded", "write_file", map[string]any{"if_revision": base + "="}},
		{"wrong case", "write_file", map[string]any{"IF_ABSENT": true}},
		{"old edit", "edit_file", map[string]any{"old_text": "before", "new_text": "after"}},
		{"old range", "edit_file", map[string]any{"start_line": 1, "end_line": 1, "expected_start_prefix": "b", "expected_end_prefix": "b", "new_text": "after"}},
		{"old batch", "edit_file", map[string]any{"edits": []any{map[string]any{"old_text": "before", "new_text": "after"}}}},
		{"nested condition", "edit_file", map[string]any{"if_revision": base, "edits": []any{map[string]any{"if_revision": base, "old_text": "before", "new_text": "after"}}}},
		{"null edit", "edit_file", map[string]any{"if_revision": nil, "old_text": "before", "new_text": "after"}},
		{"unknown version", "edit_file", map[string]any{"if_revision": "r2." + base[3:], "old_text": "before", "new_text": "after"}},
		{"create via edit", "edit_file", map[string]any{"if_absent": true, "old_text": "before", "new_text": "after"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tool == "write_file" {
				tc.args["path"], tc.args["content"] = "new/f", "after"
			} else {
				tc.args["path"] = "f"
			}
			if err := schemas[tc.tool].Validate(tc.args); err == nil {
				t.Fatal("tool schema accepted invalid arguments")
			}
			result := callFileTool(t, t.Context(), e, tc.tool, tc.args)
			if !result.IsError || result.Meta != nil && result.Meta.Status == "file_changed" {
				t.Fatalf("expected an invalid request before any revision check, got %+v", result)
			}
			if _, err := os.Stat(filepath.Join(workspace, "new")); !os.IsNotExist(err) {
				t.Fatalf("invalid write created a parent: %v", err)
			}
			if readFileRevision(t, e, "f") != base {
				t.Fatal("invalid request changed the target")
			}
		})
	}
}

func TestFileRevisionIsProcessLocal(t *testing.T) {
	const key = "REMOTE_MCP_TEST_PRIOR_REVISION"
	if before := os.Getenv(key); before != "" {
		workspace, err := os.Getwd()
		testutil.NoError(t, err)
		e := testExecutor(t, Config{Workspace: workspace})
		testutil.Require(t, readFileRevision(t, e, "sample") != before, "revision survived an Agent restart")
		requireFileConflict(t, callFileTool(t, t.Context(), e, "write_file", map[string]any{
			"path": "sample", "if_revision": before, "content": "stale",
		}), "file_changed")
		return
	}
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sample"), "original")
	e := testExecutor(t, Config{Workspace: workspace})
	base := readFileRevision(t, e, "sample")
	executable, err := os.Executable()
	testutil.NoError(t, err)
	cmd := exec.CommandContext(t.Context(), executable, "-test.run=^"+t.Name()+"$")
	cmd.Dir = workspace
	cmd.Env = append(cmd.Environ(), key+"="+base, "GORACE=atexit_sleep_ms=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fresh executor process: %v\n%s", err, output)
	}
	testutil.Require(t, readFileRevision(t, e, "sample") == base, "other process changed the file")
}

func TestPublishedFileSyncFailureIsNotAConflict(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	e.current.syncDir = func(*hostfs.Dir) error {
		return &os.PathError{Op: "sync", Path: workspace, Err: context.DeadlineExceeded}
	}
	for _, tool := range []string{"write_file", "edit_file"} {
		t.Run(tool, func(t *testing.T) {
			file := filepath.Join(workspace, tool)
			args := map[string]any{"path": tool, "if_absent": true, "content": "published"}
			if tool == "edit_file" {
				testWrite(t, file, "before")
				args = map[string]any{"path": tool, "if_revision": readFileRevision(t, e, tool), "old_text": "before", "new_text": "published"}
			}
			result := callFileTool(t, t.Context(), e, tool, args)
			if !result.IsError || result.Meta == nil || result.Meta.Status != device.StatusFilePublishedUnsynced {
				t.Fatalf("publication status lost after sync failure: %+v", result)
			}
			value := result.Value.(map[string]any)
			message := value["error"].(string)
			if _, ok := value["file_revision"]; ok || value["status"] != "file_published_unsynced" || !strings.Contains(message, "published") || strings.Contains(message, workspace) {
				t.Fatalf("unexpected publication result: %+v", value)
			}
			content, err := os.ReadFile(file)
			testutil.NoError(t, err)
			testutil.Requiref(t, string(content) == "published", "published content = %q", content)
		})
	}
}
