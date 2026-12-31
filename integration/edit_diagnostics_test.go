package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func (f *productJobFixture) checkEditDiagnostics(t *testing.T) {
	const path = "ambiguous.cs"
	const original = "first\r\nReleaseMap();\r\nthird\r\nReleaseMap();\r\n"
	file := filepath.Join(f.workspace, path)
	testutil.NoError(t, os.WriteFile(file, []byte(original), 0600))
	revision := assertContent(t, f.client, f.base, f.access, "agent1", path, original)
	type lineRange struct {
		Start int `json:"start_line"`
		End   int `json:"end_line"`
	}
	type diagnostic struct {
		Device         string
		Error          string
		Count          *int `json:"match_count"`
		Lines          []lineRange
		Hint           string
		FileLineEnding string      `json:"file_line_ending"`
		HintLines      []lineRange `json:"hint_lines"`
	}
	sync, err := callTool(t.Context(), f.client, f.base, f.access, 24, "edit_file", map[string]any{
		"device": "agent1", "path": path, "if_revision": revision, "old_text": "ReleaseMap();", "new_text": "replacement",
	})
	testutil.NoError(t, err)
	var got diagnostic
	testutil.NoError(t, json.Unmarshal(sync.Structured, &got))
	if !sync.IsError || got.Device != "agent1" || got.Error != "edit 1: old_text must match exactly once" ||
		got.Count == nil || *got.Count != 2 || !slices.Equal(got.Lines, []lineRange{{2, 2}, {4, 4}}) ||
		strings.Contains(string(sync.Structured), "ReleaseMap") || strings.Contains(string(sync.Structured), "replacement") {
		t.Fatalf("sync edit diagnostic: %s", sync.Structured)
	}

	submit := callJob(t, f.client, f.base, f.access, 25, "submit_job", map[string]any{
		"device": "agent1", "tool": "edit_file", "wait_seconds": 5,
		"arguments": map[string]any{"path": path, "if_revision": revision, "edits": []map[string]string{
			{"old_text": "first", "new_text": "replacement"},
			{"old_text": "ReleaseMap();\nthird", "new_text": "other"},
		}},
	})
	for _, view := range []jobView{submit, f.get(t, submit.Job.ID, 0)} {
		var result struct {
			IsError bool `json:"is_error"`
			Value   diagnostic
		}
		testutil.NoError(t, json.Unmarshal(view.Job.ResultJSON, &result))
		value := result.Value
		if view.Job.Status != store.JobFailed || view.Job.ErrorCode != "tool_error" || !result.IsError || value.Device != "agent1" ||
			value.Error != "edit 2: old_text must match exactly once" || value.Count == nil || *value.Count != 0 ||
			value.Lines == nil || len(value.Lines) != 0 || value.Hint != "line_ending_mismatch" || value.FileLineEnding != "crlf" ||
			!slices.Equal(value.HintLines, []lineRange{{2, 3}}) || strings.Contains(string(view.Job.ResultJSON), "ReleaseMap") {
			t.Fatalf("job edit diagnostic: %s (%s, %s)", view.Job.ResultJSON, view.Job.Status, view.Job.ErrorCode)
		}
	}
	contents, err := os.ReadFile(file)
	testutil.NoError(t, err)
	testutil.Require(t, string(contents) == original, "failed edits changed the original file")
}
