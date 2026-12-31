//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func callFileTool(t *testing.T, ctx context.Context, e *Executor, name string, args map[string]any) device.Result {
	t.Helper()
	return e.Execute(ctx, device.ExecRequest{Name: name, Args: testArgs(t, args)})
}

func readFileRevision(t *testing.T, e *Executor, path string) string {
	t.Helper()
	return requireCommittedRevision(t, callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": path, "end_line": 1}))
}

func TestWriteFileReportsCreatedParentsOnError(t *testing.T) {
	// A component beyond the filesystem's 255-character limit fails either
	// during parent creation or later when opening the target.
	longName := strings.Repeat("x", 256)
	for _, tc := range []struct {
		name, suffix string
	}{
		{name: "parent", suffix: filepath.Join(longName, "file.txt")},
		{name: "target", suffix: longName},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			testutil.NoError(t, os.Mkdir(filepath.Join(workspace, "existing"), 0700))
			e := testExecutor(t, Config{Workspace: workspace})
			first := filepath.Join("existing", "created")
			last := filepath.Join(first, "nested")
			args := map[string]any{"path": filepath.Join(last, tc.suffix), "content": "content", "if_absent": true}
			result := callFileTool(t, t.Context(), e, "write_file", args)
			if !result.IsError {
				t.Fatalf("write_file succeeded: %+v", result.Value)
			}
			message := result.Value.(map[string]string)["error"]
			if !strings.Contains(message, strconv.Quote(first)) || !strings.Contains(message, strconv.Quote(last)) ||
				strings.Contains(message, workspace) || strings.Contains(message, strconv.Quote("existing")) {
				t.Fatalf("write_file error = %q, want only the created parent locations", message)
			}
			if entries, err := os.ReadDir(filepath.Join(workspace, last)); err != nil || len(entries) != 0 {
				t.Fatalf("retained parent = %v, %v, want empty directory", entries, err)
			}
			retry := callFileTool(t, t.Context(), e, "write_file", args)
			if !retry.IsError {
				t.Fatalf("retry unexpectedly succeeded: %+v", retry.Value)
			}
			retryMessage := retry.Value.(map[string]string)["error"]
			if strings.Contains(retryMessage, strconv.Quote(first)) || strings.Contains(retryMessage, workspace) {
				t.Fatalf("retry should not report preexisting parents as created: %+v", retry)
			}
		})
	}
}

func TestCompactDiffLineBoundaries(t *testing.T) {
	tests := []struct {
		name, before, after, want string
		added, removed            int
		truncated                 bool
	}{
		{
			name: "context on both sides", before: "a\nb\nc\nold\nd\ne\nf\n", after: "a\nb\nc\nnew\nd\ne\nf\n",
			want: "--- a/f\n+++ b/f\n@@ -2,5 +2,5 @@\n b\n c\n-old\n+new\n d\n e\n", added: 1, removed: 1,
		},
		{
			name: "add final newline", before: "same\nlast", after: "same\nlast\n",
			want: "--- a/f\n+++ b/f\n@@ -1,2 +1,2 @@\n same\n-last\n\\ No newline at end of file\n+last\n", added: 1, removed: 1,
		},
		{
			name: "empty to blank line", before: "", after: "\n",
			want: "--- a/f\n+++ b/f\n@@ -1,0 +1,1 @@\n+\n", added: 1,
		},
		{
			name: "blank line to empty", before: "\n", after: "",
			want: "--- a/f\n+++ b/f\n@@ -1,1 +1,0 @@\n-\n", removed: 1,
		},
		{
			name: "blank suffix", before: "start\nold\n\n", after: "start\nnew\n\n",
			want: "--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n start\n-old\n+new\n \n", added: 1, removed: 1,
		},
		{
			name: "unchanged", before: "a\nb\nc\n", after: "a\nb\nc\n",
			want: "--- a/f\n+++ b/f\n@@ -2,2 +2,2 @@\n b\n c\n",
		},
		{
			name: "oversized removed line", before: "common\n" + strings.Repeat("x", maxDiffBytes) + "\ntail\n", after: "common\nnew\ntail\n",
			want: "--- a/f\n+++ b/f\n@@ -2,1 +2,1 @@\n", added: 1, removed: 1, truncated: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			diff, added, removed, truncated := compactDiff("f", []byte(tc.before), []byte(tc.after), nil)
			if diff != tc.want || added != tc.added || removed != tc.removed || truncated != tc.truncated {
				t.Fatalf("diff = %q, added = %d, removed = %d, truncated = %v", diff, added, removed, truncated)
			}
		})
	}
}

func TestCompactDiffBudgetIncludesHeaderAndMissingNewlineMarker(t *testing.T) {
	for _, tc := range []struct{ path, content string }{
		{"f", strings.Repeat("x", maxDiffBytes-42)},
		{strings.Repeat("界", maxDiffBytes/6+100), "x\n"},
	} {
		diff, added, removed, truncated := compactDiff(tc.path, nil, []byte(tc.content), nil)
		if len(diff) > maxDiffBytes || !truncated || added != 1 || removed != 0 {
			t.Errorf("diff bytes=%d, added=%d, removed=%d, truncated=%v", len(diff), added, removed, truncated)
		}
	}
}

func TestEditFileDiffBudgetAndContextFallback(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})

	t.Run("multi-hunk above former 8 KiB cap keeps context", func(t *testing.T) {
		var before strings.Builder
		var edits []map[string]string
		for i := range 20 {
			before.WriteString("ctx1\nctx2\n")
			oldLine := "old-" + strconv.Itoa(i) + ":" + strings.Repeat("a", 240) + "\n"
			newLine := "new-" + strconv.Itoa(i) + ":" + strings.Repeat("b", 240) + "\n"
			before.WriteString(oldLine)
			before.WriteString("ctx3\nctx4\nsep\n")
			edits = append(edits, map[string]string{"old_text": oldLine, "new_text": newLine})
		}
		testWrite(t, filepath.Join(workspace, "multi.txt"), before.String())
		res := callFileTool(t, t.Context(), e, "edit_file", map[string]any{"path": "multi.txt", "if_revision": readFileRevision(t, e, "multi.txt"), "edits": edits})
		if res.IsError {
			t.Fatal(res.Value)
		}
		value := res.Value.(map[string]any)
		diff := value["diff"].(string)
		if value["truncated"] != false || value["lines_added"] != 20 || value["lines_removed"] != 20 ||
			len(diff) <= 8192 || len(diff) > maxDiffBytes || !strings.Contains(diff, "\n ctx1\n") {
			t.Fatalf("diff bytes=%d added=%v removed=%v truncated=%v", len(diff), value["lines_added"], value["lines_removed"], value["truncated"])
		}
	})

	t.Run("drops unchanged context when changes alone fit", func(t *testing.T) {
		longCtx := strings.Repeat("c", 1200) + "\n"
		var before strings.Builder
		var edits []map[string]string
		for i := range 10 {
			before.WriteString(longCtx + longCtx)
			oldLine := "old-" + strconv.Itoa(i) + "\n"
			newLine := "new-" + strconv.Itoa(i) + "\n"
			before.WriteString(oldLine)
			before.WriteString(longCtx + longCtx + "gap\n")
			edits = append(edits, map[string]string{"old_text": oldLine, "new_text": newLine})
		}
		testWrite(t, filepath.Join(workspace, "fallback.txt"), before.String())
		res := callFileTool(t, t.Context(), e, "edit_file", map[string]any{"path": "fallback.txt", "if_revision": readFileRevision(t, e, "fallback.txt"), "edits": edits})
		if res.IsError {
			t.Fatal(res.Value)
		}
		value := res.Value.(map[string]any)
		diff := value["diff"].(string)
		if value["truncated"] != false || value["lines_added"] != 10 || value["lines_removed"] != 10 || len(diff) > maxDiffBytes {
			t.Fatalf("diff bytes=%d added=%v removed=%v truncated=%v", len(diff), value["lines_added"], value["lines_removed"], value["truncated"])
		}
		if strings.Contains(diff, "\n "+longCtx) {
			t.Fatal("unchanged context lines were retained after fallback")
		}
		for i := range 10 {
			if !strings.Contains(diff, "\n-old-"+strconv.Itoa(i)+"\n+new-"+strconv.Itoa(i)+"\n") {
				t.Fatalf("missing changed lines for edit %d", i)
			}
		}
	})

	t.Run("stops cleanly without skipping oversized line or emitting later hunks", func(t *testing.T) {
		big := "big-" + strings.Repeat("x", maxDiffBytes) + "\n"
		before := "ctx\nfirst-old\n" + big + "gap1\ngap2\ngap3\ngap4\ngap5\ntail-old\n"
		testWrite(t, filepath.Join(workspace, "trunc.txt"), before)
		res := callFileTool(t, t.Context(), e, "edit_file", map[string]any{
			"path": "trunc.txt", "if_revision": readFileRevision(t, e, "trunc.txt"),
			"edits": []map[string]string{
				{"old_text": "first-old\n" + big, "new_text": "first-new\nsmall-new\n"},
				{"old_text": "tail-old\n", "new_text": "tail-new\n"},
			},
		})
		if res.IsError {
			t.Fatal(res.Value)
		}
		value := res.Value.(map[string]any)
		diff := value["diff"].(string)
		if value["truncated"] != true || res.Meta == nil || !res.Meta.Truncated ||
			value["lines_added"] != 3 || value["lines_removed"] != 3 || len(diff) > maxDiffBytes {
			t.Fatalf("diff bytes=%d added=%v removed=%v truncated=%v meta=%+v", len(diff), value["lines_added"], value["lines_removed"], value["truncated"], res.Meta)
		}
		if strings.Contains(diff, "small-new") || strings.Contains(diff, "tail-old") || strings.Contains(diff, "tail-new") {
			t.Fatalf("truncated diff continued emitting lines after oversized line: %q", diff)
		}
		if !strings.Contains(diff, "\n-first-old\n") {
			t.Fatalf("missing leading changed line before truncation: %q", diff)
		}
	})
}

func TestEditFileCountsNonoverlappingMatches(t *testing.T) {
	workspace := t.TempDir()
	path := filepath.Join(workspace, "edit.txt")
	e := testExecutor(t, Config{Workspace: workspace})
	for _, tc := range []struct {
		before, want string
		wantError    bool
	}{
		{before: "aaa", want: "ba"},
		{before: "aaaa", want: "aaaa", wantError: true},
	} {
		testWrite(t, path, tc.before)
		result := callFileTool(t, t.Context(), e, "edit_file", map[string]any{"path": "edit.txt", "if_revision": readFileRevision(t, e, "edit.txt"), "old_text": "aa", "new_text": "b"})
		if result.IsError != tc.wantError {
			t.Fatalf("edit %q: %v", tc.before, result.Value)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != tc.want {
			t.Fatalf("edit %q produced %q, %v", tc.before, got, err)
		}
	}
}

func TestEditFileMatchDiagnostics(t *testing.T) {
	workspace := t.TempDir()
	path := filepath.Join(workspace, "f")
	e := testExecutor(t, Config{Workspace: workspace})
	type lineRange struct {
		Start int `json:"start_line"`
		End   int `json:"end_line"`
	}
	for _, tc := range []struct {
		name, text, old string
		batch           bool
		count           int
		lines           []lineRange
	}{
		{"missing", "one\ntwo", "absent", false, 0, []lineRange{}},
		{"CRLF", "one\r\nReleaseMap();\r\nthree\r\nReleaseMap();", "ReleaseMap();", false, 2, []lineRange{{2, 2}, {4, 4}}},
		{"multiline", "界a\r\nb\r\na\r\nb\r\n", "a\r\nb\r\n", true, 2, []lineRange{{1, 2}, {3, 4}}},
		{"same line", "aaaa", "aa", false, 2, []lineRange{{1, 1}, {1, 1}}},
		{"overlapping batch", "aaa", "aa", true, 2, []lineRange{{1, 1}, {1, 1}}},
		{"overlapping lines", "a\na\na\na\na\nx\na\na", "a\na", true, 5, []lineRange{{1, 2}, {2, 3}, {3, 4}, {4, 5}, {7, 8}}},
		{"capped", strings.Repeat("item\n", 12), "item", false, 12, []lineRange{{1, 1}, {2, 2}, {3, 3}, {4, 4}, {5, 5}}},
		{"dense batch", strings.Repeat("ab", 1<<17), strings.Repeat("ab", 1<<16), true, 65537, []lineRange{{1, 1}, {1, 1}, {1, 1}, {1, 1}, {1, 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := "prefix:" + tc.text
			testWrite(t, path, original)
			args := map[string]any{"path": "f", "old_text": tc.old, "new_text": "replacement"}
			index := 1
			if tc.batch {
				index = 2
				args = map[string]any{"path": "f", "edits": []map[string]string{
					{"old_text": "prefix:", "new_text": "first\nchange\n"},
					{"old_text": tc.old, "new_text": "replacement"},
				}}
			}
			args["if_revision"] = readFileRevision(t, e, "f")
			result := callFileTool(t, t.Context(), e, "edit_file", args)
			raw, err := json.Marshal(result.Value)
			testutil.NoError(t, err)
			var got struct {
				Error string
				Count *int `json:"match_count"`
				Lines []lineRange
			}
			testutil.NoError(t, json.Unmarshal(raw, &got))
			want := "edit " + strconv.Itoa(index) + ": old_text must match exactly once"
			if !result.IsError || got.Error != want || got.Count == nil || *got.Count != tc.count ||
				got.Lines == nil || !slices.Equal(got.Lines, tc.lines) || len(raw) > 512 ||
				strings.Contains(string(raw), "replacement") || strings.Contains(string(raw), `"hint"`) {
				t.Fatalf("unexpected edit failure: %.512s", raw)
			}
			disk, err := os.ReadFile(path)
			testutil.NoError(t, err)
			testutil.Require(t, string(disk) == original, "failed edit changed file contents")
		})
	}
}

func TestEditFileMissingHints(t *testing.T) {
	workspace := t.TempDir()
	path := filepath.Join(workspace, "f")
	e := testExecutor(t, Config{Workspace: workspace})
	span := func(start, end int) map[string]int {
		return map[string]int{"start_line": start, "end_line": end}
	}
	for _, tc := range []struct {
		name, text, old string
		want            map[string]any
	}{
		{"CRLF", "first\r\nlast\r\n", "first\nlast\n", map[string]any{
			"hint": "line_ending_mismatch", "file_line_ending": "crlf", "hint_lines": []any{span(2, 3)},
		}},
		{"LF", "first\nlast\n", "first\r\nlast", map[string]any{
			"hint": "line_ending_mismatch", "file_line_ending": "lf", "hint_lines": []any{span(2, 3)},
		}},
		{"unrelated CRLF", "other\r\nfirst\nlast\n", "first\r\nlast", map[string]any{
			"hint": "line_ending_mismatch", "file_line_ending": "lf", "hint_lines": []any{span(3, 4)},
		}},
		{"overlapping and capped", strings.Repeat("row\r\n", 8), "row\nrow\n", map[string]any{
			"hint": "line_ending_mismatch", "file_line_ending": "crlf",
			"hint_lines": []any{span(2, 3), span(3, 4), span(4, 5), span(5, 6), span(6, 7)},
		}},
		{"trailing blanks", "before \t\r\nafter\r\n", "before\r\nafter\t \r\n", map[string]any{
			"hint": "trailing_whitespace_mismatch", "hint_lines": []any{span(2, 3)},
		}},
		{"longest anchor", strings.Repeat("other line\n", 1000) + strings.Repeat("  private anchor  \n", 7),
			"other line\n\tprivate anchor\nchanged", map[string]any{
				"hint": "anchor_line_match", "anchor_lines": []int{1002, 1003, 1004, 1005, 1006},
			}},
		{"short anchor", "1234567\n", "1234567\nchanged", map[string]any{}},
		{"single line", "private anchor", "  private anchor", map[string]any{}},
		{"whitespace only", "before\nafter", " \t", map[string]any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := "prefix:do-not-disclose\n" + tc.text
			testWrite(t, path, original)
			result := callFileTool(t, t.Context(), e, "edit_file", map[string]any{
				"if_revision": readFileRevision(t, e, "f"),
				"path":        "f", "edits": []map[string]string{
					{"old_text": "prefix:", "new_text": "first\nchange\n"},
					{"old_text": tc.old, "new_text": "replacement"},
				},
			})
			raw, err := json.Marshal(result.Value)
			testutil.NoError(t, err)
			var got map[string]any
			testutil.NoError(t, json.Unmarshal(raw, &got))
			tc.want["error"] = "edit 2: old_text must match exactly once"
			tc.want["match_count"] = 0
			tc.want["lines"] = []int{}
			if !result.IsError || string(testArgs(t, got)) != string(testArgs(t, tc.want)) {
				t.Fatalf("unexpected edit diagnostic: %.512s", raw)
			}
			disk, err := os.ReadFile(path)
			testutil.NoError(t, err)
			testutil.Require(t, string(disk) == original, "failed edit changed file contents")
		})
	}
}

func TestEditFileMatchDiagnosticsRequireEditableText(t *testing.T) {
	workspace := t.TempDir()
	readonly := filepath.Join(workspace, "readonly")
	testWrite(t, readonly, "same same")
	testWrite(t, filepath.Join(workspace, "binary"), "same\x00same")
	e := testExecutor(t, Config{Workspace: workspace, ReadonlyPaths: []string{readonly}})
	revision := readFileRevision(t, e, "readonly")
	for _, path := range []string{"readonly", "binary", "missing"} {
		result := callFileTool(t, t.Context(), e, "edit_file", map[string]any{"path": path, "if_revision": revision, "old_text": "same", "new_text": "new"})
		raw, err := json.Marshal(result.Value)
		testutil.NoError(t, err)
		if !result.IsError || strings.Contains(string(raw), `"match_count"`) || strings.Contains(string(raw), `"lines"`) {
			t.Errorf("%s disclosed matches: %s", path, raw)
		}
	}
}

func TestEditFileBatchCombinesOriginalMatches(t *testing.T) {
	workspace := t.TempDir()
	path := filepath.Join(workspace, "f")
	e := testExecutor(t, Config{Workspace: workspace})
	middle := strings.Repeat("unchanged\n", 1000)
	testWrite(t, path, "first\nsecond\nkeep\nthird\n"+middle+"last")
	result := callFileTool(t, t.Context(), e, "edit_file", map[string]any{
		"if_revision": readFileRevision(t, e, "f"),
		"path":        "f", "edits": []map[string]string{
			{"old_text": "last", "new_text": "尾"},
			{"old_text": "second\n", "new_text": ""},
			{"old_text": "first\n", "new_text": "second\n"},
			{"old_text": "third", "new_text": "line\nthree\nfour"},
		},
	})
	if result.IsError {
		t.Fatal(result.Value)
	}
	got, err := os.ReadFile(path)
	testutil.NoError(t, err)
	if string(got) != "second\nkeep\nline\nthree\nfour\n"+middle+"尾" {
		t.Fatal("batch did not apply to the original file")
	}
	value := result.Value.(map[string]any)
	want := "--- a/f\n+++ b/f\n@@ -1,6 +1,7 @@\n-first\n second\n keep\n-third\n+line\n+three\n+four\n unchanged\n unchanged\n" +
		"@@ -1003,3 +1004,3 @@\n unchanged\n unchanged\n-last\n\\ No newline at end of file\n+尾\n\\ No newline at end of file\n"
	if value["diff"] != want || value["lines_added"] != 4 || value["lines_removed"] != 3 || value["truncated"] != false {
		t.Fatalf("combined diff = %+v", value)
	}
}

func TestEditFileBatchRejectsUnmatchedAndOverlappingEditsAtomically(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	path := filepath.Join(workspace, "f")
	const original = "abcdef repeated repeated aaa"
	testWrite(t, path, original)
	revision := readFileRevision(t, e, "f")
	before, err := os.Stat(path)
	testutil.NoError(t, err)
	for _, second := range []string{"missing", "repeated", "abc", "cde", "aa", "created", "\x00"} {
		t.Run(second, func(t *testing.T) {
			result := callFileTool(t, t.Context(), e, "edit_file", map[string]any{
				"if_revision": revision,
				"path":        "f", "edits": []map[string]string{
					{"old_text": "abc", "new_text": "created"},
					{"old_text": second, "new_text": "X"},
				},
			})
			if !result.IsError {
				t.Fatalf("second edit %q succeeded", second)
			}
			if (second == "abc" || second == "cde") && result.Value.(map[string]string)["error"] != "edit matches overlap in the original file" {
				t.Fatalf("different edits overlapping: %v", result.Value)
			}
			got, err := os.ReadFile(path)
			testutil.NoError(t, err)
			after, err := os.Stat(path)
			testutil.NoError(t, err)
			if string(got) != original || !os.SameFile(before, after) {
				t.Fatalf("failed batch changed the target: %q", got)
			}
		})
	}
}

func TestEditFileSchemaAndExecutorAcceptOnlyOneEditMode(t *testing.T) {
	resolved := fileToolSchema(t, "edit_file")
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	path := filepath.Join(workspace, "f")
	const pair = `{"old_text":"abc","new_text":""}`
	for _, tc := range []struct {
		name, fields string
		valid        bool
	}{
		{"single", `"old_text":"abc","new_text":""`, true},
		{"batch", `"edits":[` + pair + `]`, true},
		{"empty", `"edits":[]`, false},
		{"too many", `"edits":[` + strings.Repeat(pair+",", maxFileEdits) + pair + `]`, false},
		{"mixed", `"edits":[` + pair + `],"new_text":""`, false},
		{"both", `"edits":[` + pair + `],"old_text":"abc","new_text":"new"`, false},
		{"null single", `"edits":[` + pair + `],"old_text":null`, false},
		{"null batch", `"edits":null,"old_text":"abc","new_text":"new"`, false},
		{"missing new", `"edits":[{"old_text":"abc"}]`, false},
		{"empty old", `"edits":[{"old_text":"","new_text":"a"}]`, false},
		{"extra field", `"edits":[{"old_text":"abc","new_text":"x","path":"elsewhere"}]`, false},
		{"null entry", `"edits":[null]`, false},
		{"single range", `"start_line":1,"end_line":1,"expected_start_prefix":"ab","expected_end_prefix":"abc","new_text":""`, true},
		{"batch range", `"edits":[{"start_line":1,"end_line":1,"expected_start_prefix":"a","expected_end_prefix":"a","new_text":""}]`, true},
		{"range with old_text", `"old_text":"abc","start_line":1,"end_line":1,"expected_start_prefix":"a","expected_end_prefix":"a","new_text":""`, false},
		{"batch with top start_line", `"edits":[` + pair + `],"start_line":1`, false},
		{"range missing anchor", `"start_line":1,"end_line":1,"expected_start_prefix":"a","new_text":""`, false},
		{"range empty anchor", `"start_line":1,"end_line":1,"expected_start_prefix":"","expected_end_prefix":"a","new_text":""`, false},
		{"range multiline anchor", `"start_line":1,"end_line":1,"expected_start_prefix":"a\nb","expected_end_prefix":"a","new_text":""`, false},
		{"range zero line", `"start_line":0,"end_line":1,"expected_start_prefix":"a","expected_end_prefix":"a","new_text":""`, false},
		{"range null line", `"start_line":null,"end_line":1,"expected_start_prefix":"a","expected_end_prefix":"a","new_text":""`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, path, "abc")
			raw := json.RawMessage(`{"path":"f","if_revision":"` + readFileRevision(t, e, "f") + `",` + tc.fields + `}`)
			var args any
			testutil.NoError(t, json.Unmarshal(raw, &args))
			if err := resolved.Validate(args); (err == nil) != tc.valid {
				t.Fatalf("schema validation = %v, want valid=%v", err, tc.valid)
			}
			result := e.Execute(t.Context(), device.ExecRequest{Name: "edit_file", Args: raw})
			if result.IsError == tc.valid {
				t.Fatalf("result = %v, want valid=%v", result.Value, tc.valid)
			}
			got, err := os.ReadFile(path)
			testutil.NoError(t, err)
			if tc.valid && len(got) != 0 || !tc.valid && string(got) != "abc" {
				t.Fatalf("file after edit = %q", got)
			}
		})
	}
}

func TestReadFilePagination(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	for _, tc := range []struct {
		name, text, content string
		start, end, last    int
		include, truncated  bool
		total               int
	}{
		{name: "empty"},
		{name: "first line of empty file", start: 1, include: true},
		{name: "blank final line", text: "a\n\n", content: "\n", start: 2, last: 2, total: 2},
		{name: "final newline", text: "a\nβ\n", content: "β\n", start: 2, end: 999, last: 2, total: 2},
		{name: "unterminated line", text: "a\n界", content: "界", start: 2, end: 2, last: 2, total: 2},
		{name: "early stop", text: "a\nb\nc", content: "a\n", end: 1, last: 1, truncated: true, total: -1},
		{name: "count through EOF", text: "a\r\n界\r\n尾", content: "界\r\n", start: 2, end: 2, last: 2, include: true, truncated: true, total: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, filepath.Join(workspace, "page"), tc.text)
			args := map[string]any{"path": "page"}
			if tc.start > 0 {
				args["start_line"] = tc.start
			}
			if tc.end > 0 {
				args["end_line"] = tc.end
			}
			if tc.include {
				args["include_total_lines"] = true
			}
			got := callFileTool(t, t.Context(), e, "read_file", args)
			if got.IsError {
				t.Fatal(got.Value)
			}
			value := got.Value.(map[string]any)
			requireCommittedRevision(t, got)
			total, known := value["total_lines"]
			if known != (tc.total >= 0) || known && total != tc.total || value["content"] != tc.content ||
				value["file_bytes"] != int64(len(tc.text)) || value["start_line"] != max(1, tc.start) ||
				value["end_line"] != tc.last || value["truncated"] != tc.truncated ||
				(got.Meta != nil && got.Meta.Truncated) != tc.truncated {
				t.Fatalf("unexpected page: %+v, metadata: %+v", value, got.Meta)
			}
		})
	}
}

func TestReadFileTailLines(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	for _, tc := range []struct {
		name, text, want          string
		tail, start, last, total  int
		numbered, lossy, wantLoss bool
	}{
		{name: "empty", tail: 5, start: 1},
		{name: "clean with lossy enabled", text: "ok", want: "ok", tail: 1, start: 1, last: 1, total: 1, lossy: true},
		{name: "fewer lines than tail", text: "a\nβ\n", want: "a\nβ\n", tail: 10, start: 1, last: 2, total: 2},
		{name: "exact line count", text: "a\nβ\n", want: "a\nβ\n", tail: 2, start: 1, last: 2, total: 2},
		{name: "unterminated final line numbered", text: "1\n2\n3\n4\n界", want: "4│4\n5│界", tail: 2, numbered: true, start: 4, last: 5, total: 5},
		{name: "blank final line numbered", text: "a\n\n", want: "2│\n", tail: 1, numbered: true, start: 2, last: 2, total: 2},
		{name: "evicted large early line and multi-chunk tail line",
			text: strings.Repeat("e", 80<<10) + "\n" + strings.Repeat("t", 48<<10) + "\nend\n",
			want: strings.Repeat("t", 48<<10) + "\nend\n", tail: 2, start: 2, last: 3, total: 3},
		{name: "dirty leading line omitted from clean tail", text: "dirty\xff\nclean1\nclean2\n", want: "clean1\nclean2\n", tail: 2, lossy: true, start: 2, last: 3, total: 3},
		{name: "dirty tail line sets lossy", text: "clean\nbad\xff\n", want: "bad\uFFFD\n", tail: 1, lossy: true, wantLoss: true, start: 2, last: 2, total: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, filepath.Join(workspace, "tail.log"), tc.text)
			args := map[string]any{"path": "tail.log", "tail_lines": tc.tail}
			if tc.numbered {
				args["line_numbers"] = true
			}
			if tc.lossy {
				args["allow_lossy"] = true
			}
			got := callFileTool(t, t.Context(), e, "read_file", args)
			if got.IsError {
				t.Fatal(got.Value)
			}
			value := got.Value.(map[string]any)
			_, hasLossy := value["lossy"]
			_, hasRevision := value["file_revision"]
			if value["content"] != tc.want || value["start_line"] != tc.start || value["end_line"] != tc.last ||
				value["total_lines"] != tc.total || value["truncated"] != false || hasLossy != tc.wantLoss || hasRevision == tc.lossy ||
				value["file_bytes"] != int64(len(tc.text)) {
				t.Fatalf("unexpected tail page: %+v", value)
			}
		})
	}

	t.Run("beyond one million lines", func(t *testing.T) {
		testWrite(t, filepath.Join(workspace, "million.log"), strings.Repeat("ok\n", 1_000_003)+"tail1\ntail2\n")
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{
			"path": "million.log", "tail_lines": 2, "line_numbers": true,
		})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		if value["content"] != "1000004│tail1\n1000005│tail2\n" || value["start_line"] != 1_000_004 ||
			value["end_line"] != 1_000_005 || value["total_lines"] != 1_000_005 || value["truncated"] != false {
			t.Fatalf("unexpected >1M tail page: %+v", value)
		}
	})

	t.Run("NUL in skipped leading line is still rejected as binary", func(t *testing.T) {
		testWrite(t, filepath.Join(workspace, "nul-head.log"), "bad\x00head\nclean\n")
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{
			"path": "nul-head.log", "tail_lines": 1, "allow_lossy": true,
		})
		if !got.IsError || got.Value.(map[string]string)["error"] != "binary file is not permitted" {
			t.Fatalf("NUL leading line accepted in tail mode: %+v", got.Value)
		}
	})

	t.Run("byte truncation within tail still reports exact total_lines", func(t *testing.T) {
		huge := "head\n" + strings.Repeat("界", (maxOutputBytes/3)+1000) + "\nafter\n"
		testWrite(t, filepath.Join(workspace, "huge-tail.log"), huge)
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{
			"path": "huge-tail.log", "tail_lines": 2,
		})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		content := value["content"].(string)
		if value["truncated"] != true || value["start_line"] != 2 || value["end_line"] != 2 ||
			value["total_lines"] != 3 || !utf8.ValidString(content) || len(content) == 0 {
			t.Fatalf("unexpected truncated tail page: start=%v end=%v total=%v truncated=%v len=%d",
				value["start_line"], value["end_line"], value["total_lines"], value["truncated"], len(content))
		}
	})
}

func TestReadFileRangeErrors(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	for _, tc := range []struct {
		name, text, want string
		args             map[string]any
	}{
		{"reversed", "a\nb\nc", "end_line must be greater than or equal to start_line", map[string]any{"start_line": 3, "end_line": 2}},
		{"too many lines", "a", "at most 10000 lines", map[string]any{"end_line": 10001}},
		{"null count", "a", "include_total_lines", map[string]any{"include_total_lines": nil}},
		{"unknown edit flag", "a", "for_edit", map[string]any{"for_edit": true}},
		{"null line_numbers", "a", "line_numbers", map[string]any{"include_total_lines": false, "line_numbers": nil}},
		{"null allow_lossy", "a", "allow_lossy", map[string]any{"allow_lossy": nil}},
		{"null tail_lines", "a", "integer cannot be null", map[string]any{"tail_lines": nil}},
		{"zero tail_lines", "a", "tail_lines must be between 1 and 10000", map[string]any{"tail_lines": 0}},
		{"oversized tail_lines", "a", "tail_lines must be between 1 and 10000", map[string]any{"tail_lines": 10001}},
		{"tail with start_line", "a\nb\n", "tail_lines cannot be combined with start_line or end_line", map[string]any{"tail_lines": 1, "start_line": 1}},
		{"tail with end_line", "a\nb\n", "tail_lines cannot be combined with start_line or end_line", map[string]any{"tail_lines": 1, "end_line": 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, filepath.Join(workspace, "page"), tc.text)
			tc.args["path"] = "page"
			got := callFileTool(t, t.Context(), e, "read_file", tc.args)
			if !got.IsError || !strings.Contains(got.Value.(map[string]string)["error"], tc.want) {
				t.Fatalf("got %v, want error containing %q", got.Value, tc.want)
			}
		})
	}
}

func TestReadFileBeyondEOFReturnsEmptyPageWithTotals(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	realWorkspace, _ := e.PinnedPaths()
	for _, tc := range []struct {
		name      string
		text      string
		args      map[string]any
		wantStart int
		wantTotal int
	}{
		{"start one past EOF", "a\nb\nc\n", map[string]any{"start_line": 4}, 4, 3},
		{"start far past unterminated EOF", "a\nb\nc", map[string]any{"start_line": 50, "end_line": 100, "line_numbers": true}, 50, 3},
		{"start past empty file", "", map[string]any{"start_line": 2}, 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			absFile := filepath.Join(realWorkspace, "eof-page.txt")
			testWrite(t, absFile, tc.text)
			tc.args["path"] = "eof-page.txt"
			got := callFileTool(t, t.Context(), e, "read_file", tc.args)
			if got.IsError {
				t.Fatalf("unexpected error: %v", got.Value)
			}
			value := got.Value.(map[string]any)
			if value["path"] != absFile || value["content"] != "" || value["start_line"] != tc.wantStart ||
				value["end_line"] != 0 || value["total_lines"] != tc.wantTotal || value["truncated"] != false ||
				value["file_bytes"] != int64(len(tc.text)) {
				t.Fatalf("unexpected EOF page: %+v", value)
			}
		})
	}
}

func TestReadFileLineNumbers(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	for _, tc := range []struct {
		name, text, want string
		start, end, last int
		truncated        bool
		total            int
	}{
		{name: "empty"},
		{name: "blank and CRLF lines", text: "first\r\n\r\nlast", want: "1│first\r\n2│\r\n3│last", start: 1, end: 5, last: 3, total: 3},
		{name: "indented spaces and tabs", text: "    spaces\n\ttab\n", want: "1│    spaces\n2│\ttab\n", start: 1, end: 5, last: 2, total: 2},
		{name: "offset range", text: "a\nb\nc\nd\n", want: "2│b\n3│c\n", start: 2, end: 3, last: 3, truncated: true, total: -1},
		{name: "final blank line", text: "a\n\n", want: "2│\n", start: 2, end: 2, last: 2, total: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, filepath.Join(workspace, "numbered"), tc.text)
			args := map[string]any{"path": "numbered", "line_numbers": true}
			if tc.start > 0 {
				args["start_line"] = tc.start
			}
			if tc.end > 0 {
				args["end_line"] = tc.end
			}
			got := callFileTool(t, t.Context(), e, "read_file", args)
			if got.IsError {
				t.Fatal(got.Value)
			}
			value := got.Value.(map[string]any)
			total, known := value["total_lines"]
			if value["content"] != tc.want || value["end_line"] != tc.last || value["truncated"] != tc.truncated ||
				known != (tc.total >= 0) || (known && total != tc.total) {
				t.Fatalf("unexpected numbered page: %+v", value)
			}
		})
	}

	t.Run("long single line across scan chunks gets one prefix", func(t *testing.T) {
		longLine := strings.Repeat("x", 96<<10) + "\nsecond\n"
		testWrite(t, filepath.Join(workspace, "long.txt"), longLine)
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "long.txt", "line_numbers": true})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		want := "1│" + strings.Repeat("x", 96<<10) + "\n2│second\n"
		if value["content"] != want || value["end_line"] != 2 || value["truncated"] != false {
			t.Fatalf("long numbered line mismatch: len=%d end=%v truncated=%v", len(value["content"].(string)), value["end_line"], value["truncated"])
		}
	})

	t.Run("JSON escaping truncation drops dangling prefix", func(t *testing.T) {
		const path = "escaped-numbered.txt"
		realWorkspace, _ := e.PinnedPaths()
		empty, err := json.Marshal(map[string]any{
			"path": filepath.Join(realWorkspace, path), "content": "", "start_line": 1, "end_line": 2,
			"truncated": true, "file_bytes": maxOutputBytes, "total_lines": 2,
		})
		testutil.NoError(t, err)
		// Leave room for line 1 plus only "2│" (4 bytes) before a 6-byte escaped '<'.
		line1Len := maxOutputBytes - len(empty) - len("1│\n") - len("2│")
		// "\n" JSON-escapes to 2 bytes instead of 1, so leave one byte less.
		line1 := strings.Repeat("a", line1Len-1) + "\n"
		testWrite(t, filepath.Join(workspace, path), line1+"<tail>\n")
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": path, "line_numbers": true})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		if value["content"] != "1│"+line1 || value["end_line"] != 1 || value["truncated"] != true {
			t.Fatalf("dangling prefix not dropped: end_line=%v truncated=%v tail=%q", value["end_line"], value["truncated"], value["content"].(string)[max(0, len(value["content"].(string))-16):])
		}
	})
}

func TestReadFileAllowLossy(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})

	t.Run("strict mode hints allow_lossy for non-NUL invalid text", func(t *testing.T) {
		for _, tc := range []struct{ name, data string }{
			{"invalid utf8", "ok\nbad:\xff\n"},
			{"ansi escape", "ok\n\x1b[31merr\x1b[0m\n"},
			{"c1 control", "ok\n\u0085next\n"},
			{"truncated utf8", "ok\n\xe7\x95"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				testWrite(t, filepath.Join(workspace, "dirty.log"), tc.data)
				got := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "dirty.log"})
				if !got.IsError {
					t.Fatalf("strict read accepted %s: %+v", tc.name, got.Value)
				}
				msg := got.Value.(map[string]string)["error"]
				if !strings.Contains(msg, "invalid UTF-8") || !strings.Contains(msg, "allow_lossy=true") {
					t.Fatalf("unexpected strict error: %q", msg)
				}
			})
		}
	})

	t.Run("replaces invalid utf8 and control chars and preserves line numbers", func(t *testing.T) {
		testWrite(t, filepath.Join(workspace, "build.log"), "ok\t1\r\n\x1b[31merr\x7f\u0085\xff\xe7\x95\nclean\n")
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{
			"path": "build.log", "allow_lossy": true, "line_numbers": true,
		})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		want := "1│ok\t1\r\n2│\uFFFD[31merr\uFFFD\uFFFD\uFFFD\uFFFD\uFFFD\n3│clean\n"
		if value["content"] != want || value["lossy"] != true || value["end_line"] != 3 || value["total_lines"] != 3 {
			t.Fatalf("unexpected lossy page: %+v", value)
		}
	})

	t.Run("NUL files are always rejected without suggesting allow_lossy", func(t *testing.T) {
		for _, tc := range []struct {
			name, data string
			args       map[string]any
		}{
			{"png header strict", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", map[string]any{}},
			{"png header lossy", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", map[string]any{"allow_lossy": true}},
			{"nul in skipped leading line", "bad\x00line\nclean\n", map[string]any{"start_line": 2, "allow_lossy": true}},
			{"nul in target range", "clean\nbad\x00line\n", map[string]any{"start_line": 1, "end_line": 2, "allow_lossy": true}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				testWrite(t, filepath.Join(workspace, "bin.dat"), tc.data)
				args := map[string]any{"path": "bin.dat"}
				for k, v := range tc.args {
					args[k] = v
				}
				got := callFileTool(t, t.Context(), e, "read_file", args)
				if !got.IsError {
					t.Fatalf("NUL file accepted: %+v", got.Value)
				}
				msg := got.Value.(map[string]string)["error"]
				if msg != "binary file is not permitted" || strings.Contains(msg, "allow_lossy") {
					t.Fatalf("unexpected binary error: %q", msg)
				}
			})
		}
	})

	t.Run("omits lossy when returned slice is clean or already valid", func(t *testing.T) {
		// Dirty line 1 is skipped; returned lines 2..3 contain valid UTF-8 including a literal U+FFFD.
		testWrite(t, filepath.Join(workspace, "mixed.log"), "dirty\xff\nvalid\uFFFD\n"+strings.Repeat("a", (32<<10)-10)+"界\n")
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{
			"path": "mixed.log", "start_line": 2, "end_line": 3, "allow_lossy": true,
		})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		if _, hasLossy := value["lossy"]; hasLossy {
			t.Fatalf("clean slice marked lossy: %+v", value)
		}
		if !strings.HasPrefix(value["content"].(string), "valid\uFFFD\n") || !strings.HasSuffix(value["content"].(string), "界\n") {
			t.Fatalf("corrupted multibyte rune across scan chunk boundary")
		}
	})

	t.Run("omits lossy when JSON truncation cuts before first replacement", func(t *testing.T) {
		const path = "escaped-lossy.log"
		realWorkspace, _ := e.PinnedPaths()
		empty, err := json.Marshal(map[string]any{
			"path": filepath.Join(realWorkspace, path), "content": "", "start_line": 1, "end_line": 2,
			"truncated": true, "file_bytes": maxOutputBytes, "total_lines": 2, "lossy": true,
		})
		testutil.NoError(t, err)
		// Fill line 1 cleanly with '<' (6-byte JSON escape) so budget cuts before line 2's invalid byte.
		line1 := strings.Repeat("<", (maxOutputBytes-len(empty))/6) + "\n"
		testWrite(t, filepath.Join(workspace, path), line1+"\xfftail\n")
		got := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": path, "allow_lossy": true})
		if got.IsError {
			t.Fatal(got.Value)
		}
		value := got.Value.(map[string]any)
		if value["truncated"] != true || strings.Contains(value["content"].(string), "\uFFFD") {
			t.Fatalf("unexpected truncated content: end_line=%v truncated=%v", value["end_line"], value["truncated"])
		}
		if _, hasLossy := value["lossy"]; hasLossy {
			t.Fatalf("lossy flag remained after replacement was truncated away: %+v", value)
		}
	})
}

func TestReadFileCountRespectsScanBoundary(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	path := filepath.Join(workspace, "page")
	testWrite(t, path, "first\n"+strings.Repeat("next\n", 10000)+"\xe7\x95")
	args := map[string]any{"path": "page", "end_line": 1, "include_total_lines": false}
	got := callFileTool(t, t.Context(), e, "read_file", args)
	if got.IsError || got.Value.(map[string]any)["content"] != "first\n" {
		t.Fatalf("early page read failed: %v", got.Value)
	}
	revision := requireCommittedRevision(t, got)
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"write_file", map[string]any{"path": "page", "if_revision": revision, "content": "new"}},
		{"edit_file", map[string]any{"path": "page", "if_revision": revision, "old_text": "first", "new_text": "new"}},
	} {
		failed := callFileTool(t, t.Context(), e, tc.tool, tc.args)
		if !failed.IsError || !strings.Contains(failed.Value.(map[string]string)["error"], "invalid UTF-8") {
			t.Fatalf("%s ignored an invalid tail outside the page: %+v", tc.tool, failed.Value)
		}
	}
	args["include_total_lines"] = true
	if got := callFileTool(t, t.Context(), e, "read_file", args); !got.IsError || !strings.Contains(got.Value.(map[string]string)["error"], "invalid UTF-8") {
		t.Fatalf("count ignored an incomplete final rune: %v", got.Value)
	}
	testutil.NoError(t, os.Truncate(path, maxReadBytes+1))
	if got := callFileTool(t, t.Context(), e, "read_file", args); !got.IsError || !strings.Contains(got.Value.(map[string]string)["error"], "byte scan limit") {
		t.Fatalf("count bypassed the scan limit: %v", got.Value)
	}
}

type readPageContext struct {
	context.Context
	checks int
	change func()
}

func (c *readPageContext) Err() error {
	c.checks++
	if c.checks == 2 {
		c.change()
	}
	return c.Context.Err()
}

func TestReadFileRejectsChangesDuringLineCount(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	s := e.acquire()
	defer e.release(s)
	path := filepath.Join(workspace, "page")
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"append", map[string]any{"end_line": 1, "include_total_lines": true}},
		{"append during revision scan", map[string]any{"end_line": 1}},
		{"append during tail", map[string]any{"tail_lines": 1}},
		{"shrink before EOF diagnostic", map[string]any{"start_line": 3}},
		{"rewrite same size", map[string]any{}},
		{"cancel", map[string]any{"end_line": 1, "include_total_lines": true}},
		{"cancel during revision scan", map[string]any{"end_line": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, path, "first\n"+strings.Repeat("x", 64<<10)+"\nlast\n")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			// Change the open file between scan blocks, without racing the reader.
			scan := &readPageContext{Context: ctx, change: func() {
				switch tc.name {
				case "append", "append during tail", "append during revision scan":
					f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
					testutil.NoError(t, err)
					_, err = f.WriteString("extra\n")
					testutil.NoError(t, f.Close())
					testutil.NoError(t, err)
				case "shrink before EOF diagnostic":
					testutil.NoError(t, os.Truncate(path, 6))
				case "rewrite same size":
					testWrite(t, path, "f\nrst\n"+strings.Repeat("x", 64<<10)+"\nlast\n")
					past := time.Unix(1_000_000_000, 0)
					testutil.NoError(t, os.Chtimes(path, past, past))
				case "cancel", "cancel during revision scan":
					cancel()
				}
			}}
			tc.args["path"] = "page"
			got := s.execute(scan, device.ExecRequest{Name: "read_file", Args: testArgs(t, tc.args)})
			if strings.HasPrefix(tc.name, "cancel") {
				assertFileContextFailure(t, got, "cancelled", context.Canceled)
				return
			}
			if !got.IsError || got.Value.(map[string]string)["error"] != "file changed during read" {
				t.Fatalf("read_file returned stale line metadata, isError=%v", got.IsError)
			}
		})
	}
}

func TestReadFileEncodedBudgetExactBoundary(t *testing.T) {
	workspace := t.TempDir()
	const path = "budget&.txt"
	e := testExecutor(t, Config{Workspace: workspace})
	// U+2028 is encoded as six bytes; after truncated changes from false to
	// true the JSON object is one byte shorter.
	realWorkspace, _ := e.PinnedPaths()
	empty, err := json.Marshal(map[string]any{"path": filepath.Join(realWorkspace, path), "content": "", "start_line": 1, "end_line": 1, "truncated": false, "file_bytes": maxOutputBytes, "total_lines": 1})
	testutil.NoError(t, err)
	budget := maxOutputBytes - len(empty)
	const revisionBytes = len(`,"file_revision":""`) + 46
	for _, tc := range []struct {
		name, content          string
		truncated, hasRevision bool
		unused                 int
	}{
		{name: "revision fits exactly", content: strings.Repeat("x", budget-revisionBytes), hasRevision: true},
		{name: "one byte short for revision", content: strings.Repeat("x", budget-revisionBytes+1), unused: revisionBytes - 1},
		{name: "fits", content: strings.Repeat("x", budget-6) + "\u2028"},
		{name: "one byte over", content: strings.Repeat("x", budget-5) + "\u2028", truncated: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testWrite(t, filepath.Join(workspace, path), tc.content)
			result := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": path})
			if result.IsError {
				t.Fatal(result.Value)
			}
			value := result.Value.(map[string]any)
			encoded, err := json.Marshal(value)
			if err != nil || len(encoded) != maxOutputBytes-tc.unused || value["content"] != tc.content || value["file_bytes"] != int64(len(tc.content)) || value["truncated"] != tc.truncated || value["end_line"] != 1 {
				t.Fatalf("encoded bytes = %d, content bytes = %d, truncated = %v, end_line = %v, err = %v", len(encoded), len(value["content"].(string)), value["truncated"], value["end_line"], err)
			}
			if tc.hasRevision {
				requireCommittedRevision(t, result)
			} else if revision, ok := value["file_revision"]; ok {
				t.Fatalf("unexpected file_revision in full page: %v", revision)
			}
			if (result.Meta != nil && result.Meta.Truncated) != tc.truncated {
				t.Fatalf("metadata = %+v, want truncated %v", result.Meta, tc.truncated)
			}
		})
	}
}

func TestWriteFileRespectsAllowedRoots(t *testing.T) {
	workspace := t.TempDir()
	allowed := filepath.Join(workspace, "allowed")
	testutil.NoError(t, os.Mkdir(allowed, 0755))
	e := testExecutor(t, Config{Workspace: workspace, AllowedRoots: []string{allowed}})
	for path, wantError := range map[string]bool{"allowed/new/file": false, "other/new/file": true} {
		result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": path, "content": "hello", "if_absent": true})
		if result.IsError != wantError {
			t.Errorf("write %q result = %v", path, result)
		}
	}
}

func TestLargeFileWritesEditsAndLineRanges(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	ctx := t.Context()
	line := "payload:" + strings.Repeat("x", 120) + "\n"
	content := "old-target\n" + strings.Repeat(line, limits.MaxReadLines+2)
	created := callFileTool(t, ctx, e, "write_file", map[string]any{"path": "large/nested.txt", "content": content, "if_absent": true})
	edited := callFileTool(t, ctx, e, "edit_file", map[string]any{
		"path": "large/nested.txt", "if_revision": requireCommittedRevision(t, created), "old_text": "old-target", "new_text": "新内容-target",
	})
	revision := requireCommittedRevision(t, edited)
	read := func(args map[string]any) map[string]any {
		t.Helper()
		args["path"] = "large/nested.txt"
		result := callFileTool(t, ctx, e, "read_file", args)
		if requireCommittedRevision(t, result) != revision {
			t.Fatal("page did not identify the edited file")
		}
		value := result.Value.(map[string]any)
		if want := int64(len(content) + len("新内容") - len("old")); value["file_bytes"] != want {
			t.Fatalf("file_bytes = %v, want full file size %d", value["file_bytes"], want)
		}
		return value
	}
	value := read(map[string]any{})
	if value["end_line"] != limits.DefaultReadLines || value["truncated"] != true || !strings.HasPrefix(value["content"].(string), "新内容-target\n") || len(value["content"].(string)) <= 64<<10 {
		t.Fatalf("default read did not return the expanded line range: end=%v, truncated=%v, bytes=%d", value["end_line"], value["truncated"], len(value["content"].(string)))
	}
	value = read(map[string]any{"end_line": limits.MaxReadLines})
	if value["end_line"] != limits.MaxReadLines || strings.Count(value["content"].(string), "\n") != limits.MaxReadLines || value["truncated"] != true {
		t.Fatalf("maximum read range not honored: end=%v, truncated=%v", value["end_line"], value["truncated"])
	}
	value = read(map[string]any{"start_line": limits.MaxReadLines + 1, "end_line": limits.MaxReadLines + 3})
	if value["end_line"] != limits.MaxReadLines+3 || value["content"] != strings.Repeat(line, 3) || value["truncated"] != false {
		t.Fatalf("read continuation was incorrect: %+v", value)
	}
	if result := callFileTool(t, ctx, e, "read_file", map[string]any{"path": "large/nested.txt", "end_line": limits.MaxReadLines + 1}); !result.IsError {
		t.Fatal("oversized line range was accepted")
	}
	largeLine := strings.Repeat("x", 5<<20) + "\n"
	testWrite(t, filepath.Join(workspace, "scan.txt"), largeLine)
	scan := callFileTool(t, ctx, e, "read_file", map[string]any{"path": "scan.txt"})
	if scan.IsError || scan.Value.(map[string]any)["content"] != largeLine || scan.Value.(map[string]any)["truncated"] != false {
		t.Fatal("file above the former scan limit was not returned intact")
	}
}

func TestFileWriteAndEditByteBoundary(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	ctx := t.Context()
	const suffix = "\t<&\\\"\nZ"
	content := strings.Repeat("a", maxWriteBytes-len(suffix)) + suffix
	created := callFileTool(t, ctx, e, "write_file", map[string]any{"path": "boundary.txt", "content": content, "if_absent": true})
	edit := callFileTool(t, ctx, e, "edit_file", map[string]any{"path": "boundary.txt", "if_revision": requireCommittedRevision(t, created), "old_text": content, "new_text": content[:len(content)-1] + "Y"})
	if edit.IsError {
		t.Fatalf("file at the edit limit was rejected: %v", edit.Value)
	}
	// The unchanged ~10 MiB leading line is dropped on context fallback, so the 1-byte change fits.
	if edit.Value.(map[string]any)["truncated"] != false || !strings.Contains(edit.Value.(map[string]any)["diff"].(string), "\n-Z\n\\ No newline at end of file\n+Y\n") {
		t.Fatalf("context fallback did not preserve small change beside huge context: %+v", edit.Value)
	}
	hugeChange := callFileTool(t, ctx, e, "edit_file", map[string]any{"path": "boundary.txt", "if_revision": requireCommittedRevision(t, edit), "old_text": "\t", "new_text": " "})
	if hugeChange.IsError {
		t.Fatalf("editing huge line failed: %v", hugeChange.Value)
	}
	if hugeChange.Meta == nil || !hugeChange.Meta.Truncated || hugeChange.Value.(map[string]any)["truncated"] != true {
		t.Fatalf("compact diff was truncated without result metadata: %v", hugeChange.Meta)
	}
	restoreTab := callFileTool(t, ctx, e, "edit_file", map[string]any{"path": "boundary.txt", "if_revision": requireCommittedRevision(t, hugeChange), "old_text": " ", "new_text": "\t"})
	revision := requireCommittedRevision(t, restoreTab)
	if result := callFileTool(t, ctx, e, "edit_file", map[string]any{"path": "boundary.txt", "if_revision": revision, "old_text": "Y", "new_text": "YY"}); !result.IsError {
		t.Fatal("edit beyond the byte limit was accepted")
	}
	for _, tc := range []struct {
		replacement string
		wantError   bool
	}{{"x", true}, {"", false}} {
		result := callFileTool(t, ctx, e, "edit_file", map[string]any{
			"if_revision": revision,
			"path":        "boundary.txt", "edits": []map[string]string{
				{"old_text": "Y", "new_text": "YY"},
				{"old_text": "\t", "new_text": tc.replacement},
			},
		})
		if result.IsError != tc.wantError {
			t.Fatalf("batch size delta %d: %v", len(tc.replacement), result.Value)
		}
	}
	if result := callFileTool(t, ctx, e, "write_file", map[string]any{"path": "oversized.txt", "content": content + "a", "if_absent": true}); !result.IsError {
		t.Fatal("write beyond the byte limit was accepted")
	}
	if _, err := os.Stat(filepath.Join(workspace, "oversized.txt")); !os.IsNotExist(err) {
		t.Fatalf("rejected write created a file: %v", err)
	}
	file, err := os.Open(filepath.Join(workspace, "boundary.txt"))
	testutil.NoError(t, err)
	defer file.Close()
	var last [2]byte
	if _, err := file.ReadAt(last[:], maxWriteBytes-2); err != nil || string(last[:]) != "YY" {
		t.Fatalf("batch at the size limit ended in %q, %v", last, err)
	}
}

func TestReadFileEncodedBudgetPreservesUTF8AndEndLine(t *testing.T) {
	workspace := t.TempDir()
	line := strings.Repeat("<界", 512) + "\n"
	testWrite(t, filepath.Join(workspace, "escaped.txt"), strings.Repeat(line, 2000))
	e := testExecutor(t, Config{Workspace: workspace})
	call := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "escaped.txt"})
	if call.IsError {
		t.Fatal(call.Value)
	}
	result := call.Value.(map[string]any)
	content := result["content"].(string)
	encoded, err := json.Marshal(result)
	if err != nil || !utf8.ValidString(content) || !json.Valid(encoded) || len(encoded) > maxOutputBytes || len(content) <= 64<<10 || result["truncated"] != true {
		t.Fatalf("encoded read budget failed: bytes=%d content=%d truncated=%v err=%v", len(encoded), len(content), result["truncated"], err)
	}
	count := strings.Count(content, "\n")
	if content != "" && !strings.HasSuffix(content, "\n") {
		count++
	}
	if result["end_line"] != count || result["total_lines"] != 2000 {
		t.Fatalf("end_line=%v, actual returned lines=%d, total_lines=%v", result["end_line"], count, result["total_lines"])
	}
}

func TestReadFileStreamsLongSingleLineUTF8(t *testing.T) {
	workspace := t.TempDir()
	// 3-byte UTF-8 rune repeated past maxOutputBytes (~8 MiB) without newlines,
	// crossing 32 KiB ReadSlice boundaries repeatedly.
	content := strings.Repeat("界", (maxOutputBytes/3)+50000)
	testWrite(t, filepath.Join(workspace, "singleline.txt"), content)
	e := testExecutor(t, Config{Workspace: workspace})
	got := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "singleline.txt"})
	if got.IsError {
		t.Fatal(got.Value)
	}
	res := got.Value.(map[string]any)
	text := res["content"].(string)
	testutil.Require(t, utf8.ValidString(text) && strings.HasPrefix(content, text), "truncated single-line content is not valid UTF-8")
	if res["truncated"] != true || res["end_line"] != 1 || len(text) == 0 || len(text) > maxOutputBytes {
		t.Fatalf("unexpected single-line read result: truncated=%v end_line=%v len=%d", res["truncated"], res["end_line"], len(text))
	}
	if _, known := res["total_lines"]; known {
		t.Fatal("early stop reported a total without reaching EOF")
	}
	counted := callFileTool(t, t.Context(), e, "read_file", map[string]any{"path": "singleline.txt", "include_total_lines": true})
	if counted.IsError {
		t.Fatal(counted.Value)
	}
	page := counted.Value.(map[string]any)
	prefix := page["content"].(string)
	if page["total_lines"] != 1 || page["end_line"] != 1 || page["truncated"] != true || prefix == "" || !utf8.ValidString(prefix) || !strings.HasPrefix(content, prefix) {
		t.Fatalf("counted bytes=%d, total_lines=%v, end_line=%v, truncated=%v", len(prefix), page["total_lines"], page["end_line"], page["truncated"])
	}
}

func TestEditInputReadRejectsChangesAndInvalidText(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		size int64
		want string
	}{
		{name: "empty"},
		{name: "exact limit", data: "ok\n!", size: 4},
		{name: "grew", data: "abc", size: 2, want: "file changed during read"},
		{name: "shrank", data: "a", size: 2, want: "file changed during read"},
		{name: "grew beyond the limit", data: "abcde", size: 4, want: "file exceeds 4 byte scan limit"},
		{name: "initial size exceeds the limit", data: "abcde", size: 5, want: "file exceeds 4 byte scan limit"},
		{name: "binary", data: "\x00", size: 1, want: "binary or invalid UTF-8 file is not permitted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := readText(t.Context(), strings.NewReader(tc.data), tc.size, 4)
			if tc.want == "" {
				if err != nil || string(data) != tc.data {
					t.Fatalf("readText = %q, %v, want %q", data, err, tc.data)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("readText = %q, %v, want %q", data, err, tc.want)
			}
		})
	}
}

func TestEditFileAnchoredLineRange(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	path := filepath.Join(workspace, "viewer.cs")

	// 1. Tail truncation (ViewerShell.cs split scenario) deletes trailing block cleanly without leaving blank line.
	var original strings.Builder
	for i := 1; i <= 6; i++ {
		original.WriteString("line-" + strconv.Itoa(i) + "\n")
	}
	original.WriteString("    private void ExtractedMethod()\n    {\n    }\n}\n")
	testWrite(t, path, original.String())
	res := callFileTool(t, t.Context(), e, "edit_file", map[string]any{
		"path":                  "viewer.cs",
		"if_revision":           readFileRevision(t, e, "viewer.cs"),
		"start_line":            7,
		"end_line":              10,
		"expected_start_prefix": "    private void ExtractedMethod",
		"expected_end_prefix":   "}",
		"new_text":              "",
	})
	if res.IsError {
		t.Fatalf("tail truncation failed: %+v", res.Value)
	}
	disk, err := os.ReadFile(path)
	testutil.NoError(t, err)
	if string(disk) != "line-1\nline-2\nline-3\nline-4\nline-5\nline-6\n" {
		t.Fatalf("unexpected truncated content: %q", disk)
	}
	val := res.Value.(map[string]any)
	if val["lines_removed"] != 4 || val["lines_added"] != 0 {
		t.Fatalf("unexpected diff counts: %+v", val)
	}

	// 2. CRLF line-range replacement preserves CRLF ending whether new_text ends with newline or not.
	crlfPath := filepath.Join(workspace, "crlf.cs")
	testWrite(t, crlfPath, "one\r\ntwo\r\nthree\r\nfour\r\n")
	res = callFileTool(t, t.Context(), e, "edit_file", map[string]any{
		"path":                  "crlf.cs",
		"if_revision":           readFileRevision(t, e, "crlf.cs"),
		"start_line":            2,
		"end_line":              3,
		"expected_start_prefix": "two",
		"expected_end_prefix":   "three",
		"new_text":              "replaced",
	})
	if res.IsError {
		t.Fatalf("CRLF range replace failed: %+v", res.Value)
	}
	disk, err = os.ReadFile(crlfPath)
	testutil.NoError(t, err)
	if string(disk) != "one\r\nreplaced\r\nfour\r\n" {
		t.Fatalf("CRLF range replace glued or duplicated newline: %q", disk)
	}

	// 3. Mixed batch (old_text + anchored line range) applies atomically, and overlapping or drifted range fails closed without disclosing disk text.
	mixedOrig := "header: old\nkeep-1\n    secret_on_disk = 42\nkeep-2\n}\n"
	testWrite(t, path, mixedOrig)
	revision := readFileRevision(t, e, "viewer.cs")
	for _, bad := range []map[string]any{
		{"path": "viewer.cs", "start_line": 3, "end_line": 5, "expected_start_prefix": "wrong", "expected_end_prefix": "}", "new_text": ""},
		{"path": "viewer.cs", "start_line": 3, "end_line": 5, "expected_start_prefix": "    secret_on_disk", "expected_end_prefix": "wrong", "new_text": ""},
		{"path": "viewer.cs", "start_line": 3, "end_line": 9, "expected_start_prefix": "    secret_on_disk", "expected_end_prefix": "}", "new_text": ""},
		{"path": "viewer.cs", "start_line": 4, "end_line": 3, "expected_start_prefix": "keep", "expected_end_prefix": "    secret", "new_text": ""},
		{"path": "viewer.cs", "edits": []map[string]any{
			{"old_text": "keep-1", "new_text": "changed"},
			{"start_line": 2, "end_line": 4, "expected_start_prefix": "keep-1", "expected_end_prefix": "keep-2", "new_text": ""},
		}},
	} {
		bad["if_revision"] = revision
		badRes := callFileTool(t, t.Context(), e, "edit_file", bad)
		rawErr, _ := json.Marshal(badRes.Value)
		if !badRes.IsError || strings.Contains(string(rawErr), "42") {
			t.Fatalf("invalid/drifted range edit %+v = %s", bad, rawErr)
		}
		disk, err = os.ReadFile(path)
		testutil.NoError(t, err)
		if string(disk) != mixedOrig {
			t.Fatalf("failed range edit modified file: %q", disk)
		}
	}

	okBatch := callFileTool(t, t.Context(), e, "edit_file", map[string]any{
		"path":        "viewer.cs",
		"if_revision": revision,
		"edits": []map[string]any{
			{"old_text": "header: old", "new_text": "header: new"},
			{"start_line": 3, "end_line": 4, "expected_start_prefix": "    secret_on_disk", "expected_end_prefix": "keep-2", "new_text": "    replaced_body = 1"},
		},
	})
	if okBatch.IsError {
		t.Fatalf("mixed batch failed: %+v", okBatch.Value)
	}
	disk, err = os.ReadFile(path)
	testutil.NoError(t, err)
	if string(disk) != "header: new\nkeep-1\n    replaced_body = 1\n}\n" {
		t.Fatalf("mixed batch produced %q", disk)
	}
}
