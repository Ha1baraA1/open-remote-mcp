package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestSearchContentAdvertisesEngineSemantics(t *testing.T) {
	for _, tool := range Tools() {
		if tool.Name != "search_content" {
			continue
		}
		for _, want := range []string{
			`\w matches Unicode word characters with rg`,
			"ASCII [A-Za-z0-9_] with native",
			"Files modified during the search are read on a best-effort basis",
		} {
			if !strings.Contains(tool.Description, want) {
				t.Errorf("search_content description does not explain %q: %s", want, tool.Description)
			}
		}
		return
	}
	t.Fatal("search_content missing from tool catalog")
}

func TestSearchContentRegexAcrossEngines(t *testing.T) {
	workspace := t.TempDir()
	const name = "sample.txt"
	lines := []string{"WARN id=alpha_7", "WARN id=café", "ERROR id=47", "WARN id=雪", "WARN id=smoke-test", "WARN id=tail"}
	testWrite(t, filepath.Join(workspace, name), strings.Join(lines, "\r\n"))
	cases := []struct {
		name, pattern string
		lines         []int
		rgLines       []int
	}{
		{name: "UTF-8 literal", pattern: `café`, lines: []int{2}},
		{name: "anchors and alternation", pattern: `^(WARN|ERROR) id=(alpha_[0-9]+|[0-9]{2})$`, lines: []int{1, 3}},
		{name: "case insensitive", pattern: `(?i)^warn id=ALPHA_7$`, lines: []int{1}},
		{name: "explicit ASCII class", pattern: `^WARN id=[A-Za-z0-9_]+$`, lines: []int{1, 6}},
		{name: "Unicode property", pattern: `^WARN id=\p{L}+$`, lines: []int{2, 4, 6}},
		{name: "engine word class", pattern: `^WARN id=\w+$`, lines: []int{1, 6}, rgLines: []int{1, 2, 4, 6}},
	}
	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: engine}})
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					result, err := testSearchContent(e, t.Context(), testArgs(t, map[string]any{"path": ".", "pattern": tc.pattern}))
					testutil.NoError(t, err)
					wantLines := tc.lines
					if engine == config.SearchEngineRG && tc.rgLines != nil {
						wantLines = tc.rgLines
					}
					want := make([]searchengine.ContentMatch, 0, len(wantLines))
					for _, line := range wantLines {
						want = append(want, searchengine.ContentMatch{Path: filepath.Join(workspace, name), Line: line, Text: lines[line-1]})
					}
					if result.Engine != engine || result.FallbackReason != "" || result.Truncated || result.Skipped != 0 ||
						!reflect.DeepEqual(result.Matches, want) {
						t.Fatalf("pattern %q result = %+v, want complete %s matches %+v", tc.pattern, result, engine, want)
					}
				})
			}
		})
	}
}

func TestSearchHonorsIgnoresAndPolicy(t *testing.T) {
	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			workspace, outside := t.TempDir(), t.TempDir()
			for _, name := range []string{"keep.txt", "sub/keep.txt", "line\nbreak.txt", "ignored.txt", "node_modules/noise.txt", "target/noise.txt", "dist/noise.txt", "vendor/noise.txt", ".git/noise.txt", "private/secret.txt", "a[b]/secret.txt", "protected.txt", "protected-dir/secret.txt"} {
				testWrite(t, filepath.Join(workspace, name), "first needle\nsecond\nthird needle\n")
			}
			testWrite(t, filepath.Join(workspace, ".gitignore"), "ignored.txt\n")
			testWrite(t, filepath.Join(outside, "secret.txt"), "outside needle\n")
			testutil.NoError(t, os.Symlink(outside, filepath.Join(workspace, "linked-dir")))
			testutil.NoError(t, os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(workspace, "linked-file.txt")))
			testutil.NoError(t, os.Link(filepath.Join(outside, "secret.txt"), filepath.Join(workspace, "hardlink.txt")))
			e := testExecutor(t, Config{Workspace: workspace, DenyNames: []string{"private", "a[b]"}, DenyPaths: []string{filepath.Join(workspace, "protected.txt"), filepath.Join(workspace, "protected-dir")}, Search: config.SearchConfig{Engine: engine}})
			files, err := testSearchFiles(e, context.Background(), testArgs(t, map[string]any{"path": ".", "pattern": "*.txt"}))
			testutil.NoError(t, err)
			got := files.Matches
			want := map[string]bool{
				filepath.Join(workspace, "keep.txt"):        true,
				filepath.Join(workspace, "sub/keep.txt"):    true,
				filepath.Join(workspace, "line\nbreak.txt"): true,
			}
			testutil.Requiref(t, len(got) == len(want), "file matches = %q", got)
			for _, name := range got {
				if !want[name] {
					t.Errorf("unexpected file %q", name)
				}
			}
			content, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{"path": ".", "pattern": "needle", "glob": "*.txt"}))
			testutil.NoError(t, err)
			rows := content.Matches
			testutil.Requiref(t, len(rows) == 6, "content matches = %+v", rows)
			for _, row := range rows {
				if !want[row.Path] || !strings.Contains(row.Text, "needle") {
					t.Errorf("unexpected content %+v", row)
				}
			}
			negative, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{"path": ".", "pattern": "needle", "glob": "!sub/**"}))
			testutil.NoError(t, err)
			for _, row := range negative.Matches {
				testutil.Requiref(t, !strings.HasPrefix(row.Path, filepath.Join(workspace, "sub")+string(filepath.Separator)), "negative glob returned %+v", row)
			}
			singleFiles, err := testSearchFiles(e, context.Background(), testArgs(t, map[string]any{"path": "sub/keep.txt", "pattern": "sub/*.txt"}))
			testutil.Requiref(t, err == nil && len(singleFiles.Matches) == 1, "single-file path glob failed: %+v (%v)", singleFiles, err)
			singleExcluded, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{"path": "sub/keep.txt", "pattern": "needle", "glob": "!sub/**"}))
			testutil.Requiref(t, err == nil && len(singleExcluded.Matches) == 0, "single-file negative glob failed: %+v (%v)", singleExcluded, err)
		})
	}
}

func TestSearchContentContextAcrossEngines(t *testing.T) {
	workspace := t.TempDir()
	const name = "sample.txt"
	lines := []string{"hit 1", "", "hit 3", "hit 4", "五", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "hit 17", "hit 18"}
	testWrite(t, filepath.Join(workspace, name), strings.Join(lines, "\r\n"))
	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: engine}})
			for _, count := range []int{0, 2, 5} {
				args := testArgs(t, map[string]any{"path": name, "pattern": "^hit", "context_lines": count})
				result, err := testSearchContent(e, t.Context(), args)
				testutil.NoError(t, err)
				var want []searchengine.ContentMatch
				for _, number := range []int{1, 3, 4, 17, 18} {
					want = append(want, searchengine.ContentMatch{
						Path: filepath.Join(workspace, name), Line: number, Text: lines[number-1],
						Before: append([]string(nil), lines[max(0, number-1-count):number-1]...),
						After:  append([]string(nil), lines[number:min(len(lines), number+count)]...),
					})
				}
				if result.Engine != engine || result.Truncated || result.Skipped != 0 || !reflect.DeepEqual(result.Matches, want) {
					t.Fatalf("context_lines=%d: %+v, want %+v", count, result, want)
				}
				if count == 0 {
					encoded, _ := json.Marshal(result)
					if strings.Contains(string(encoded), `"before":`) || strings.Contains(string(encoded), `"after":`) {
						t.Fatalf("unexpected context: %s", encoded)
					}
				}
			}
		})
	}
}

func TestSearchContentContextPreviewAndBudget(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "long.txt"), strings.Repeat("界", 30000)+"\nneedle\n"+strings.Repeat("<", 500)+"\n")
	testWrite(t, filepath.Join(workspace, "invalid.txt"), "\xff\nneedle\nclean\nneedle\n")
	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: engine}})
			args := testArgs(t, map[string]any{"path": "long.txt", "pattern": "needle", "context_lines": 1})
			got, err := testSearchContent(e, t.Context(), args)
			testutil.NoError(t, err)
			want := searchengine.ContentMatch{
				Path: filepath.Join(workspace, "long.txt"), Line: 2, Text: "needle",
				Before: []string{strings.Repeat("界", 500)}, After: []string{strings.Repeat("<", 500)},
			}
			if !got.Truncated || got.Skipped != 0 || !reflect.DeepEqual(got.Matches, []searchengine.ContentMatch{want}) {
				t.Fatalf("long context preview = %+v", got)
			}
			encoded, _ := json.Marshal(want)
			s := e.acquire()
			defer e.release(s)
			// Each entry consumes its full JSON size plus one separator byte.
			bounded, err := s.searchContent(t.Context(), args, len(encoded))
			testutil.NoError(t, err)
			if !bounded.Truncated || len(bounded.Matches) != 0 {
				t.Fatalf("context exceeded the output budget: %+v", bounded)
			}
			args = testArgs(t, map[string]any{"path": "invalid.txt", "pattern": "needle", "context_lines": 1})
			got, err = testSearchContent(e, t.Context(), args)
			testutil.NoError(t, err)
			if got.Skipped != 1 || len(got.Matches) != 1 || got.Matches[0].Line != 4 {
				t.Fatalf("invalid UTF-8 context = %+v", got)
			}
		})
	}
}

func TestSearchLargeFilesAndLimits(t *testing.T) {
	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			workspace := t.TempDir()
			testWrite(t, filepath.Join(workspace, "large.txt"), strings.Repeat("filler\n", 900000)+"needle at the end\n")
			testWrite(t, filepath.Join(workspace, "long.txt"), strings.Repeat("界", 700)+"needle\nneedle\n")
			e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: engine}})
			large, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{"path": "large.txt", "pattern": "needle"}))
			testutil.NoError(t, err)
			rows := large.Matches
			testutil.Requiref(t, len(rows) == 1 && rows[0].Line == 900001 && rows[0].Text == "needle at the end", "large file results = %+v", rows)
			longResult := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_content",
				Args: testArgs(t, map[string]any{"path": "long.txt", "pattern": "needle", "max_results": 1}),
			})
			long, err := searchResult[searchengine.ContentResult](longResult)
			testutil.NoError(t, err)
			rows = long.Matches
			testutil.Requiref(t, len(rows) == 1 && utf8.RuneCountInString(rows[0].Text) == 500 && long.Truncated, "long line results = %+v", long)
			if longResult.Meta == nil || !longResult.Meta.Truncated {
				t.Fatalf("long line result omitted truncation metadata: %+v", longResult.Meta)
			}
			testWrite(t, filepath.Join(workspace, "escaped.txt"), strings.Repeat(strings.Repeat("<", 500)+"\n", 200))
			args := testArgs(t, map[string]any{"path": "escaped.txt", "pattern": "<", "max_results": 200})
			full, err := testSearchContent(e, context.Background(), args)
			testutil.NoError(t, err)
			encoded, _ := json.Marshal(full)
			if len(encoded) <= 64<<10 || len(full.Matches) != 200 || full.Truncated != false {
				t.Fatalf("new search budget retained the former cap: bytes=%d truncated=%v", len(encoded), full.Truncated)
			}
			const smallBudget = 60 << 10
			s := e.acquire()
			defer e.release(s)
			bounded, err := s.searchContent(t.Context(), args, smallBudget)
			testutil.NoError(t, err)
			encoded, _ = json.Marshal(bounded)
			if len(encoded) >= 64<<10 || bounded.Truncated != true {
				t.Fatalf("output budget = %d bytes, truncated=%v", len(encoded), bounded.Truncated)
			}
		})
	}
}

func TestSearchNativeIgnoreBinaryHiddenAndNestedRoots(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "*.log\n/rootonly.txt\nbuild/\n!keep.log\n")
	testWrite(t, filepath.Join(workspace, "sub/.gitignore"), "local.txt\n")
	testWrite(t, filepath.Join(workspace, "sub/.ignore"), "!local.txt\n")
	testWrite(t, filepath.Join(workspace, "keep.log"), "needle keep\n")
	testWrite(t, filepath.Join(workspace, "drop.log"), "needle drop\n")
	testWrite(t, filepath.Join(workspace, "rootonly.txt"), "needle rootonly\n")
	testWrite(t, filepath.Join(workspace, "sub/rootonly.txt"), "needle subroot\n")
	testWrite(t, filepath.Join(workspace, "sub/local.txt"), "needle local\n")
	testWrite(t, filepath.Join(workspace, "build/out.txt"), "needle build\n")
	testWrite(t, filepath.Join(workspace, ".hidden/secret.txt"), "needle hidden\n")
	testWrite(t, filepath.Join(workspace, "bin.dat"), "needle\x00binary\n")

	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: engine}})
			res, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{"path": ".", "pattern": "needle"}))
			testutil.NoError(t, err)
			got := map[string]bool{}
			for _, row := range res.Matches {
				got[row.Path] = true
			}
			want := map[string]bool{
				filepath.Join(workspace, "keep.log"):         true,
				filepath.Join(workspace, "sub/rootonly.txt"): true,
				filepath.Join(workspace, "sub/local.txt"):    true,
			}
			testutil.Requiref(t, len(got) == len(want), "matches = %v, want %v", got, want)
			for k := range want {
				if !got[k] {
					t.Errorf("missing expected match %q in %v", k, got)
				}
			}

			// Explicit hidden root must still be searchable.
			hiddenRes, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{"path": ".hidden", "pattern": "needle"}))
			testutil.NoError(t, err)
			hiddenRows := hiddenRes.Matches
			testutil.Requiref(t, len(hiddenRows) == 1 && hiddenRows[0].Path == filepath.Join(workspace, ".hidden/secret.txt"), "explicit hidden root matches = %+v", hiddenRows)
		})
	}
}
