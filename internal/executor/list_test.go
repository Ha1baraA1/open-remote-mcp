//go:build linux || windows || darwin

package executor

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func mustWorkspaceRelSlash(t *testing.T, e *Executor, got string) string {
	t.Helper()
	realWorkspace, _ := e.PinnedPaths()
	rel, ok := fspolicy.CleanAbsRelative(realWorkspace, got)
	if !ok || !filepath.IsAbs(got) || got != filepath.Join(realWorkspace, rel) {
		t.Fatalf("expected canonical absolute path under %q, got %q", realWorkspace, got)
	}
	return filepath.ToSlash(rel)
}

func listDirectoryPayload(t *testing.T, e *Executor, args map[string]any) map[string]any {
	t.Helper()
	result := callFileTool(t, t.Context(), e, "list_directory", args)
	if result.IsError {
		t.Fatalf("list_directory(%v) failed: %+v", args, result.Value)
	}
	payload := result.Value.(map[string]any)
	if truncated := payload["truncated"].(bool); (result.Meta != nil && result.Meta.Truncated) != truncated {
		t.Fatalf("result.Meta=%+v disagrees with payload truncated=%v", result.Meta, truncated)
	}
	return payload
}

func listDirectoryPaths(t *testing.T, e *Executor, args map[string]any) ([]string, bool, int) {
	t.Helper()
	payload := listDirectoryPayload(t, e, args)
	rawEntries := payload["entries"].([]map[string]any)
	paths := make([]string, len(rawEntries))
	for i, entry := range rawEntries {
		paths[i] = mustWorkspaceRelSlash(t, e, entry["path"].(string))
	}
	return paths, payload["truncated"].(bool), payload["skipped"].(int)
}

func TestListDirectoryBFSSortedOrderUnderMaxEntries(t *testing.T) {
	workspace := t.TempDir()
	// Alphabetically early normal directory with many files must not crowd out
	// later depth-1 siblings when max_entries truncates the listing.
	for i := range 20 {
		testWrite(t, filepath.Join(workspace, "aaa", fmt.Sprintf("item-%02d.txt", i)), "x")
	}
	testWrite(t, filepath.Join(workspace, "bbb", "child.txt"), "x")
	testWrite(t, filepath.Join(workspace, "middle.txt"), "x")
	testWrite(t, filepath.Join(workspace, "zzz.txt"), "x")

	e := testExecutor(t, Config{Workspace: workspace})
	paths, truncated, skipped := listDirectoryPaths(t, e, map[string]any{
		"path":        ".",
		"depth":       2,
		"max_entries": 7,
	})
	want := []string{
		"aaa",
		"bbb",
		"middle.txt",
		"zzz.txt",
		"aaa/item-00.txt",
		"aaa/item-01.txt",
		"aaa/item-02.txt",
	}
	if !slices.Equal(paths, want) || !truncated || skipped != 0 {
		t.Fatalf("paths=%q truncated=%v skipped=%d, want paths=%q truncated=true skipped=0", paths, truncated, skipped, want)
	}
}

func TestListDirectoryTruncatedFrontier(t *testing.T) {
	workspace := t.TempDir()
	for _, name := range []string{"a/alpha/file", "a/beta/file", "a/one", "a/two", "b/file", "blocked/allowed/file", "c/file"} {
		testWrite(t, filepath.Join(workspace, name), "x")
	}
	e := testExecutor(t, Config{
		Workspace:    workspace,
		AllowedRoots: []string{workspace, filepath.Join(workspace, "blocked", "allowed")},
		DenyNames:    []string{"blocked"},
	})
	realWorkspace, _ := e.PinnedPaths()
	absAll := func(rels ...string) []string {
		out := make([]string, len(rels))
		for i, rel := range rels {
			out[i] = filepath.Join(realWorkspace, rel)
		}
		return out
	}
	for _, tc := range []struct {
		name                  string
		depth, max, remaining int
		frontier              []string
		wantDepthLimited      bool
	}{
		{"siblings before children", 3, 5, 2, absAll("b", "c", filepath.Join("a", "alpha"), filepath.Join("a", "beta")), false},
		{"entry budget overrides depth", 2, 4, 3, absAll("b", "c"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": tc.depth, "max_entries": tc.max})
			depthLimited, _ := got["depth_limited"].(bool)
			if got["truncated"] != true || got["truncated_reason"] != "max_entries" ||
				depthLimited != tc.wantDepthLimited ||
				got["partial_directory"] != filepath.Join(realWorkspace, "a") || got["remaining_entries"] != tc.remaining ||
				got["unexpanded_count"] != len(tc.frontier) || !slices.Equal(got["unexpanded_directories"].([]string), tc.frontier) {
				t.Fatalf("unexpected truncation: %+v", got)
			}
		})
	}

	// The ninth visible entry is the nested root. Its parent is transit-only.
	got := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": 2, "max_entries": 8})
	_, partial := got["partial_directory"]
	_, remaining := got["remaining_entries"]
	if partial || remaining || got["truncated_reason"] != "max_entries" ||
		got["unexpanded_count"] != 1 || !slices.Equal(got["unexpanded_directories"].([]string), absAll("c")) {
		t.Fatalf("unexpected truncation inside a transit directory: %+v", got)
	}
}

func TestListDirectoryDepthAndCompleteOmitFrontier(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sub", "file"), "x")
	e := testExecutor(t, Config{Workspace: workspace})
	shallow := listDirectoryPayload(t, e, map[string]any{"path": "."})
	if shallow["truncated"] != false || shallow["depth_limited"] != true || len(shallow) != 4 {
		t.Fatalf("depth-limited listing = %+v", shallow)
	}
	if _, hasReason := shallow["truncated_reason"]; hasReason {
		t.Fatalf("depth-limited listing must not set truncated_reason: %+v", shallow)
	}
	full := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": 2, "max_entries": 2})
	if full["truncated"] != false || len(full) != 3 {
		t.Fatalf("complete listing = %+v", full)
	}
}

func TestListDirectoryDepthLimitRange(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "d1", "d2", "d3", "d4", "d5", "d6", "leaf.txt"), "x")
	e := testExecutor(t, Config{Workspace: workspace})

	atSix := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": 6})
	if atSix["truncated"] != false || atSix["depth_limited"] != true {
		t.Fatalf("depth=6 listing = %+v", atSix)
	}
	atSeven := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": 7})
	if atSeven["truncated"] != false {
		t.Fatalf("depth=7 listing unexpectedly truncated: %+v", atSeven)
	}
	if _, depthLimited := atSeven["depth_limited"]; depthLimited {
		t.Fatalf("depth=7 listing unexpectedly depth_limited: %+v", atSeven)
	}
	tooDeep := callFileTool(t, t.Context(), e, "list_directory", map[string]any{"path": ".", "depth": maxListDepth + 1})
	if !tooDeep.IsError {
		t.Fatalf("depth=%d unexpectedly succeeded: %+v", maxListDepth+1, tooDeep.Value)
	}
}

func TestListDirectoryCapsFrontierButCountsAll(t *testing.T) {
	workspace := t.TempDir()
	names := make([]string, maxUnexpandedDirectories+3)
	for i := range names {
		names[i] = fmt.Sprintf("dir-%03d", i)
		testutil.NoError(t, os.Mkdir(filepath.Join(workspace, names[i]), 0755))
	}
	e := testExecutor(t, Config{Workspace: workspace})
	realWorkspace, _ := e.PinnedPaths()
	absNames := make([]string, len(names))
	for i, name := range names {
		absNames[i] = filepath.Join(realWorkspace, name)
	}
	got := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": 2, "max_entries": len(names) - 1})
	if got["partial_directory"] != realWorkspace || got["remaining_entries"] != 1 || got["unexpanded_count"] != len(names)-1 ||
		!slices.Equal(got["unexpanded_directories"].([]string), absNames[:maxUnexpandedDirectories]) {
		t.Fatalf("unexpected capped frontier: %+v", got)
	}
}

func TestListDirectoryWalkBudgetOmitsUnknownRemaining(t *testing.T) {
	workspace := t.TempDir()
	dir := filepath.Join(workspace, "a")
	testutil.NoError(t, os.Mkdir(dir, 0755))
	testWrite(t, filepath.Join(workspace, "b", "file"), "x")
	// Denied entries consume the walk budget without consuming the result limit.
	for i := range maxWalkEntries {
		testutil.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf(".remote-mcp-%05d", i)), nil, 0600))
	}
	e := testExecutor(t, Config{Workspace: workspace})
	realWorkspace, _ := e.PinnedPaths()
	got := listDirectoryPayload(t, e, map[string]any{"path": ".", "depth": 2})
	if _, known := got["remaining_entries"]; known || got["truncated_reason"] != "max_walk_entries" ||
		got["partial_directory"] != filepath.Join(realWorkspace, "a") || got["unexpanded_count"] != 1 || !slices.Equal(got["unexpanded_directories"].([]string), []string{filepath.Join(realWorkspace, "b")}) {
		t.Fatalf("unexpected walk truncation: %+v", got)
	}
}

func TestListDirectoryOutputBudgetIncludesFrontier(t *testing.T) {
	workspace := t.TempDir()
	// Keep filesystem paths well under Darwin PATH_MAX (1024) and Windows MAX_PATH
	// while exercising output_bytes + unexpanded_directories frontier accounting.
	path := filepath.Clean(strings.Repeat(strings.Repeat("&", 60)+"/", 3))
	dir := filepath.Join(workspace, path)
	testutil.NoError(t, os.MkdirAll(dir, 0755))
	const (
		total      = 120
		testBudget = 128 << 10
	)
	for i := range total {
		testutil.NoError(t, os.Mkdir(filepath.Join(dir, fmt.Sprintf("dir-%03d", i)), 0755))
	}
	e := testExecutor(t, Config{Workspace: workspace})
	realWorkspace, _ := e.PinnedPaths()
	realDir := filepath.Join(realWorkspace, path)
	val, truncated, err := e.current.listDirectoryWithBudget(t.Context(), testArgs(t, map[string]any{"path": path, "depth": 2, "max_entries": 1000}), testBudget)
	testutil.NoError(t, err)
	got := val.(map[string]any)
	raw, err := json.Marshal(got)
	testutil.NoError(t, err)
	n := len(got["entries"].([]map[string]any))
	unexpandedLen := len(got["unexpanded_directories"].([]string))
	if !truncated || got["truncated"] != true || len(raw) > testBudget || got["truncated_reason"] != "output_bytes" ||
		got["partial_directory"] != realDir ||
		got["remaining_entries"] != total-n || got["unexpanded_count"] != n || unexpandedLen == 0 || unexpandedLen >= maxUnexpandedDirectories {
		t.Fatalf("reason=%v bytes=%d entries=%d remaining=%v unexpanded=%v/%d", got["truncated_reason"], len(raw), n, got["remaining_entries"], got["unexpanded_count"], unexpandedLen)
	}
}

func TestListDirectoryPrunesNoiseAndIgnoredDirsByDefault(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "temp/\n")
	for _, rel := range []string{
		".git/HEAD",
		".venv/bin/python",
		".ruff_cache/CACHEDIR.TAG",
		"node_modules/pkg/index.js",
		"__pycache__/mod.pyc",
		"temp/scratch.txt",
		"src/main.go",
		"README.md",
	} {
		testWrite(t, filepath.Join(workspace, rel), "x")
	}

	e := testExecutor(t, Config{Workspace: workspace})

	// Default depth=2 lists noise/ignored directories at depth 1 without
	// descending into them, while expanding unpruned src/ and keeping truncated=false.
	paths, truncated, skipped := listDirectoryPaths(t, e, map[string]any{"path": ".", "depth": 2})
	wantDefault := []string{
		".git",
		".gitignore",
		".ruff_cache",
		".venv",
		"README.md",
		"__pycache__",
		"node_modules",
		"src",
		"temp",
		"src/main.go",
	}
	if !slices.Equal(paths, wantDefault) || truncated || skipped != 0 {
		t.Fatalf("default depth=2: paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=0", paths, truncated, skipped, wantDefault)
	}

	// include_ignored: true descends into noise and ignored directories in BFS sorted order.
	// .venv/bin and node_modules/pkg are unpruned dirs at depth 2, so depth_limited is true while truncated stays false.
	wantExpanded := []string{
		".git",
		".gitignore",
		".ruff_cache",
		".venv",
		"README.md",
		"__pycache__",
		"node_modules",
		"src",
		"temp",
		".git/HEAD",
		".ruff_cache/CACHEDIR.TAG",
		".venv/bin",
		"__pycache__/mod.pyc",
		"node_modules/pkg",
		"src/main.go",
		"temp/scratch.txt",
	}
	expandedPayload := listDirectoryPayload(t, e, map[string]any{
		"path":            ".",
		"depth":           2,
		"include_ignored": true,
	})
	expandedRaw := expandedPayload["entries"].([]map[string]any)
	expanded := make([]string, len(expandedRaw))
	for i, entry := range expandedRaw {
		expanded[i] = mustWorkspaceRelSlash(t, e, entry["path"].(string))
	}
	if !slices.Equal(expanded, wantExpanded) || expandedPayload["truncated"] != false || expandedPayload["depth_limited"] != true || expandedPayload["skipped"].(int) != 0 {
		t.Fatalf("include_ignored depth=2: payload=%+v, want paths=%q truncated=false depth_limited=true skipped=0", expandedPayload, wantExpanded)
	}

	// depth=1 with only pruned subdirs (when listing a dir whose only child is ignored) keeps truncated=false.
	onlyPruned := filepath.Join(workspace, "only-pruned")
	testWrite(t, filepath.Join(onlyPruned, ".gitignore"), "build/\n")
	testWrite(t, filepath.Join(onlyPruned, "build/out.bin"), "x")
	testWrite(t, filepath.Join(onlyPruned, ".venv/pyvenv.cfg"), "x")
	testWrite(t, filepath.Join(onlyPruned, "note.txt"), "x")
	prunedPaths, prunedTruncated, prunedSkipped := listDirectoryPaths(t, e, map[string]any{"path": "only-pruned", "depth": 1})
	wantOnlyPruned := []string{"only-pruned/.gitignore", "only-pruned/.venv", "only-pruned/build", "only-pruned/note.txt"}
	if !slices.Equal(prunedPaths, wantOnlyPruned) || prunedTruncated || prunedSkipped != 0 {
		t.Fatalf("only-pruned depth=1: paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=0",
			prunedPaths, prunedTruncated, prunedSkipped, wantOnlyPruned)
	}
}

func TestListDirectoryRejectsNullIncludeIgnored(t *testing.T) {
	e := testExecutor(t, Config{Workspace: t.TempDir()})
	res := e.Execute(t.Context(), device.ExecRequest{
		Name: "list_directory",
		Args: json.RawMessage(`{"path":".","include_ignored":null}`),
	})
	if !res.IsError {
		t.Fatalf("include_ignored=null succeeded: %+v", res.Value)
	}
}

func TestListDirectoryExplicitIgnoredOrNoiseRoot(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "temp/\n*.cache/\n")
	testWrite(t, filepath.Join(workspace, "temp/direct.txt"), "x")
	testWrite(t, filepath.Join(workspace, "temp/sub/nested.txt"), "x")
	testWrite(t, filepath.Join(workspace, "temp/drop.cache/ignored.txt"), "x")
	testWrite(t, filepath.Join(workspace, ".venv/pyvenv.cfg"), "x")
	testWrite(t, filepath.Join(workspace, ".venv/lib/site.py"), "x")

	e := testExecutor(t, Config{Workspace: workspace})

	tempPaths, tempTruncated, tempSkipped := listDirectoryPaths(t, e, map[string]any{"path": "temp", "depth": 2})
	wantTemp := []string{
		"temp/direct.txt",
		"temp/drop.cache",
		"temp/sub",
		"temp/sub/nested.txt",
	}
	if !slices.Equal(tempPaths, wantTemp) || tempTruncated || tempSkipped != 0 {
		t.Fatalf("explicit temp depth=2: paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=0",
			tempPaths, tempTruncated, tempSkipped, wantTemp)
	}

	venvPayload := listDirectoryPayload(t, e, map[string]any{"path": ".venv", "depth": 1})
	venvRaw := venvPayload["entries"].([]map[string]any)
	venvPaths := make([]string, len(venvRaw))
	for i, entry := range venvRaw {
		venvPaths[i] = mustWorkspaceRelSlash(t, e, entry["path"].(string))
	}
	wantVenv := []string{".venv/lib", ".venv/pyvenv.cfg"}
	// .venv/lib is an unpruned subdir at depth=1, so depth_limited is true while truncated stays false.
	if !slices.Equal(venvPaths, wantVenv) || venvPayload["truncated"] != false || venvPayload["depth_limited"] != true || venvPayload["skipped"].(int) != 0 {
		t.Fatalf("explicit .venv depth=1: payload=%+v, want paths=%q truncated=false depth_limited=true skipped=0",
			venvPayload, wantVenv)
	}
}

func TestListDirectorySiblingBranchIgnoreIsolation(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "root-ignored/\n")
	testWrite(t, filepath.Join(workspace, "alpha/.gitignore"), "local/\n")
	testWrite(t, filepath.Join(workspace, "alpha/local/hidden.txt"), "x")
	testWrite(t, filepath.Join(workspace, "alpha/keep/visible.txt"), "x")
	testWrite(t, filepath.Join(workspace, "beta/local/visible.txt"), "x")

	e := testExecutor(t, Config{Workspace: workspace})
	paths, truncated, skipped := listDirectoryPaths(t, e, map[string]any{"path": ".", "depth": 3})
	want := []string{
		".gitignore",
		"alpha",
		"beta",
		"alpha/.gitignore",
		"alpha/keep",
		"alpha/local",
		"beta/local",
		"alpha/keep/visible.txt",
		"beta/local/visible.txt",
	}
	if !slices.Equal(paths, want) || truncated || skipped != 0 {
		t.Fatalf("sibling isolation: paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=0",
			paths, truncated, skipped, want)
	}
}

func TestListDirectoryConfiguredIgnoreRulesAndFiles(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "temp/\ngenerated/\n")
	testWrite(t, filepath.Join(workspace, ".projectignore"), "extra/\n")
	for _, rel := range []string{
		"temp/shown.txt",
		"generated/keep/shown.txt",
		"generated/drop/hidden.txt",
		"extra/hidden.txt",
		"src/app.go",
	} {
		testWrite(t, filepath.Join(workspace, rel), "x")
	}

	e := testExecutor(t, Config{
		Workspace: workspace,
		Search: config.SearchConfig{
			Engine:      config.SearchEngineNative,
			IgnoreFiles: []config.SearchIgnoreFile{{Root: ".", File: ".projectignore"}},
			IgnoreRules: []config.SearchIgnoreRule{
				{Path: "temp", Mode: config.SearchIgnoreSkip},
				{Path: "generated/keep", Mode: config.SearchIgnoreSkip},
			},
		},
	})

	paths, truncated, skipped := listDirectoryPaths(t, e, map[string]any{"path": ".", "depth": 3})
	want := []string{
		".gitignore",
		".projectignore",
		"extra",
		"generated",
		"src",
		"temp",
		"generated/drop",
		"generated/keep",
		"src/app.go",
		"temp/shown.txt",
		"generated/keep/shown.txt",
	}
	if !slices.Equal(paths, want) || truncated || skipped != 0 {
		t.Fatalf("configured ignores: paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=0",
			paths, truncated, skipped, want)
	}
}

func TestListDirectoryFallsBackWhenRestoredSearchConfigInvalid(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "temp/\n")
	testWrite(t, filepath.Join(workspace, "temp/hidden.txt"), "x")
	testWrite(t, filepath.Join(workspace, ".venv/hidden.txt"), "x")
	testWrite(t, filepath.Join(workspace, "src/ok.go"), "x")

	for _, tc := range []struct {
		name string
		cfg  config.SearchConfig
	}{
		{
			name: "outside root error",
			cfg: config.SearchConfig{
				Engine:      config.SearchEngineNative,
				IgnoreFiles: []config.SearchIgnoreFile{{Root: filepath.Join(t.TempDir(), "outside"), File: ".ignore"}},
			},
		},
		{
			name: "missing restored ignore file",
			cfg: config.SearchConfig{
				Engine:      config.SearchEngineNative,
				IgnoreFiles: []config.SearchIgnoreFile{{Root: ".", File: ".missing-ignore"}},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: workspace})
			testutil.NoError(t, e.RestoreSearchConfig(tc.cfg))

			paths, truncated, skipped := listDirectoryPaths(t, e, map[string]any{"path": ".", "depth": 2})
			want := []string{".gitignore", ".venv", "src", "temp", "src/ok.go"}
			if !slices.Equal(paths, want) || truncated || skipped != 0 {
				t.Fatalf("paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=0",
					paths, truncated, skipped, want)
			}
		})
	}
}

func TestListDirectoryTransitThroughNoiseOrGitignoredDeniedDir(t *testing.T) {
	for _, tc := range []struct {
		name       string
		deniedName string
		gitignore  string
	}{
		{
			name:       "noise-named denied directory",
			deniedName: "vendor",
		},
		{
			name:       "gitignored denied directory",
			deniedName: "denied",
			gitignore:  "denied/\ndenied/**\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace := t.TempDir()
			if tc.gitignore != "" {
				testWrite(t, filepath.Join(workspace, ".gitignore"), tc.gitignore)
			}
			nested := filepath.Join(workspace, tc.deniedName, "allowed")
			testWrite(t, filepath.Join(workspace, tc.deniedName, "hidden.txt"), "hidden")
			testWrite(t, filepath.Join(nested, "visible.txt"), "visible")
			testWrite(t, filepath.Join(nested, ".gitignore"), "local-skip/\n")
			testWrite(t, filepath.Join(nested, "local-skip", "ignored.txt"), "ignored")

			e := testExecutor(t, Config{
				Workspace:    workspace,
				AllowedRoots: []string{workspace, nested},
				DenyNames:    []string{tc.deniedName},
			})

			paths, truncated, skipped := listDirectoryPaths(t, e, map[string]any{"path": ".", "depth": 4})
			var want []string
			if tc.gitignore != "" {
				want = append(want, ".gitignore")
			}
			want = append(want,
				tc.deniedName+"/allowed",
				tc.deniedName+"/allowed/.gitignore",
				tc.deniedName+"/allowed/local-skip",
				tc.deniedName+"/allowed/visible.txt",
			)
			if !slices.Equal(paths, want) || truncated || skipped != 1 {
				t.Fatalf("paths=%q truncated=%v skipped=%d, want paths=%q truncated=false skipped=1",
					paths, truncated, skipped, want)
			}
		})
	}
}
