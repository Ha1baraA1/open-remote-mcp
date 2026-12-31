//go:build linux

package search

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestNativeSearchDepthLimitKeepsSiblings(t *testing.T) {
	workspace := t.TempDir()
	for _, name := range []string{"a", "b"} {
		testutil.NoError(t, os.Mkdir(filepath.Join(workspace, name), 0755))
	}
	// Make the deep branch the first entry in this filesystem's enumeration
	// order, so the other branch must still be visited after the limit is hit.
	dir, err := os.Open(workspace)
	testutil.NoError(t, err)
	entries, err := dir.ReadDir(2)
	_ = dir.Close()
	testutil.Requiref(t, err == nil && len(entries) == 2, "read initial branches: entries=%v err=%v", entries, err)
	deep := filepath.Join(workspace, entries[0].Name())
	sibling := filepath.Join(workspace, entries[1].Name(), "sibling.txt")
	for depth := 1; depth < maxNativeSearchDepth; depth++ {
		deep = filepath.Join(deep, "d")
	}
	within := filepath.Join(deep, "within.txt")
	beyond := filepath.Join(deep, "extra", "beyond.txt")
	testWrite(t, within, "needle\n")
	testWrite(t, beyond, "needle\n")
	testWrite(t, sibling, "needle\n")
	want := []string{within, sibling}
	sort.Strings(want)

	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})
	for _, ignored := range []bool{false, true} {
		t.Run(fmt.Sprintf("ignored=%v", ignored), func(t *testing.T) {
			if ignored {
				testWrite(t, filepath.Join(deep, ".gitignore"), "extra/\n")
			}
			for _, mode := range []string{"files", "content"} {
				t.Run(mode, func(t *testing.T) {
					var got []string
					var truncated bool
					var skipped int
					if mode == "files" {
						value, err := e.Files(context.Background(), ".", "*.txt", "", 100, maxOutputBytes, false)
						testutil.NoError(t, err)
						got, truncated, skipped = value.Matches, value.Truncated, value.Skipped
					} else {
						value, err := e.Content(context.Background(), ".", "needle", "", 0, 100, maxOutputBytes, false)
						testutil.NoError(t, err)
						truncated, skipped = value.Truncated, value.Skipped
						for _, row := range value.Matches {
							got = append(got, row.Path)
						}
					}
					sort.Strings(got)
					wantSkipped := 1
					if ignored {
						wantSkipped = 0
					}
					if !reflect.DeepEqual(got, want) || truncated != !ignored || skipped != wantSkipped {
						t.Fatalf("matches=%q truncated=%v skipped=%v; want matches=%q truncated=%v skipped=%v", got, truncated, skipped, want, !ignored, wantSkipped)
					}
				})
			}
		})
	}
}

func TestNativeSearchWideDirectoryLoadsLateIgnore(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "drop.txt"), "needle\n")
	testWrite(t, filepath.Join(workspace, "keep.txt"), "needle\n")
	for i := 0; i < nativeDirBatchSize+8; i++ {
		testWrite(t, filepath.Join(workspace, fmt.Sprintf("entry%04d.bin", i)), "")
	}
	testWrite(t, filepath.Join(workspace, ".gitignore"), "drop.txt\n")
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})

	files, err := e.Files(context.Background(), ".", "*.txt", "", 1, maxOutputBytes, false)
	testutil.NoError(t, err)
	wantKeep := filepath.Join(workspace, "keep.txt")
	if !reflect.DeepEqual(files.Matches, []string{wantKeep}) || files.Truncated || files.Skipped != 0 {
		t.Fatalf("file results = %+v", files)
	}
	content, err := e.Content(context.Background(), ".", "needle", "", 0, 1, maxOutputBytes, false)
	testutil.NoError(t, err)
	rows := content.Matches
	testutil.Requiref(t, len(rows) == 1 && rows[0].Path == wantKeep && !content.Truncated && content.Skipped == 0, "content results = %+v", content)
}

func TestNativeSearchTraversalLimitCancels(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "first.txt"), "first")
	testWrite(t, filepath.Join(workspace, "second.txt"), "second")
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})
	root, err := e.openRoot(".")
	testutil.NoError(t, err)
	defer root.close()
	ignores, err := e.loadSearchIgnores(root.path, nil)
	testutil.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	files := 0
	walker := nativeSearchWalker{
		ctx: ctx, e: e,
		ignores: ignores, snap: e.policy.SnapshotProtected(),
		visited: maxNativeSearchFiles - 1, onVisitLimit: cancel,
		onFile: func(input searchInput) bool {
			_ = input.file.Close()
			files++
			return false
		},
	}
	if !walker.walk(root.dir, root.path, "", 0, false, false) || !walker.truncated || walker.skipped != 0 ||
		walker.visited != maxNativeSearchFiles+1 || files != 1 || ctx.Err() != context.Canceled {
		t.Fatalf("visited=%d files=%d truncated=%v skipped=%d context=%v", walker.visited, files, walker.truncated, walker.skipped, ctx.Err())
	}
}

func TestNativeSearchDrainsFileHandlesAfterLimitCancellation(t *testing.T) {
	if _, err := os.ReadDir("/proc/self/fd"); err != nil {
		t.Skipf("cannot inspect open descriptors: %v", err)
	}
	workspace := t.TempDir()
	dataDir := filepath.Join(workspace, "data")
	for i := range 80 {
		testWrite(t, filepath.Join(dataDir, fmt.Sprintf("entry%03d.txt", i)), strings.Repeat("needle\n", 2048))
	}
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineNative})
	for _, mode := range []string{"results", "budget"} {
		t.Run(mode, func(t *testing.T) {
			limit := 1
			if mode == "budget" {
				limit = 200
			}
			encoded, err := json.Marshal(ContentMatch{Path: filepath.Join(dataDir, "entry000.txt"), Line: 1, Text: "needle"})
			testutil.NoError(t, err)
			for i := range 4 {
				budget := maxOutputBytes
				if mode == "budget" {
					budget = len(encoded) + 1
				}
				raw, err := e.Content(context.Background(), "data", "needle", "", 0, limit, budget, false)
				testutil.NoError(t, err)
				testutil.Requiref(t, len(raw.Matches) == 1 && raw.Truncated, "iteration %d: result = %+v", i, raw)
				entries, err := os.ReadDir("/proc/self/fd")
				testutil.NoError(t, err)
				for _, entry := range entries {
					target, err := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
					if err != nil {
						continue // A descriptor may close while /proc is being read.
					}
					if target == dataDir || strings.HasPrefix(target, dataDir+string(filepath.Separator)) {
						t.Fatalf("iteration %d: search left fd %s open on %s", i, entry.Name(), target)
					}
				}
			}
		})
	}
}

func TestSearchConfiguredIgnoreScopes(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "generated/\n*.skip\n")
	testWrite(t, filepath.Join(workspace, "src/.projectignore"), "/lib/private.txt\n")
	for _, name := range []string{
		"generated/lost/hidden.txt",
		"generated/keep/visible.skip",
		"generated/keep/nested/hidden.skip",
		"generated/keep/nested/visible.txt",
		"generated/keep/private/denied.txt",
		"generated/keep/node_modules/noise.txt",
		"src/lib/private.txt",
		"src/lib/visible.txt",
		"other/visible.txt",
	} {
		testWrite(t, filepath.Join(workspace, name), "needle\n")
	}
	e := testExecutor(t, testConfig{
		Workspace: workspace, DeniedNames: []string{"private"},
		Search: config.SearchConfig{
			IgnoreFiles: []config.SearchIgnoreFile{{Root: "src", File: ".projectignore"}},
			IgnoreRules: []config.SearchIgnoreRule{
				{Path: "generated/keep", Mode: config.SearchIgnoreSkip},
				{Path: "generated/keep/nested", Mode: config.SearchIgnoreRespect},
			},
		},
	})
	probes := 0
	withMockLocateRG(e, func([]string) (string, error) {
		probes++
		return "", os.ErrNotExist
	})
	ctx := context.Background()
	raw, err := e.Files(ctx, ".", "*", "", 100, maxOutputBytes, false)
	testutil.NoError(t, err)
	want := []string{
		filepath.Join(workspace, "generated/keep/nested/visible.txt"),
		filepath.Join(workspace, "generated/keep/visible.skip"),
		filepath.Join(workspace, "other/visible.txt"),
		filepath.Join(workspace, "src/lib/visible.txt"),
	}
	files := raw.Matches
	slices.Sort(files)
	testutil.Requiref(t, reflect.DeepEqual(files, want), "file matches = %q, want %q", files, want)
	contentResult, err := e.Content(ctx, ".", "needle", "", 0, 100, maxOutputBytes, false)
	testutil.NoError(t, err)
	var content []string
	for _, match := range contentResult.Matches {
		content = append(content, match.Path)
	}
	slices.Sort(content)
	testutil.Requiref(t, reflect.DeepEqual(content, want), "content matches = %q, want %q", content, want)
	raw, err = e.Files(ctx, "src/lib", "*", "", 100, maxOutputBytes, false)
	testutil.NoError(t, err)
	files = raw.Matches
	testutil.Requiref(t, reflect.DeepEqual(files, []string{filepath.Join(workspace, "src/lib/visible.txt")}), "custom ignore root changed in subdirectory search: %q", files)
	testutil.Requiref(t, probes == 0, "scoped searches located rg %d times", probes)
	if _, err := e.Files(ctx, "other", "*", "", 100, maxOutputBytes, false); err != nil {
		t.Fatal(err)
	}
	testutil.Requiref(t, probes == 0, "auto file search located rg %d times", probes)
	if _, err := e.Content(ctx, "other", "needle", "", 0, 100, maxOutputBytes, false); err != nil {
		t.Fatal(err)
	}
	testutil.Requiref(t, probes == 1, "unscoped auto search located rg %d times, want 1", probes)
}

func TestLinuxSearchConfigCaseSensitiveScopes(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, testConfig{Workspace: workspace})
	settings, err := e.prepareSearchSettings(config.SearchConfig{IgnoreRules: []config.SearchIgnoreRule{
		{Path: "Scope", Mode: config.SearchIgnoreSkip},
		{Path: "scope", Mode: config.SearchIgnoreRespect},
	}}, false)
	testutil.Requiref(t, err == nil, "distinct case-sensitive paths rejected: %v", err)
	if settings.respectsIgnore(filepath.Join(workspace, "Scope", "file")) {
		t.Error("uppercase scope should skip ignores")
	}
	if !settings.respectsIgnore(filepath.Join(workspace, "scope", "file")) {
		t.Error("lowercase scope should respect ignores")
	}
	if settings.forSearch(filepath.Join(workspace, "SCOPE")) != nil {
		t.Error("different-case path should not overlap either scope")
	}
}
