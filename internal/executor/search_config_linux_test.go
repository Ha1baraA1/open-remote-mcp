package executor

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestSearchExplicitFilesApplyConfiguredIgnores(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "scope/.gitignore"), "repo-only.txt\n")
	testWrite(t, filepath.Join(workspace, "scope/.projectignore"), "/config-only.txt\n/skip/config-only.txt\n/skip/respect/config-only.txt\n")
	for _, name := range []string{
		"scope/repo-only.txt", "scope/config-only.txt", "scope/ok.txt",
		"scope/skip/repo-only.txt", "scope/skip/config-only.txt",
		"scope/skip/respect/repo-only.txt", "scope/skip/respect/config-only.txt", "scope/skip/respect/ok.txt",
	} {
		testWrite(t, filepath.Join(workspace, name), "needle\n")
	}
	e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{
		Engine:      config.SearchEngineNative,
		IgnoreFiles: []config.SearchIgnoreFile{{Root: "scope", File: ".projectignore"}},
		IgnoreRules: []config.SearchIgnoreRule{
			{Path: "scope/skip", Mode: config.SearchIgnoreSkip},
			{Path: "scope/skip/respect", Mode: config.SearchIgnoreRespect},
		},
	}})
	for _, content := range []bool{false, true} {
		pattern := "*"
		if content {
			pattern = "needle"
		}
		for _, tc := range []struct {
			path string
			want bool
		}{
			{"scope/repo-only.txt", true},
			{"scope/config-only.txt", false},
			{"scope/ok.txt", true},
			{"scope/skip/repo-only.txt", true},
			{"scope/skip/config-only.txt", true},
			{"scope/skip/respect/repo-only.txt", true},
			{"scope/skip/respect/config-only.txt", false},
		} {
			matches := searchPaths(t, e, tc.path, pattern, content)
			if tc.want && (len(matches) != 1 || matches[0] != tc.path) || !tc.want && len(matches) != 0 {
				t.Errorf("content=%v explicit %q: matches=%q, want file=%v", content, tc.path, matches, tc.want)
			}
		}
		want := []string{"scope/ok.txt", "scope/skip/config-only.txt", "scope/skip/repo-only.txt", "scope/skip/respect/ok.txt"}
		if matches := searchPaths(t, e, "scope", pattern, content); !reflect.DeepEqual(matches, want) {
			t.Errorf("content=%v directory matches=%q, want %q", content, matches, want)
		}
	}
}

func TestSearchConfigActivatesOnlyAfterSuccessfulPersistence(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".projectignore"), "hidden.txt\n")
	testWrite(t, filepath.Join(workspace, "hidden.txt"), "visible\n")
	e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: config.SearchEngineNative}})
	realWorkspace, _ := e.PinnedPaths()
	newSettings := config.SearchConfig{IgnoreFiles: []config.SearchIgnoreFile{{Root: ".", File: ".projectignore"}}}
	checkVisible := func(want bool) {
		t.Helper()
		result, err := testSearchFiles(e, t.Context(), testArgs(t, map[string]any{"path": ".", "pattern": "hidden.txt"}))
		testutil.NoError(t, err)
		matches := result.Matches
		if visible := len(matches) == 1 && matches[0] == filepath.Join(realWorkspace, "hidden.txt"); visible != want {
			t.Fatalf("hidden file visibility = %v, want %v: %q", visible, want, matches)
		}
	}
	checkVisible(true)
	writeErr := errors.New("could not save config")
	if err := e.UpdateSearchConfig(newSettings, func() error {
		checkVisible(true)
		return writeErr
	}); !errors.Is(err, writeErr) {
		t.Fatalf("failed persistence returned %v", err)
	}
	checkVisible(true)
	badSettings := config.SearchConfig{IgnoreFiles: []config.SearchIgnoreFile{{Root: ".", File: "../outside.ignore"}}}
	if err := e.UpdateSearchConfig(badSettings, func() error {
		t.Fatal("invalid settings reached persistence")
		return nil
	}); err == nil {
		t.Fatal("ignore file outside its root accepted")
	}
	testutil.NoError(t, e.UpdateSearchConfig(newSettings, func() error {
		checkVisible(true)
		return nil
	}))
	checkVisible(false)
}

func TestSearchConfigRestoresWithMissingIgnoreFile(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "scoped/sample.txt"), "needle\n")
	testWrite(t, filepath.Join(workspace, "other/sample.txt"), "needle\n")
	e := testExecutor(t, Config{Workspace: workspace})
	settings := config.SearchConfig{
		Engine:      config.SearchEngineNative,
		IgnoreFiles: []config.SearchIgnoreFile{{Root: "scoped", File: ".missing-ignore"}},
	}
	testutil.NoError(t, e.RestoreSearchConfig(settings))
	search := func(path string) error {
		_, err := testSearchFiles(e, t.Context(), testArgs(t, map[string]any{"path": path, "pattern": "*"}))
		return err
	}
	testutil.Require(t, search("scoped") != nil, "search silently skipped its missing configured ignore file")
	if err := search("other"); err != nil {
		t.Fatalf("unrelated search failed: %v", err)
	}
	settings.IgnoreRules = []config.SearchIgnoreRule{{Path: "scoped", Mode: config.SearchIgnoreSkip}}
	testutil.NoError(t, e.RestoreSearchConfig(settings))
	if err := search("scoped"); err != nil {
		t.Fatalf("skip scope read its ignored rules file: %v", err)
	}
}
