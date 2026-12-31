//go:build linux || windows || darwin

package executor

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

func TestNativeSearchInheritsAncestorIgnores(t *testing.T) {
	workspace := t.TempDir()
	const query = "repo/sub/nested"
	for name, content := range map[string]string{
		".rgignore":               "/repo/sub/nested/disputed.txt\n",
		"repo/.ignore":            "*.local\n",
		"repo/.gitignore":         "/sub/nested/secret.txt\n",
		"repo/sub/.gitignore":     "/nested/private.txt\n!disputed.txt\n",
		query + "/.gitignore":     "/root-only.txt\n",
		query + "/disputed.txt":   "needle\n",
		query + "/secret.txt":     "needle\n",
		query + "/private.txt":    "needle\n",
		query + "/root-only.txt":  "needle\n",
		query + "/settings.local": "needle\n",
		query + "/visible.txt":    "needle\n",
	} {
		testWrite(t, filepath.Join(workspace, name), content)
	}

	for _, tc := range []struct {
		name  string
		roots []string
		rules []config.SearchIgnoreRule
		want  []string
	}{
		{
			name: "ancestor and local rules",
			want: []string{"visible.txt"},
		},
		{
			name:  "nested pinned root",
			roots: []string{workspace, filepath.Join(workspace, "repo/sub")},
			want:  []string{"disputed.txt", "secret.txt", "settings.local", "visible.txt"},
		},
		{
			name: "skipped ancestor",
			rules: []config.SearchIgnoreRule{
				{Path: "repo", Mode: config.SearchIgnoreSkip},
				{Path: "repo/sub", Mode: config.SearchIgnoreRespect},
			},
			want: []string{"secret.txt", "settings.local", "visible.txt"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := testExecutor(t, Config{
				Workspace: workspace, AllowedRoots: tc.roots,
				Search: config.SearchConfig{Engine: config.SearchEngineNative, IgnoreRules: tc.rules},
			})
			want := make([]string, len(tc.want))
			for i, name := range tc.want {
				want[i] = filepath.Join(query, name)
			}
			slices.Sort(want)

			files := searchPaths(t, e, query, "*", false)
			if !slices.Equal(files, want) {
				t.Errorf("search_files matched %q, want %q", files, want)
			}

			matches := searchPaths(t, e, query, "needle", true)
			if !slices.Equal(matches, want) {
				t.Errorf("search_content matched %q, want %q", matches, want)
			}
		})
	}
}
