//go:build windows

package executor

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

func TestWindowsSearchConfiguredIgnoreCaseVariants(t *testing.T) {
	workspace := t.TempDir()
	for _, tc := range []struct{ name, contents string }{
		{`Scope\.projectignore`, "hidden.txt\n"},
		{`Scope\hidden.txt`, "needle\n"},
		{`Scope\visible.txt`, "needle\n"},
		{`Scope\Bypass\hidden.txt`, "needle\n"},
		{`ScopeExtra\hidden.txt`, "needle\n"},
	} {
		testWrite(t, filepath.Join(workspace, tc.name), tc.contents)
	}
	e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{
		Engine:      config.SearchEngineNative,
		IgnoreFiles: []config.SearchIgnoreFile{{Root: "Scope", File: ".projectignore"}},
		IgnoreRules: []config.SearchIgnoreRule{{Path: `scope\Bypass`, Mode: config.SearchIgnoreSkip}},
	}})

	search := func(path string) []string {
		t.Helper()
		matches := searchPaths(t, e, path, "*.txt", false)
		for i := range matches {
			matches[i] = strings.ToLower(filepath.ToSlash(matches[i]))
		}
		slices.Sort(matches)
		return matches
	}
	if got, want := search("sCoPe"), []string{"scope/bypass/hidden.txt", "scope/visible.txt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("scoped search matches = %q, want %q", got, want)
	}
	if got, want := search("sCoPeExTrA"), []string{"scopeextra/hidden.txt"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("sibling search matches = %q, want %q", got, want)
	}
}
