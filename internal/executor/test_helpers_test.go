//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func mustWorkspaceRel(t *testing.T, e *Executor, got string) string {
	t.Helper()
	realWorkspace, _ := e.PinnedPaths()
	rel, ok := fspolicy.CleanAbsRelative(realWorkspace, got)
	if !ok || !filepath.IsAbs(got) || !hostfs.SamePath(got, filepath.Join(realWorkspace, rel)) {
		t.Fatalf("expected canonical absolute path under %q, got %q", realWorkspace, got)
	}
	return rel
}

func testExecutor(t testing.TB, cfg Config) *Executor {
	t.Helper()
	e, err := New(cfg, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { e.Close() })
	return e
}

func testWrite[T string | []byte](t testing.TB, path string, content T) {
	t.Helper()
	testutil.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	testutil.NoError(t, os.WriteFile(path, []byte(content), 0600))
}

func testArgs(t testing.TB, args map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(args)
	testutil.NoError(t, err)
	return raw
}

func testSearchFiles(e *Executor, ctx context.Context, args json.RawMessage) (searchengine.FileResult, error) {
	return searchResult[searchengine.FileResult](e.Execute(ctx, device.ExecRequest{Name: "search_files", Args: args}))
}

func testSearchContent(e *Executor, ctx context.Context, args json.RawMessage) (searchengine.ContentResult, error) {
	return searchResult[searchengine.ContentResult](e.Execute(ctx, device.ExecRequest{Name: "search_content", Args: args}))
}

func searchPaths(t *testing.T, e *Executor, path, pattern string, content bool) []string {
	t.Helper()
	args := testArgs(t, map[string]any{"path": path, "pattern": pattern})
	var paths []string
	if content {
		result, err := testSearchContent(e, t.Context(), args)
		testutil.NoError(t, err)
		for _, row := range result.Matches {
			paths = append(paths, mustWorkspaceRel(t, e, row.Path))
		}
	} else {
		result, err := testSearchFiles(e, t.Context(), args)
		testutil.NoError(t, err)
		paths = make([]string, len(result.Matches))
		for i, m := range result.Matches {
			paths[i] = mustWorkspaceRel(t, e, m)
		}
	}
	slices.Sort(paths)
	return paths
}

func searchResult[T any](result device.Result) (T, error) {
	var value T
	if result.IsError {
		return value, fmt.Errorf("search failed: %v", result.Value)
	}
	value, ok := result.Value.(T)
	if !ok {
		return value, fmt.Errorf("unexpected search result type %T", result.Value)
	}
	return value, nil
}
