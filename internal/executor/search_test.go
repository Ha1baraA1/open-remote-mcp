//go:build linux || windows || darwin

package executor

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/google/jsonschema-go/jsonschema"
)

func TestSearchConfiguredIgnoreGlobstarPrecedence(t *testing.T) {
	workspace := t.TempDir()
	files := map[string]string{
		"scope/.projectignore": `/src/**/hidden.txt
!/src/keep/**/hidden.txt
/src/keep/nested/hidden.txt
`,
		"scope/src/drop/nested/hidden.txt": "needle\n",
		"scope/src/drop/nested/other.txt":  "needle\n",
		"scope/src/keep/safe/hidden.txt":   "needle\n",
		"scope/src/keep/nested/hidden.txt": "needle\n",
	}
	for name, contents := range files {
		testWrite(t, filepath.Join(workspace, filepath.FromSlash(name)), contents)
	}
	e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{
		Engine:      config.SearchEngineNative,
		IgnoreFiles: []config.SearchIgnoreFile{{Root: "scope", File: ".projectignore"}},
	}})
	got := searchPaths(t, e, "scope", "*.txt", false)
	for i := range got {
		got[i] = filepath.ToSlash(got[i])
	}
	slices.Sort(got)
	want := []string{"scope/src/drop/nested/other.txt", "scope/src/keep/safe/hidden.txt"}
	testutil.Requiref(t, reflect.DeepEqual(got, want), "configured ignore matches = %q, want %q", got, want)
}

func TestSearchContentNegativeGlobPrunesDirectory(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sub/deep/sample.txt"), "needle\n")
	testWrite(t, filepath.Join(workspace, "visible.txt"), "needle\n")
	e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: config.SearchEngineNative}})
	realWorkspace, _ := e.PinnedPaths()
	raw, err := testSearchContent(e, context.Background(), testArgs(t, map[string]any{
		"path": ".", "pattern": "needle", "glob": "!sub",
	}))
	testutil.NoError(t, err)
	matches := raw.Matches
	testutil.Requiref(t, len(matches) == 1 && matches[0].Path == filepath.Join(realWorkspace, "visible.txt"), "matches = %+v", matches)
	// File search applies the same negative glob to files, but does not prune
	// directories whose own names match it.
	files, err := testSearchFiles(e, context.Background(), testArgs(t, map[string]any{
		"path": ".", "pattern": "!sub",
	}))
	testutil.NoError(t, err)
	fileMatches := files.Matches
	if len(fileMatches) != 2 || !slices.Contains(fileMatches, filepath.Join(realWorkspace, "sub", "deep", "sample.txt")) || !slices.Contains(fileMatches, filepath.Join(realWorkspace, "visible.txt")) {
		t.Fatalf("file matches = %q", fileMatches)
	}
}

func TestSearchContentContextArgument(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sample.txt"), "needle\nnext\n")
	e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: config.SearchEngineNative}})
	for _, value := range []any{nil, -1, 6, 0.5, "2"} {
		args := testArgs(t, map[string]any{"path": "sample.txt", "pattern": "needle", "context_lines": value})
		if result, err := testSearchContent(e, t.Context(), args); err == nil {
			t.Errorf("accepted context_lines=%#v: %+v", value, result)
		}
	}
}

func TestSearchNestedRootDualTrack(t *testing.T) {
	workspace := t.TempDir()
	nested := filepath.Join(workspace, "private")
	testWrite(t, filepath.Join(nested, "visible.txt"), "visible needle\n")
	testWrite(t, filepath.Join(nested, "protected.txt"), "protected needle\n")
	testWrite(t, filepath.Join(nested, "ignored.txt"), "ignored needle\n")
	testWrite(t, filepath.Join(workspace, "other/private/secret.txt"), "denied needle\n")
	testWrite(t, filepath.Join(workspace, ".gitignore"), "private/ignored.txt\n")

	for _, tc := range []struct{ name, engine string }{
		{name: "default"},
		{name: config.SearchEngineRG, engine: config.SearchEngineRG},
		{name: config.SearchEngineNative, engine: config.SearchEngineNative},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := testExecutor(t, Config{
				Workspace:    workspace,
				AllowedRoots: []string{workspace, nested},
				DenyNames:    []string{"private"},
				DenyPaths:    []string{filepath.Join(nested, "protected.txt")},
				Search:       config.SearchConfig{Engine: tc.engine},
			})
			files := e.Execute(t.Context(), device.ExecRequest{Name: "search_files", Args: testArgs(t, map[string]any{"path": ".", "pattern": "*.txt"})})
			if files.IsError {
				if tc.engine == config.SearchEngineRG && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && strings.Contains(files.Value.(map[string]string)["error"], "executable not found") {
					t.Skipf("rg unavailable: %+v", files.Value)
				}
				t.Fatalf("search_files failed: %+v", files.Value)
			}
			gotFiles := files.Value.(searchengine.FileResult).Matches
			realWorkspace, _ := e.PinnedPaths()
			want := filepath.Join(realWorkspace, "private", "visible.txt")
			testutil.Requiref(t, len(gotFiles) == 1 && gotFiles[0] == want, "file matches = %q, want [%s]", gotFiles, want)
			content := e.Execute(t.Context(), device.ExecRequest{Name: "search_content", Args: testArgs(t, map[string]any{"path": ".", "pattern": "needle"})})
			if content.IsError {
				t.Fatalf("search_content failed: %+v", content.Value)
			}
			rows := content.Value.(searchengine.ContentResult).Matches
			testutil.Requiref(t, len(rows) == 1 && rows[0].Path == want && rows[0].Text == "visible needle", "content matches = %+v", rows)
		})
	}
}

func TestSearchToolIncludeIgnoredSchemaAndNullRejection(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "temp/\n")
	testWrite(t, filepath.Join(workspace, "temp", "decomp.java"), "case 14:\n")
	testWrite(t, filepath.Join(workspace, "vendor", "lib.go"), "case 14:\n")
	testWrite(t, filepath.Join(workspace, "denied", "secret.go"), "case 14:\n")
	testWrite(t, filepath.Join(workspace, "main.go"), "case 14:\n")

	for _, toolName := range []string{"search_files", "search_content"} {
		var found bool
		for _, tool := range Tools() {
			if tool.Name != toolName {
				continue
			}
			found = true
			var schema jsonschema.Schema
			testutil.NoError(t, json.Unmarshal(testArgs(t, tool.InputSchema), &schema))
			resolved, err := schema.Resolve(nil)
			testutil.NoError(t, err)
			var validArgs, nullArgs any
			testutil.NoError(t, json.Unmarshal([]byte(`{"path":".","pattern":"*","include_ignored":true}`), &validArgs))
			testutil.NoError(t, json.Unmarshal([]byte(`{"path":".","pattern":"*","include_ignored":null}`), &nullArgs))
			testutil.NoError(t, resolved.Validate(validArgs))
			testutil.Require(t, resolved.Validate(nullArgs) != nil, toolName+" schema accepted include_ignored=null")
		}
		testutil.Require(t, found, toolName+" missing from Tools()")
	}

	for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, Config{
				Workspace: workspace,
				DenyNames: []string{"denied"},
				Search:    config.SearchConfig{Engine: engine},
			})
			for _, toolName := range []string{"search_files", "search_content"} {
				res := e.Execute(t.Context(), device.ExecRequest{
					Name: toolName,
					Args: json.RawMessage(`{"path":".","pattern":"*","include_ignored":null}`),
				})
				if !res.IsError {
					t.Fatalf("%s accepted include_ignored=null: %+v", toolName, res.Value)
				}
			}

			filesRes := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_files",
				Args: json.RawMessage(`{"path":".","pattern":"*","include_ignored":true}`),
			})
			if filesRes.IsError {
				if engine == config.SearchEngineRG && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && strings.Contains(filesRes.Value.(map[string]string)["error"], "executable not found") {
					t.Skipf("rg unavailable: %+v", filesRes.Value)
				}
				t.Fatalf("search_files(include_ignored=true) failed: %+v", filesRes.Value)
			}
			gotFiles := filesRes.Value.(searchengine.FileResult).Matches
			for i := range gotFiles {
				gotFiles[i] = mustWorkspaceRelSlash(t, e, gotFiles[i])
			}
			slices.Sort(gotFiles)
			want := []string{"main.go", "temp/decomp.java", "vendor/lib.go"}
			if !slices.Equal(gotFiles, want) {
				t.Fatalf("search_files(include_ignored=true) = %q, want %q", gotFiles, want)
			}

			contentRes := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_content",
				Args: json.RawMessage(`{"path":"temp","pattern":"case 14:","include_ignored":true}`),
			})
			if contentRes.IsError {
				t.Fatalf("search_content(include_ignored=true) failed: %+v", contentRes.Value)
			}
			rows := contentRes.Value.(searchengine.ContentResult).Matches
			if len(rows) != 1 || mustWorkspaceRelSlash(t, e, rows[0].Path) != "temp/decomp.java" {
				t.Fatalf("search_content(include_ignored=true) = %+v, want [temp/decomp.java]", rows)
			}
		})
	}
}

func TestSearchBracesAndFilesExcludeAcrossEngines(t *testing.T) {
	workspace := t.TempDir()
	for name, content := range map[string]string{
		"Assets/Scripts/SceneHierarchyParser.cs":      "class SceneHierarchyParser {}\n",
		"Assets/Scripts/SceneHierarchyParser.cs.meta": "guid: SceneHierarchyParser\n",
		"Assets/Shaders/Toon.shader":                  "Shader \"Toon\" {}\n",
		"Assets/Shaders/Toon.shader.meta":             "guid: Toon\n",
		"Assets/Shaders/Common.cginc":                 "// SceneHierarchyParser include\n",
		"Assets/Data/Config.asset":                    "SceneHierarchyParser: 1\n",
	} {
		testWrite(t, filepath.Join(workspace, filepath.FromSlash(name)), content)
	}

	toSlashSorted := func(e *Executor, paths []string) []string {
		out := make([]string, len(paths))
		for i, p := range paths {
			out[i] = mustWorkspaceRelSlash(t, e, p)
		}
		slices.Sort(out)
		return out
	}

	for _, engine := range []string{config.SearchEngineNative, config.SearchEngineRG} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, Config{Workspace: workspace, Search: config.SearchConfig{Engine: engine}})

			// 1. search_files pattern + exclude filters .meta cleanly.
			res := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_files",
				Args: json.RawMessage(`{"path":"Assets","pattern":"*SceneHierarchyParser*","exclude":"*.meta"}`),
			})
			if res.IsError {
				if engine == config.SearchEngineRG && (runtime.GOOS == "windows" || runtime.GOOS == "darwin") && strings.Contains(res.Value.(map[string]string)["error"], "executable not found") {
					t.Skipf("rg unavailable: %+v", res.Value)
				}
				t.Fatalf("search_files with exclude failed: %+v", res.Value)
			}
			if got := toSlashSorted(e, res.Value.(searchengine.FileResult).Matches); !slices.Equal(got, []string{"Assets/Scripts/SceneHierarchyParser.cs"}) {
				t.Fatalf("search_files exclude *.meta = %q", got)
			}

			// 2. search_files brace alternatives match multiple extensions at once.
			multi := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_files",
				Args: json.RawMessage(`{"path":"Assets","pattern":"*.{cs,shader,cginc}"}`),
			})
			if multi.IsError {
				t.Fatalf("search_files brace pattern failed: %+v", multi.Value)
			}
			wantMulti := []string{
				"Assets/Scripts/SceneHierarchyParser.cs",
				"Assets/Shaders/Common.cginc",
				"Assets/Shaders/Toon.shader",
			}
			if got := toSlashSorted(e, multi.Value.(searchengine.FileResult).Matches); !slices.Equal(got, wantMulti) {
				t.Fatalf("search_files *.{cs,shader,cginc} = %q, want %q", got, wantMulti)
			}

			// 3. Explicit single-file root respects exclude.
			singleExcluded := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_files",
				Args: json.RawMessage(`{"path":"Assets/Scripts/SceneHierarchyParser.cs.meta","pattern":"*SceneHierarchyParser*","exclude":"*.{meta,asset}"}`),
			})
			if singleExcluded.IsError || len(singleExcluded.Value.(searchengine.FileResult).Matches) != 0 {
				t.Fatalf("single file exclude failed: %+v", singleExcluded.Value)
			}

			// 4. search_content.glob also supports {a,b} and !*.{meta,asset}.
			contentNeg := e.Execute(t.Context(), device.ExecRequest{
				Name: "search_content",
				Args: json.RawMessage(`{"path":"Assets","pattern":"SceneHierarchyParser","glob":"!*.{meta,asset}"}`),
			})
			if contentNeg.IsError {
				t.Fatalf("search_content negated brace glob failed: %+v", contentNeg.Value)
			}
			var contentPaths []string
			for _, m := range contentNeg.Value.(searchengine.ContentResult).Matches {
				contentPaths = append(contentPaths, m.Path)
			}
			if got := toSlashSorted(e, contentPaths); !slices.Equal(got, []string{"Assets/Scripts/SceneHierarchyParser.cs", "Assets/Shaders/Common.cginc"}) {
				t.Fatalf("search_content !*.{meta,asset} = %q", got)
			}

			// 5. Reject leading '!' or null on exclude.
			for _, bad := range []string{`{"path":"Assets","pattern":"*","exclude":"!*.meta"}`, `{"path":"Assets","pattern":"*","exclude":null}`} {
				if badRes := e.Execute(t.Context(), device.ExecRequest{Name: "search_files", Args: json.RawMessage(bad)}); !badRes.IsError {
					t.Fatalf("accepted invalid exclude %s: %+v", bad, badRes.Value)
				}
			}
		})
	}
}
