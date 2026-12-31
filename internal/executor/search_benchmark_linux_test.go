package executor

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

func BenchmarkSearchEnginesRealRepos(b *testing.B) {
	repos := []struct {
		name           string
		path           string
		fileGlob       string
		literalPattern string
	}{
		{
			name:           "ha1bara-remote-mcp",
			path:           "../..",
			fileGlob:       "*.go",
			literalPattern: "SearchFiles",
		},
	}
	if extra := os.Getenv("REMOTE_MCP_BENCH_REPO"); extra != "" {
		repos = append(repos, struct {
			name           string
			path           string
			fileGlob       string
			literalPattern string
		}{
			name:           "external",
			path:           extra,
			fileGlob:       "*",
			literalPattern: "import ",
		})
	}

	const missPattern = "ZYXWVUTSRQPONMLKJIHGFEDCBA_NEVER_MATCH_987654321"
	const altRegexPattern = "TODO|FIXME"
	const complexRegexPattern = `\b[A-Z]{5,}_[A-Z]{5,}_[0-9]{3,}\b`

	for _, repo := range repos {
		info, err := os.Stat(repo.path)
		if err != nil || !info.IsDir() {
			continue
		}
		b.Run(repo.name, func(b *testing.B) {
			for _, engine := range []string{config.SearchEngineRG, config.SearchEngineNative} {
				e := testExecutor(b, Config{Workspace: repo.path, Search: config.SearchConfig{Engine: engine}})

				// Warm up rg capability probe outside the timed loop.
				if engine == config.SearchEngineRG {
					if _, err := testSearchFiles(e, context.Background(), json.RawMessage(`{"path":".","pattern":"*","max_results":1}`)); err != nil {
						b.Skipf("rg unavailable: %v", err)
					}
				}

				for _, tc := range []struct{ name, pattern string }{
					{"search_files", repo.fileGlob},
					{"content_literal_hit", repo.literalPattern},
					{"content_full_miss", missPattern},
					{"content_regex_todo_fixme", altRegexPattern},
					{"content_complex_regex_miss", complexRegexPattern},
				} {
					args := testArgs(b, map[string]any{"path": ".", "pattern": tc.pattern})
					b.Run(tc.name+"/"+engine, func(b *testing.B) {
						b.ReportAllocs()
						for b.Loop() {
							var err error
							if tc.name == "search_files" {
								_, err = testSearchFiles(e, b.Context(), args)
							} else {
								_, err = testSearchContent(e, b.Context(), args)
							}
							if err != nil {
								b.Fatal(err)
							}
						}
					})
				}
			}
		})
	}
}
