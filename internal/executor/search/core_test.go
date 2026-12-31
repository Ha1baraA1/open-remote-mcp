//go:build linux || windows || darwin

package search

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCompiledSearchGlob(t *testing.T) {
	for _, test := range []struct {
		pattern string
		name    string
		want    bool
	}{
		{"*.go", "src/main.go", true},
		{"/src/**/*.go", "./src/main.go", true},
		{"src/**/*.go", filepath.Join("src", "internal", "main.go"), true},
		{"src/**/*.go", "internal/src/main.go", false},
		{"src/**/*.go", "src/" + strings.Repeat("deep/", 20) + "main.go", true},
		{"src/**/lib/**/test.go", "src/lib/wrong/lib/test.go", true},
		{"src/**/lib/**/test.go", "src/pkg/lib/main.go", false},
		{"**/**/main.go", "main.go", true},
		{"!vendor/**", "vendor", false},
		{"!vendor/**", "vendor/x/main.go", false},
		{"!vendor/**", "src/vendor/main.go", true},
		{"SRC/**/MAIN.GO", "src/internal/main.go", globCaseInsensitive()},
		{"*.{cs,shader,cginc}", "Assets/Shaders/Lit.shader", true},
		{"*.{cs,shader,cginc}", "Assets/Shaders/Lit.shader.meta", false},
		{"!*.{meta,asset}", "Assets/Scene.cs.meta", false},
		{"!*.{meta,asset}", "Assets/Scene.cs", true},
		{"{Assets,Packages}/**/*.{cs,shader}", "Packages/Core/View.cs", true},
		{"{Assets,Packages}/**/*.{cs,shader}", "Library/Core/View.cs", false},
	} {
		if err := ValidateGlob(test.pattern, true); err != nil {
			t.Fatalf("ValidateGlob(%q) failed: %v", test.pattern, err)
		}
		glob := compileSearchGlob(test.pattern)
		if got := glob.matches(test.name); got != test.want {
			t.Errorf("glob %q matched %q = %v, want %v", test.pattern, test.name, got, test.want)
		}
	}
	for _, invalid := range []string{"", "!", "/", "!/", "*.{cs", "*.cs}", "*.{a,{b,c}}", "*.{,}", "src/[bad/*.go"} {
		if err := ValidateGlob(invalid, true); err == nil {
			t.Errorf("ValidateGlob(%q, true) unexpectedly succeeded", invalid)
		}
	}
	if err := ValidateGlob("!*.meta", false); err == nil {
		t.Error("ValidateGlob(!*.meta, false) unexpectedly accepted leading '!' for exclude")
	}
}

func TestSearchMatchEncodingSize(t *testing.T) {
	for _, sample := range []string{"", "file.go", "引号\"\\\b\f\n\r\t\x00\x1f<>&\u2028\u2029�🙂", "\xffbad UTF-8"} {
		encoded, err := json.Marshal(sample)
		testutil.NoError(t, err)
		if size := searchJSONStringSize(sample); size != len(encoded) {
			t.Errorf("encoded string size for %q = %d, want %d", sample, size, len(encoded))
		}
		for _, line := range []int{0, 9, 10, math.MaxInt, math.MinInt} {
			for _, match := range []ContentMatch{
				{Path: sample, Line: line, Text: sample},
				{Path: sample, Line: line, Text: sample, Before: []string{sample, ""}, After: []string{sample}},
			} {
				encoded, err := json.Marshal(match)
				testutil.NoError(t, err)
				if size := match.jsonSize(); size != len(encoded) {
					t.Errorf("encoded match size for %+v = %d, want %d", match, size, len(encoded))
				}
			}
		}
	}
}

func TestSearchPathRelativeMatchesFilepath(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "Workspace")
	scope := filepath.Join(workspace, "Scope")
	for _, tc := range []struct {
		name     string
		base     string
		path     string
		caseFold bool
	}{
		{"same", scope, scope, false},
		{"child", scope, filepath.Join(scope, "file.txt"), false},
		{"nested", scope, filepath.Join(scope, "sub", "file.txt"), false},
		{"prefix sibling", scope, filepath.Join(workspace, "ScopeExtra", "file.txt"), false},
		{"sibling", scope, filepath.Join(workspace, "Other", "file.txt"), false},
		{"ancestor", scope, workspace, false},
		{"filesystem root", filepath.VolumeName(scope) + string(os.PathSeparator), scope, false},
		{"case variant", scope, filepath.Join(workspace, "scope", "file.txt"), true},
		{"unicode case variant", filepath.Join(workspace, "K"), filepath.Join(workspace, "K", "file.txt"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantRel, err := filepath.Rel(tc.base, tc.path)
			wantOK := err == nil && filepath.IsLocal(wantRel)
			if tc.caseFold && runtime.GOOS == "darwin" {
				// Go's filepath.Rel is case-sensitive on Darwin, whereas policy/search
				// paths fold case to match default case-insensitive APFS semantics.
				wantRel, wantOK = "file.txt", true
			}
			gotRel, gotOK := searchPathRelative(tc.base, tc.path)
			if gotRel != wantRel || gotOK != wantOK {
				t.Fatalf("searchPathRelative(%q, %q) = %q, %v; want %q, %v", tc.base, tc.path, gotRel, gotOK, wantRel, wantOK)
			}
		})
	}
}

func TestSearchPathDepthIncludesChildrenOfRoot(t *testing.T) {
	root := filepath.VolumeName(t.TempDir()) + string(os.PathSeparator)
	child := filepath.Join(root, "child")
	grandchild := filepath.Join(child, "grandchild")
	if searchPathDepth(root) >= searchPathDepth(child) || searchPathDepth(child) >= searchPathDepth(grandchild) {
		t.Fatalf("path depths not ordered: %q=%d, %q=%d, %q=%d", root, searchPathDepth(root), child, searchPathDepth(child), grandchild, searchPathDepth(grandchild))
	}
}

func BenchmarkSearchPathRelative(b *testing.B) {
	root := filepath.VolumeName(b.TempDir()) + string(os.PathSeparator)
	base := filepath.Join(root, "home", "user", "project", "scope")
	name := filepath.Join(base, "nested", "file.go")
	b.ReportAllocs()
	for b.Loop() {
		searchPathRelative(base, name)
	}
}

func TestSearchContentNormalizesCRLFAndBOMForMatching(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sample.txt"), "\ufeffneedle\r\n")
	for _, engine := range []string{SearchEngineRG, SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			if engine == SearchEngineRG {
				if _, err := trustedRG(t.Context(), defaultEnvironment(), func(string) bool { return true }); err != nil {
					t.Skipf("rg unavailable: %v", err)
				}
			}
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: engine})
			realWorkspace, _ := e.policy.PinnedPaths()
			raw, err := e.Content(context.Background(), ".", "^needle$", "", 0, 100, maxOutputBytes, false)
			testutil.NoError(t, err)
			matches := raw.Matches
			if raw.Engine != engine || len(matches) != 1 || matches[0].Path != filepath.Join(realWorkspace, "sample.txt") || matches[0].Line != 1 {
				t.Fatalf("matches = %+v", matches)
			}
		})
	}
}

func TestRGContentFindsUnterminatedBufferedLine(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
		t.Skipf("rg unavailable: %v", err)
	}
	realWorkspace, _ := e.policy.PinnedPaths()
	for _, size := range []int{8191, 8192, 8193, 16384} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			content := "needle " + strings.Repeat("z", size-len("needle "))
			testWrite(t, filepath.Join(workspace, "sample.txt"), content)
			got, err := e.Content(t.Context(), ".", "^needle", "", 0, 100, maxOutputBytes, false)
			want := ContentMatch{Path: filepath.Join(realWorkspace, "sample.txt"), Line: 1, Text: content[:500]}
			if err != nil || got.Engine != SearchEngineRG || got.Skipped != 0 || !got.Truncated ||
				!reflect.DeepEqual(got.Matches, []ContentMatch{want}) {
				t.Fatalf("search = %+v, %v; want one truncated preview", got, err)
			}
		})
	}
}

func TestSearchUsesOnlyAllowedIgnoreAncestors(t *testing.T) {
	parent := t.TempDir()
	workspace := filepath.Join(parent, "workspace")
	subdir := filepath.Join("mid", "leaf")
	testWrite(t, filepath.Join(parent, ".ignore"), "outside.txt\n")
	testWrite(t, filepath.Join(workspace, ".rgignore"), "root.txt\n!revived.txt\n")
	testWrite(t, filepath.Join(workspace, "mid", ".gitignore"), "/leaf/mid.txt\n")
	testWrite(t, filepath.Join(workspace, subdir, ".gitignore"), "revived.txt\n")
	for _, name := range []string{"outside", "root", "mid", "revived", "visible"} {
		testWrite(t, filepath.Join(workspace, subdir, name+".txt"), "needle\n")
	}
	testWrite(t, filepath.Join(workspace, "sibling", "sibling.txt"), "needle\n")

	for _, engine := range []string{SearchEngineNative, SearchEngineRG} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: engine})
			if engine == SearchEngineRG {
				if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
					t.Skipf("rg unavailable: %v", err)
				}
			}
			realWorkspace, _ := e.policy.PinnedPaths()
			want := []string{
				filepath.Join(realWorkspace, subdir, "outside.txt"),
				filepath.Join(realWorkspace, subdir, "revived.txt"),
				filepath.Join(realWorkspace, subdir, "visible.txt"),
			}
			files, err := e.Files(t.Context(), subdir, "*.txt", "", 100, maxOutputBytes, false)
			slices.Sort(files.Matches)
			if err != nil || files.Engine != engine || files.Truncated || files.Skipped != 0 || !slices.Equal(files.Matches, want) {
				t.Errorf("files = %+v, %v; want %q", files, err, want)
			}
			content, err := e.Content(t.Context(), subdir, "needle", "*.txt", 0, 100, maxOutputBytes, false)
			var found []string
			for _, match := range content.Matches {
				found = append(found, match.Path)
			}
			slices.Sort(found)
			if err != nil || content.Engine != engine || content.Truncated || content.Skipped != 0 || !slices.Equal(found, want) {
				t.Errorf("content = %+v, %v; want %q", content, err, want)
			}
		})
	}
}

func TestRGContentFiltersInputsBeforeMatching(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
		t.Skipf("rg unavailable: %v", err)
	}
	testWrite(t, filepath.Join(workspace, ".gitignore"), "ignored.go\n")
	for _, name := range []string{"large.go", "ignored.go", "output.log"} {
		testWrite(t, filepath.Join(workspace, "src", name), "needle\nneedle\n")
	}
	testWrite(t, filepath.Join(workspace, "src", "binary.go"), "needle\x00data\n")
	testutil.NoError(t, os.Truncate(filepath.Join(workspace, "src", "large.go"), maxReadBytes+1))
	realWorkspace, _ := e.policy.PinnedPaths()
	path := filepath.Join("src", "keep.go")
	testWrite(t, filepath.Join(workspace, path), "needle\n")
	want := []ContentMatch{{Path: filepath.Join(realWorkspace, path), Line: 1, Text: "needle"}}
	for _, tc := range []struct {
		path, glob string
		skipped    int
		matches    []ContentMatch
	}{
		{".", "*.go", 1, want},
		{"src", "*.go", 1, want},
		{"src/large.go", "", 1, []ContentMatch{}},
		{"src/large.go", "*.md", 0, []ContentMatch{}},
		{"src/output.log", "*.go", 0, []ContentMatch{}},
		{path, "src/*.go", 0, want},
		{path, "!src/*.go", 0, []ContentMatch{}},
	} {
		got, err := e.Content(t.Context(), tc.path, "needle", tc.glob, 0, 1, maxOutputBytes, false)
		if err != nil || got.Truncated || got.Skipped != tc.skipped || !reflect.DeepEqual(got.Matches, tc.matches) {
			t.Errorf("content(%q, %q) = %+v, %v", tc.path, tc.glob, got, err)
		}
	}
	if _, err := e.Content(t.Context(), "src/large.go", "[", "", 0, 1, maxOutputBytes, false); !errors.Is(err, errRGSearch) {
		t.Errorf("invalid regexp on oversized input = %v", err)
	}
	files, err := e.Files(t.Context(), "src", "large.go", "", 1, maxOutputBytes, false)
	if err != nil || !slices.Equal(files.Matches, []string{filepath.Join(realWorkspace, "src", "large.go")}) {
		t.Errorf("file-name search excluded oversized input: %+v, %v", files, err)
	}
}

func TestRGScopedSearchPreservesResultLimitAndPatternValidation(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".ignore"), "ignored.txt\n")
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
		t.Skipf("rg unavailable: %v", err)
	}
	testWrite(t, filepath.Join(workspace, "empty", "ignored.txt"), "needle\n")
	if got, err := e.Content(t.Context(), "empty", "needle", "", 0, 100, maxOutputBytes, false); err != nil || len(got.Matches) != 0 {
		t.Fatalf("search with only ignored input = %+v, %v", got, err)
	}
	if _, err := e.Content(t.Context(), "empty", "[", "", 0, 100, maxOutputBytes, false); !errors.Is(err, errRGSearch) {
		t.Fatalf("invalid regexp with only ignored input = %v", err)
	}
	for i := range rgInputBatchSize + 2 {
		testWrite(t, filepath.Join(workspace, "batch", fmt.Sprintf("file%02d.txt", i)), "needle\n")
	}
	limit := rgInputBatchSize + 1
	files, err := e.Files(t.Context(), "batch", "*.txt", "", limit, maxOutputBytes, false)
	if err != nil || len(files.Matches) != limit || !files.Truncated || files.Skipped != 0 {
		t.Fatalf("file search with %d result limit = %+v, %v", limit, files, err)
	}
	content, err := e.Content(t.Context(), "batch", "needle", "", 0, limit, maxOutputBytes, false)
	if err != nil || len(content.Matches) != limit || !content.Truncated || content.Skipped != 0 {
		t.Fatalf("content search with %d result limit = %+v, %v", limit, content, err)
	}
}

func TestRGProbeOutputBound(t *testing.T) {
	out := &cappedBuffer{max: 4}
	// Like the pipe copier in os/exec, exercise io.Copy's ReaderFrom path.
	src := struct{ io.Reader }{strings.NewReader("12345678")}
	if n, err := io.Copy(out, src); err != nil || n != 8 || out.String() != "1234" {
		t.Fatalf("probe copied %d bytes, retained %q, err=%v", n, out.String(), err)
	}
}

func TestSearchPreviewUTF8Boundary(t *testing.T) {
	for _, raw := range []string{"needle\xe7\n", "needle\xe7\r\n"} {
		if text, _, err := formatSearchPreview([]byte(raw), len(raw)); err == nil {
			t.Errorf("accepted incomplete rune before newline: %q", text)
		}
	}
	line := strings.Repeat("🙂", 500) + "abc界"
	text, truncated, err := formatSearchPreview([]byte(line), len(line))
	if err != nil || !truncated || text != line[:2000] {
		t.Errorf("preview split a rune: %q, truncated=%v, err=%v", text, truncated, err)
	}
}

func TestSearchPreviewSkipsBufferedLines(t *testing.T) {
	workspace := t.TempDir()
	content := strings.Repeat("x\n", 9000) + strings.Repeat("q", 9000) + "\nneedle\r\n" + strings.Repeat("z", 9000) + "\nlast"
	testWrite(t, filepath.Join(workspace, "lines.txt"), content)
	e := testExecutor(t, testConfig{Workspace: workspace})
	state := &searchReader{}
	defer state.close()
	for _, tc := range []struct {
		line int
		want string
	}{
		{9002, "needle"},
		{9004, "last"},
		{1, "x"},
	} {
		match, truncated, err := e.searchPreview(context.Background(), state, "lines.txt", tc.line, 0)
		if err != nil || truncated || match.Text != tc.want {
			t.Fatalf("line %d = %q, truncated=%v, err=%v", tc.line, match.Text, truncated, err)
		}
	}
	if _, _, err := e.searchPreview(context.Background(), state, "lines.txt", 9006, 0); !errors.Is(err, os.ErrNotExist) || state.line != 9004 {
		t.Fatalf("line past EOF: line=%d, err=%v", state.line, err)
	}
}

func TestSearchPreviewReusesReadAhead(t *testing.T) {
	source := strings.NewReader(strings.Repeat("x\n", 100))
	state := &searchReader{reader: bufio.NewReaderSize(source, 16)}
	testutil.NoError(t, state.skipToLine(context.Background(), 2))
	remaining := source.Len()
	testutil.NoError(t, state.skipToLine(context.Background(), 3))
	testutil.Require(t, source.Len() == remaining, "skipping a buffered line read further from the file")
}

func TestSearchAutoFallbackWhenRGMissing(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "hello.go"), "package main\n// needle here\n")
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineAuto})
	realWorkspace, _ := e.policy.PinnedPaths()
	wantHello := filepath.Join(realWorkspace, "hello.go")
	locates := 0
	missing := func([]string) (string, error) {
		locates++
		return "", errors.New("rg executable not found")
	}
	withMockLocateRG(e, missing)
	now := time.Unix(1_000, 0)
	e.now = func() time.Time { return now }
	files, err := e.Files(context.Background(), ".", "*.go", "", 100, maxOutputBytes, false)
	testutil.Requiref(t, err == nil, "searchFiles fallback failed: %v", err)
	if files.Engine != config.SearchEngineNative || files.FallbackReason != "" ||
		len(files.Matches) != 1 || files.Matches[0] != wantHello || locates != 0 {
		t.Fatalf("auto file search = %+v with %d rg lookups", files, locates)
	}

	for _, trial := range []struct {
		advance time.Duration
		locates int
	}{
		{0, 1},
		{rgNegativeCacheTTL - time.Nanosecond, 1},
		{time.Nanosecond, 2},
	} {
		now = now.Add(trial.advance)
		content, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, false)
		if err != nil || content.Engine != config.SearchEngineNative || content.FallbackReason != rgNotFound ||
			len(content.Matches) != 1 || content.Matches[0].Path != wantHello || content.Matches[0].Line != 2 || locates != trial.locates {
			t.Fatalf("auto content search = %+v, %v with %d rg lookups, want %d", content, err, locates, trial.locates)
		}
	}

	// Explicit rg mode must fail instead of falling back.
	eRG := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	withMockLocateRG(eRG, missing)
	if _, err := eRG.Files(context.Background(), ".", "*.go", "", 100, maxOutputBytes, false); err == nil {
		t.Fatal("explicit rg mode succeeded despite missing rg")
	}
}

func TestNativeSearchBudgetCancellationAndRelease(t *testing.T) {
	for range maxConcurrentNativeSearches {
		nativeSearchSem <- struct{}{}
	}
	held := maxConcurrentNativeSearches
	defer func() {
		for range held {
			<-nativeSearchSem
		}
	}()

	e := testExecutor(t, testConfig{Workspace: t.TempDir(), SearchEngine: SearchEngineNative})
	for _, content := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			close(started)
			var err error
			if content {
				_, err = e.Content(ctx, ".", "needle", "", 0, 100, maxOutputBytes, false)
			} else {
				_, err = e.Files(ctx, ".", "*", "", 100, maxOutputBytes, false)
			}
			result <- err
		}()
		<-started
		cancel()
		select {
		case err := <-result:
			testutil.Requiref(t, errors.Is(err, context.Canceled), "waiting native search returned %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("waiting native search did not honor cancellation")
		}
	}
	<-nativeSearchSem
	held--
	if _, err := e.Files(context.Background(), ".", "*", "", 100, maxOutputBytes, false); err != nil {
		t.Fatalf("search after budget release: %v", err)
	}
	if len(nativeSearchSem) != held {
		t.Fatalf("search leaked a budget slot: %d slots held, want %d", len(nativeSearchSem), held)
	}
}

func TestUnsafeRGPathFallsBackOnlyForAutomaticEngine(t *testing.T) {
	name := "rg"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidate := filepath.Join(t.TempDir(), name)
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "a.txt"), "needle\n")
	for _, engine := range []string{SearchEngineAuto, SearchEngineRG} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: engine})
			e.rgState.Store(&rgProbeState{path: candidate})
			e.rgCheck = func(context.Context, string, bool) (string, func(), error) {
				return "", nil, errors.New("candidate cannot be verified")
			}
			got, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, false)
			if engine == SearchEngineRG {
				testutil.Requiref(t, rgFallbackReason(err) == rgPathUnsafe, "explicit rg search returned %v; want unsafe path error", err)
			} else if err != nil || got.Engine != SearchEngineNative || got.FallbackReason != rgPathUnsafe || len(got.Matches) != 1 {
				t.Fatalf("auto search = %+v, %v; want native fallback", got, err)
			}
		})
	}
}

func TestScopedIgnoresAffectRouting(t *testing.T) {
	workspace := t.TempDir()
	cfg := config.SearchConfig{Engine: SearchEngineAuto, IgnoreRules: []config.SearchIgnoreRule{
		{Path: ".", Mode: config.SearchIgnoreSkip},
	}}
	testWrite(t, filepath.Join(workspace, "a.txt"), "needle\n")
	e := testExecutor(t, testConfig{Workspace: workspace, Search: cfg})
	withMockLocateRG(e, func([]string) (string, error) { t.Fatal("scoped search probed rg"); return "", nil })
	got, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, false)
	if err != nil || got.Engine != SearchEngineNative || got.FallbackReason != "scoped_ignore" || len(got.Matches) != 1 {
		t.Fatalf("auto scoped search = %+v, %v", got, err)
	}
	cfg.Engine = SearchEngineRG
	testutil.Require(t, cfg.Validate() != nil, "rg configuration accepted scoped ignores")
	// The runtime must fail closed if a snapshot somehow contains this combination.
	e.settings.engine = SearchEngineRG
	if _, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, false); !errors.Is(err, errRGScopedIgnore) {
		t.Fatalf("rg scoped content search = %v", err)
	}
	if _, err := e.Files(t.Context(), ".", "*", "", 100, maxOutputBytes, false); !errors.Is(err, errRGScopedIgnore) {
		t.Fatalf("rg scoped file search = %v", err)
	}
}

func TestRGStartFailureUsesThirtySecondBackoff(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "a.txt"), "needle\n")
	e := testExecutor(t, testConfig{Workspace: workspace})
	candidate := filepath.Join(t.TempDir(), "missing-rg.exe")
	locates := 0
	withMockLocateRG(e, func([]string) (string, error) {
		locates++
		return "", os.ErrNotExist
	})
	// Model an executable that disappeared after a previous successful probe.
	e.rgState.Store(&rgProbeState{path: candidate})
	now := time.Unix(1_000, 0)
	e.now = func() time.Time { return now }
	for _, tc := range []struct {
		advance time.Duration
		locates int
		reason  string
	}{
		{0, 0, rgStartFailed},
		{rgStartFailBackoff - time.Nanosecond, 0, rgStartFailed},
		{time.Nanosecond, 1, rgNotFound},
	} {
		now = now.Add(tc.advance)
		got, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, false)
		if err != nil || got.Engine != SearchEngineNative || got.FallbackReason != tc.reason ||
			len(got.Matches) != 1 || locates != tc.locates {
			t.Fatalf("search = %+v, %v with %d rg lookups, want fallback %s and %d lookups", got, err, locates, tc.reason, tc.locates)
		}
	}
}

func TestRGIgnoreArgumentsStayWithinPinnedRoot(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sub", "a.txt"), "needle\n")
	e := testExecutor(t, testConfig{Workspace: workspace, DeniedNames: []string{"private"}})
	for _, path := range []string{".", "sub"} {
		root, err := e.policy.Resolve(path)
		testutil.NoError(t, err)
		args := e.rgArguments(root, false)
		if !slices.Contains(args, "--no-ignore-global") || !slices.Contains(args, "--no-ignore-exclude") ||
			!slices.Contains(args, "--no-ignore-parent") || slices.Contains(args, "--no-ignore") ||
			!slices.Contains(args, "!**/vendor") {
			t.Fatalf("unexpected rg ignore arguments for %s: %v", path, args)
		}
		allArgs := e.rgArguments(root, true)
		if !slices.Contains(allArgs, "--no-ignore") || slices.Contains(allArgs, "--hidden") ||
			!slices.Contains(allArgs, "!**/.git") || !slices.Contains(allArgs, "!**/.hg") || !slices.Contains(allArgs, "!**/.svn") ||
			!slices.Contains(allArgs, "!**/private") || !slices.Contains(allArgs, "!**/.remote-mcp-*") ||
			slices.Contains(allArgs, "!**/vendor") || slices.Contains(allArgs, "!**/target") ||
			slices.Contains(allArgs, "!**/dist") || slices.Contains(allArgs, "!**/node_modules") {
			t.Fatalf("unexpected rg include_ignored arguments for %s: %v", path, allArgs)
		}
	}
}

func TestSearchIncludeIgnoredAcrossEngines(t *testing.T) {
	workspace, outside := t.TempDir(), t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "temp/**\n*.log\n")
	testWrite(t, filepath.Join(workspace, ".rgignore"), "rgignored.txt\n")
	testWrite(t, filepath.Join(workspace, "sub", ".gitignore"), "subignored.txt\n")
	testWrite(t, filepath.Join(workspace, ".projectignore"), "configignored.txt\n")
	testWrite(t, filepath.Join(outside, "secret.txt"), "needle outside\n")

	regularFiles := []string{
		"keep.txt",
		"sub/visible.txt",
	}
	if runtime.GOOS != "windows" {
		regularFiles = append(regularFiles, "line\nbreak.txt")
	}
	ignoredAndNoiseFiles := []string{
		"__pycache__/mod.txt",
		"app.log",
		"dist/bundle.js",
		"node_modules/pkg/index.js",
		"rgignored.txt",
		"sub/subignored.txt",
		"target/release/out.txt",
		"temp/debug.log",
		"temp/jadx/sources/f6/Decompiled.java",
		"vendor/pkg/dep.go",
	}
	blockedFiles := []string{
		".env",
		".git/HEAD",
		".git/objects/aa/bb",
		".hg/store/data",
		".hidden/secret.txt",
		".remote-mcp-tmp/secret.txt",
		".svn/wc.db",
		"a[b]/secret.txt",
		"agent-control.json",
		"private/secret.txt",
		"protected-dir/secret.txt",
		"protected.txt",
		"sub/.git/config",
		"temp/.remote-mcp-swap.txt",
	}
	for _, rel := range slices.Concat(regularFiles, ignoredAndNoiseFiles, blockedFiles, []string{"configignored.txt"}) {
		testWrite(t, filepath.Join(workspace, filepath.FromSlash(rel)), "needle line\n")
	}
	oversizedRel := "temp/oversized.dat"
	oversizedFull := filepath.Join(workspace, filepath.FromSlash(oversizedRel))
	testWrite(t, oversizedFull, "needle oversized\nneedle oversized 2\n")
	testutil.NoError(t, os.Truncate(oversizedFull, maxReadBytes+1))

	if err := os.Symlink(outside, filepath.Join(workspace, "linked-dir")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(workspace, "linked-file.txt")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(outside, "secret.txt"), filepath.Join(workspace, "hardlink.txt")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	realWorkspace, err := filepath.EvalSymlinks(workspace)
	testutil.NoError(t, err)
	toSlashSorted := func(paths []string) []string {
		out := make([]string, len(paths))
		for i, p := range paths {
			if rel, ok := fspolicy.CleanAbsRelative(realWorkspace, p); ok {
				if !filepath.IsAbs(p) || !hostfs.SamePath(p, filepath.Join(realWorkspace, rel)) {
					t.Fatalf("non-canonical result path %q under %q", p, realWorkspace)
				}
				p = rel
			}
			out[i] = filepath.ToSlash(p)
		}
		slices.Sort(out)
		return out
	}
	contentPaths := func(matches []ContentMatch) []string {
		paths := make([]string, len(matches))
		for i, m := range matches {
			paths[i] = m.Path
		}
		return toSlashSorted(paths)
	}

	wantDefault := toSlashSorted(slices.Concat(regularFiles, []string{"configignored.txt"}))
	wantAllContent := toSlashSorted(slices.Concat(regularFiles, ignoredAndNoiseFiles, []string{"configignored.txt"}))
	wantAllFiles := toSlashSorted(slices.Concat(wantAllContent, []string{oversizedRel}))

	for _, engine := range []string{SearchEngineNative, SearchEngineRG} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, testConfig{
				Workspace:              workspace,
				DeniedNames:            []string{"private", "a[b]"},
				ProtectedPaths:         []string{filepath.Join(workspace, "protected.txt"), filepath.Join(workspace, "protected-dir")},
				RequiredProtectedPaths: []string{filepath.Join(workspace, "agent-control.json")},
				SearchEngine:           engine,
			})
			if engine == SearchEngineRG {
				if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
					t.Skipf("rg unavailable: %v", err)
				}
			}

			// 1. Default includeIgnored=false keeps existing ignore and noise pruning.
			defFiles, err := e.Files(t.Context(), ".", "*", "", 200, maxOutputBytes, false)
			testutil.NoError(t, err)
			if got := toSlashSorted(defFiles.Matches); defFiles.Engine != engine || !slices.Equal(got, wantDefault) {
				t.Fatalf("default Files = %q (engine=%s), want %q", got, defFiles.Engine, wantDefault)
			}
			defContent, err := e.Content(t.Context(), ".", "needle", "", 0, 200, maxOutputBytes, false)
			testutil.NoError(t, err)
			if got := contentPaths(defContent.Matches); defContent.Engine != engine || !slices.Equal(got, wantDefault) {
				t.Fatalf("default Content = %q (engine=%s), want %q", got, defContent.Engine, wantDefault)
			}

			// Explicit ancestor-ignored subdirectory (P2-10 V3-B repro) is empty by default and found with includeIgnored=true.
			const decompDir = "temp/jadx/sources/f6"
			const decompFile = "temp/jadx/sources/f6/Decompiled.java"
			emptySub, err := e.Content(t.Context(), decompDir, "needle", "", 0, 100, maxOutputBytes, false)
			testutil.NoError(t, err)
			if len(emptySub.Matches) != 0 {
				t.Fatalf("default explicit ignored subdir Content = %+v, want empty", emptySub.Matches)
			}
			foundSubFiles, err := e.Files(t.Context(), decompDir, "*.java", "", 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if got := toSlashSorted(foundSubFiles.Matches); !slices.Equal(got, []string{decompFile}) {
				t.Fatalf("includeIgnored explicit subdir Files = %q, want [%s]", got, decompFile)
			}
			foundSubContent, err := e.Content(t.Context(), decompDir, "needle", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if got := contentPaths(foundSubContent.Matches); !slices.Equal(got, []string{decompFile}) {
				t.Fatalf("includeIgnored explicit subdir Content = %q, want [%s]", got, decompFile)
			}

			// 2. includeIgnored=true surfaces ignored & non-VCS noise files while keeping all security & VCS gates Fail-Closed.
			allFiles, err := e.Files(t.Context(), ".", "*", "", 200, maxOutputBytes, true)
			testutil.NoError(t, err)
			if got := toSlashSorted(allFiles.Matches); allFiles.Engine != engine || !slices.Equal(got, wantAllFiles) {
				t.Fatalf("includeIgnored Files = %q (engine=%s), want %q", got, allFiles.Engine, wantAllFiles)
			}
			allContent, err := e.Content(t.Context(), ".", "needle", "", 0, 200, maxOutputBytes, true)
			testutil.NoError(t, err)
			if got := contentPaths(allContent.Matches); allContent.Engine != engine || !slices.Equal(got, wantAllContent) {
				t.Fatalf("includeIgnored Content = %q (engine=%s), want %q", got, allContent.Engine, wantAllContent)
			}

			// 3. Glob filtering (positive and directory-pruning negative) stays identical across engines under includeIgnored=true.
			logContent, err := e.Content(t.Context(), ".", "needle", "*.log", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if got := contentPaths(logContent.Matches); !slices.Equal(got, []string{"app.log", "temp/debug.log"}) {
				t.Fatalf("includeIgnored Content glob=*.log = %q, want [app.log temp/debug.log]", got)
			}
			noTempContent, err := e.Content(t.Context(), ".", "needle", "!temp", 0, 200, maxOutputBytes, true)
			testutil.NoError(t, err)
			for _, p := range contentPaths(noTempContent.Matches) {
				if strings.HasPrefix(p, "temp/") {
					t.Fatalf("negative directory glob !temp leaked %q under includeIgnored=true", p)
				}
			}

			// 4. Explicit hidden root remains searchable, while .remote-mcp-* fails closed even as an explicit root.
			hiddenContent, err := e.Content(t.Context(), ".hidden", "needle", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if got := contentPaths(hiddenContent.Matches); !slices.Equal(got, []string{".hidden/secret.txt"}) {
				t.Fatalf("explicit hidden root Content = %q, want [.hidden/secret.txt]", got)
			}
			if _, err := e.Files(t.Context(), ".remote-mcp-tmp", "*", "", 100, maxOutputBytes, true); err == nil {
				t.Fatal("explicit .remote-mcp-tmp root succeeded")
			}
		})
	}

	// 5. Configured SearchConfig aligns with list_directory: honored when includeIgnored=false, bypassed when includeIgnored=true,
	// while invalid restored snapshots (e.settings.err != nil) still fail closed.
	scopedCfg := config.SearchConfig{
		Engine:      SearchEngineAuto,
		IgnoreFiles: []config.SearchIgnoreFile{{Root: ".", File: ".projectignore"}},
		IgnoreRules: []config.SearchIgnoreRule{{Path: "sub", Mode: config.SearchIgnoreRespect}},
	}
	eScoped := testExecutor(t, testConfig{
		Workspace:              workspace,
		DeniedNames:            []string{"private", "a[b]"},
		ProtectedPaths:         []string{filepath.Join(workspace, "protected.txt"), filepath.Join(workspace, "protected-dir")},
		RequiredProtectedPaths: []string{filepath.Join(workspace, "agent-control.json")},
		Search:                 scopedCfg,
	})
	wantScopedDefault := toSlashSorted(regularFiles)
	scopedDefault, err := eScoped.Files(t.Context(), ".", "*", "", 200, maxOutputBytes, false)
	testutil.NoError(t, err)
	if got := toSlashSorted(scopedDefault.Matches); !slices.Equal(got, wantScopedDefault) {
		t.Fatalf("scoped default Files = %q, want %q", got, wantScopedDefault)
	}
	scopedIncluded, err := eScoped.Content(t.Context(), ".", "needle", "", 0, 200, maxOutputBytes, true)
	testutil.NoError(t, err)
	if got := contentPaths(scopedIncluded.Matches); !slices.Equal(got, wantAllContent) {
		t.Fatalf("scoped includeIgnored Content = %q, want %q", got, wantAllContent)
	}

	pRestored, err := fspolicy.New(fspolicy.Config{Workspace: workspace})
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = pRestored.Close() })
	eInvalidRestored, err := New(pRestored, nil, config.SearchConfig{
		IgnoreFiles: []config.SearchIgnoreFile{{Root: filepath.Join(outside, "escaped"), File: ".ignore"}},
	}, true)
	testutil.NoError(t, err)
	if _, err := eInvalidRestored.Files(t.Context(), ".", "*", "", 100, maxOutputBytes, true); err == nil {
		t.Fatal("invalid restored SearchConfig did not fail closed under includeIgnored=true")
	}
}

func TestSearchContentIncludeIgnoredFiltersInputsBeforeMatching(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, ".gitignore"), "*\n")

	deniedDir := filepath.Join(workspace, "case-denied", "protected-sub")
	deniedFile := filepath.Join(workspace, "case-denied", "protected.txt")
	testWrite(t, filepath.Join(deniedDir, "nested", "secret.txt"), "only_in_denied\nneedle denied 1\nneedle denied 2\n")
	testWrite(t, deniedFile, "only_in_denied\nneedle denied file\n")
	testWrite(t, filepath.Join(workspace, "case-denied", "safe.txt"), "safe line\n")
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		unreadable := filepath.Join(deniedDir, "nested", "unreadable.txt")
		testWrite(t, unreadable, "only_in_denied\nneedle unreadable\n")
		testutil.NoError(t, os.Chmod(unreadable, 0))
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0600) })
	}

	oversized := filepath.Join(workspace, "case-oversized", "large.dat")
	testWrite(t, oversized, "needle oversized 1\nneedle oversized 2\n")
	testutil.NoError(t, os.Truncate(oversized, maxReadBytes+1))

	testWrite(t, filepath.Join(workspace, "case-binary", "a_nul.bin"), "needle binary\x00payload\nneedle after nul\n")
	wantMatchPath := filepath.Join("case-binary", "z_text.txt")
	testWrite(t, filepath.Join(workspace, wantMatchPath), "needle text\n")

	for _, engine := range []string{SearchEngineNative, SearchEngineRG} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, testConfig{
				Workspace:      workspace,
				ProtectedPaths: []string{deniedDir, deniedFile},
				SearchEngine:   engine,
			})
			if engine == SearchEngineRG {
				if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
					t.Skipf("rg unavailable: %v", err)
				}
			}

			// Baseline: .gitignore hides everything when includeIgnored=false.
			defRes, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, false)
			testutil.NoError(t, err)
			if defRes.Engine != engine || len(defRes.Matches) != 0 || defRes.Skipped != 0 || defRes.Truncated {
				t.Fatalf("default Content = %+v, want empty with skipped=0", defRes)
			}

			// 1. DenyPaths subpaths: never read, never leaked, and skipped does not vary with regex hits.
			deniedHit, err := e.Content(t.Context(), "case-denied", "only_in_denied", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			deniedMiss, err := e.Content(t.Context(), "case-denied", "never_matches", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if len(deniedHit.Matches) != 0 || len(deniedMiss.Matches) != 0 ||
				deniedHit.Skipped != 0 || deniedMiss.Skipped != 0 || deniedHit.Truncated || deniedMiss.Truncated {
				t.Fatalf("case-denied hit=%+v miss=%+v, want empty matches and skipped=0 for both", deniedHit, deniedMiss)
			}
			if _, err := e.Content(t.Context(), "case-denied/protected-sub/nested", "needle", "", 0, 100, maxOutputBytes, true); err == nil {
				t.Fatal("explicit DenyPaths descendant root succeeded")
			}

			// 2. Oversized file (> maxReadBytes): skipped=1 across engines regardless of pattern match.
			overHit, err := e.Content(t.Context(), "case-oversized", "needle", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			overMiss, err := e.Content(t.Context(), "case-oversized", "never_matches", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if len(overHit.Matches) != 0 || len(overMiss.Matches) != 0 ||
				overHit.Skipped != 1 || overMiss.Skipped != 1 || overHit.Truncated || overMiss.Truncated {
				t.Fatalf("case-oversized hit=%+v miss=%+v, want empty matches and skipped=1 for both", overHit, overMiss)
			}

			// 3. Binary file with NUL bytes: safely ignored with skipped=0 without hiding subsequent text files.
			realWS, _ := e.policy.PinnedPaths()
			wantMatches := []ContentMatch{{Path: filepath.Join(realWS, wantMatchPath), Line: 1, Text: "needle text"}}
			binRes, err := e.Content(t.Context(), "case-binary", "needle", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if !reflect.DeepEqual(binRes.Matches, wantMatches) || binRes.Skipped != 0 || binRes.Truncated {
				t.Fatalf("case-binary = %+v, want matches=%+v skipped=0", binRes, wantMatches)
			}

			// Combined workspace-root search (root.path.Rel == ".") under includeIgnored=true.
			rootNeedle, err := e.Content(t.Context(), ".", "needle", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if rootNeedle.Engine != engine || !reflect.DeepEqual(rootNeedle.Matches, wantMatches) || rootNeedle.Skipped != 1 || rootNeedle.Truncated {
				t.Fatalf("root needle = %+v, want matches=%+v skipped=1", rootNeedle, wantMatches)
			}
			rootDeniedHit, err := e.Content(t.Context(), ".", "only_in_denied", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			rootMiss, err := e.Content(t.Context(), ".", "never_matches", "", 0, 100, maxOutputBytes, true)
			testutil.NoError(t, err)
			if len(rootDeniedHit.Matches) != 0 || len(rootMiss.Matches) != 0 ||
				rootDeniedHit.Skipped != 1 || rootMiss.Skipped != 1 || rootDeniedHit.Truncated || rootMiss.Truncated {
				t.Fatalf("root deniedHit=%+v miss=%+v, want empty matches and skipped=1 for both", rootDeniedHit, rootMiss)
			}
		})
	}
}

const (
	SearchEngineAuto   = config.SearchEngineAuto
	SearchEngineNative = config.SearchEngineNative
	SearchEngineRG     = config.SearchEngineRG
	maxOutputBytes     = limits.TextOutputBytes
)

type testConfig struct {
	Workspace              string
	AllowedRoots           []string
	DeniedNames            []string
	ProtectedPaths         []string
	RequiredProtectedPaths []string
	Search                 config.SearchConfig
	SearchEngine           string
}

func testExecutor(t testing.TB, cfg testConfig) *Engine {
	t.Helper()
	p, err := fspolicy.New(fspolicy.Config{
		Workspace: cfg.Workspace, AllowedRoots: cfg.AllowedRoots,
		DenyNames: cfg.DeniedNames, DenyPaths: cfg.ProtectedPaths,
		RequiredProtectedPaths: cfg.RequiredProtectedPaths,
	})
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	settings := cfg.Search
	if cfg.SearchEngine != "" {
		settings.Engine = cfg.SearchEngine
	}
	engine, err := New(p, nil, settings, false)
	testutil.NoError(t, err)
	return engine
}

func testWrite(t testing.TB, path, content string) {
	t.Helper()
	testutil.NoError(t, os.MkdirAll(filepath.Dir(path), 0755))
	testutil.NoError(t, os.WriteFile(path, []byte(content), 0600))
}

func withMockLocateRG(e *Engine, fn func([]string) (string, error)) {
	e.rgLocate = func(_ context.Context, env []string, _ func(string) bool) (string, error) {
		return fn(env)
	}
	e.rgCheck = func(_ context.Context, path string, _ bool) (string, func(), error) {
		return path, nil, nil
	}
}

func TestRGContentHandlesNewlineFilenamesAndBinaryDiagnostics(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filenames cannot contain newline characters")
	}
	rgBin, err := exec.LookPath("rg")
	if err != nil {
		t.Skipf("rg not in PATH: %v", err)
	}

	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "sub", "a_binary.dat"), "\x00needle binary\n")
	testWrite(t, filepath.Join(workspace, "sub", "b_bin\nbreak.dat"), "\x00needle binary\n")
	testWrite(t, filepath.Join(workspace, "sub", "c_line\nbreak.txt"), "needle one\n")
	testWrite(t, filepath.Join(workspace, "sub", "d_after.txt"), "needle two\n")
	// Ancestor .gitignore exercises scoped file-batch rg execution (where explicit
	// binary file arguments cause rg to emit ": binary file matches (found ...)" on stdout).
	testWrite(t, filepath.Join(workspace, ".gitignore"), "ignored.log\n")

	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	withMockLocateRG(e, func([]string) (string, error) { return rgBin, nil })
	realWorkspace, _ := e.policy.PinnedPaths()

	for _, scope := range []string{".", "sub"} {
		res, err := e.Content(t.Context(), scope, "needle", "", 0, 100, maxOutputBytes, false)
		testutil.NoError(t, err)
		if res.Engine != SearchEngineRG {
			t.Fatalf("scope %q engine = %q, want %q", scope, res.Engine, SearchEngineRG)
		}
		got := make([]string, len(res.Matches))
		for i, m := range res.Matches {
			rel, ok := fspolicy.CleanAbsRelative(realWorkspace, m.Path)
			testutil.Requiref(t, ok && filepath.IsAbs(m.Path), "non-canonical path %q", m.Path)
			got[i] = filepath.ToSlash(rel)
		}
		slices.Sort(got)
		want := []string{"sub/c_line\nbreak.txt", "sub/d_after.txt"}
		if !slices.Equal(got, want) {
			t.Fatalf("scope %q matches = %q, want %q", scope, got, want)
		}
	}
}
