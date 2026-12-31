//go:build linux || windows || darwin

package search

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func pushTestRules(t testing.TB, stack *ignoreStack, p *fspolicy.Policy, dirPath fspolicy.Path, baseRel string) {
	t.Helper()
	dir, err := hostfs.OpenDirResolved(dirPath.Abs())
	testutil.NoError(t, err)
	defer dir.Close()
	if !stack.pushDir(dir, dirPath, baseRel, p, p.SnapshotProtected()) {
		t.Fatalf("expected ignore rules in %s", dirPath.Display)
	}
}

func TestIgnoreStackSourcePrecedenceAndDepth(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		".gitignore": `same-nearest
pop-check
last-match
!last-match
last-match
`,
		".ignore": `!ignore-keep
ignore-drop
!rg-drop
rg-keep
`,
		".rgignore": `rg-drop
!rg-keep
`,
		"sub/.gitignore": `!same-nearest
!pop-check
ignore-keep
!ignore-drop
`,
		"sub/.ignore": `!rg-drop
rg-keep
`,
	}
	for name, contents := range files {
		testWrite(t, filepath.Join(root, filepath.FromSlash(name)), contents)
	}
	p := testExecutor(t, testConfig{Workspace: root}).policy
	rootPath, err := p.Resolve(".")
	testutil.NoError(t, err)
	subPath, _, err := p.Child(rootPath, "sub")
	testutil.NoError(t, err)
	stack := newIgnoreStack()
	pushTestRules(t, stack, p, rootPath, "")
	pushTestRules(t, stack, p, subPath, "sub")
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"same-nearest", false},
		{"last-match", true},
		{"ignore-keep", false},
		{"ignore-drop", true},
		{"rg-drop", true},
		{"rg-keep", false},
		{"pop-check", false},
		{"unmentioned", false},
	} {
		if got := stack.isIgnored("sub/"+tc.name, tc.name, false); got != tc.want {
			t.Errorf("%s: ignored = %v, want %v", tc.name, got, tc.want)
		}
	}
	stack.pop()
	if !stack.isIgnored("sub/pop-check", "pop-check", false) {
		t.Error("pop did not restore parent rule")
	}
}

func TestIgnoreStackPinnedRootAndCaseInsensitiveLayers(t *testing.T) {
	root := t.TempDir()
	searchRootRel := "PROJECT/İNNER"
	deepRel := searchRootRel + "/Deep"
	files := map[string]string{
		".rgignore":                "/PROJECT/İNNER/root-only.txt\n!/PROJECT/İNNER/src/**/keep.go\n",
		searchRootRel + "/.ignore": "src/**/ignore.go\nsrc/**/keep.go\n",
		deepRel + "/.gitignore":    "src/**/deep.go\n",
	}
	for name, contents := range files {
		testWrite(t, filepath.Join(root, filepath.FromSlash(name)), contents)
	}
	p := testExecutor(t, testConfig{Workspace: root}).policy
	stack := &ignoreStack{caseInsensitive: true}
	push := func(dirRel, baseRel string) {
		t.Helper()
		dirPath, err := p.Resolve(dirRel)
		testutil.NoError(t, err)
		pushTestRules(t, stack, p, dirPath, baseRel)
	}
	push(".", "")
	stack.rootRel = searchRootRel
	push(searchRootRel, "")
	push(deepRel, "Deep")
	if got, want := stack.layers[2].baseRel, strings.ToLower(deepRel); got != want {
		t.Fatalf("baseRel = %q, want %q", got, want)
	}
	for _, tc := range []struct {
		rel  string
		want bool
	}{
		{"ROOT-ONLY.TXT", true},
		{"src/IGNORE.GO", true},
		{"src/nested/KEEP.go", false},
		{"DEEP/SRC/DEEP.GO", true},
		{"Deep/extra/src/deep.go", false},
	} {
		if got := stack.isIgnored(tc.rel, path.Base(tc.rel), false); got != tc.want {
			t.Errorf("%s: ignored = %v, want %v", tc.rel, got, tc.want)
		}
	}
	stack.pop()
	if stack.isIgnored("Deep/src/deep.go", "deep.go", false) {
		t.Error("pop did not remove the nested ignore layer")
	}
}

func TestIgnoreStackLayerCaseSensitivity(t *testing.T) {
	root := t.TempDir()
	dirName := filepath.Join(root, "MiXeD")
	testWrite(t, filepath.Join(dirName, ".gitignore"), "a/**/file.txt\n")
	p := testExecutor(t, testConfig{Workspace: root}).policy
	dirPath, err := p.Resolve("MiXeD")
	testutil.NoError(t, err)
	for _, insensitive := range []bool{false, true} {
		stack := &ignoreStack{caseInsensitive: insensitive}
		pushTestRules(t, stack, p, dirPath, "MiXeD")
		for _, tc := range []struct {
			rel  string
			want bool
		}{
			{"MiXeD/a/file.txt", true},
			{"mixed/a/file.txt", insensitive},
			{"MiXeD/a/FILE.TXT", insensitive},
			{"MiXeDextra/a/file.txt", false},
		} {
			if got := stack.isIgnored(tc.rel, path.Base(tc.rel), false); got != tc.want {
				t.Errorf("caseInsensitive=%v, %s: ignored = %v, want %v", insensitive, tc.rel, got, tc.want)
			}
		}
	}
}

func TestIgnoreRuleGlobSyntax(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		rel     string
		isDir   bool
		want    bool
	}{
		{`[!a].txt`, "b.txt", false, true},
		{`[!a].txt`, "a.txt", false, false},
		{`[!a].txt`, "nested/b.txt", false, true},
		{`[!]]`, "a", false, true},
		{`[!]]`, "]", false, false},
		{`[]]`, "]", false, true},
		{`[]{}]`, "{", false, true},
		{`[!]{]`, "z", false, true},
		{`{[]{}],x}`, "}", false, true},
		{`\[!a\].txt`, "[!a].txt", false, true},
		{`\[!a\].txt`, "b.txt", false, false},
		{`*.{txt,md}`, "nested/file.txt", false, true},
		{`*.{txt,md}`, "file.md", false, true},
		{`*.{txt,md}`, "file.pdf", false, false},
		{`file{,a}.txt`, "filea.txt", false, true},
		{`file{,a}.txt`, "file.txt", false, false},
		{`foo{,.bak}`, "foo", false, false},
		{`foo{,.bak}`, "foo.bak", false, true},
		{`foo{.bak,}`, "foo", false, false},
		{`{,sub/}*.log`, "root.log", false, false},
		{`{,sub/}*.log`, "sub/child.log", false, true},
		{`{,sub/}*.log`, "other/sub/child.log", false, false},
		{`{}`, "file", false, false},
		{`{,}`, "file", false, false},
		{`a{}b`, "ab", false, true},
		{`a{,}b`, "ab", false, true},
		{`{dir,other}/file.{txt,md}`, "other/file.md", false, true},
		{`file\{a,b\}.txt`, "file{a,b}.txt", false, true},
		{`file\{a,b\}.txt`, "filea.txt", false, false},
		{`file\{,a\}.txt`, "file{,a}.txt", false, true},
		{`dir/**`, "dir", true, false},
		{`dir/**`, "dir/keep.txt", false, true},
		{`**/file.txt`, "file.txt", false, true},
		{`**/file.txt`, "nested/file.txt", false, true},
		{`**.txt`, "nested/file.txt", false, true},
		{`a/**/b`, "a/b", false, true},
		{`a/**/b`, "a/x/y/b", false, true},
		{`hello world   `, "hello world", false, true},
		{`hello\ `, "hello ", false, true},
		{`backslash\\ `, `backslash\`, false, true},
		{`\!important`, "!important", false, true},
		{`\#important`, "#important", false, true},
		{`folder/`, "folder", true, true},
		{`folder/`, "folder", false, false},
	} {
		t.Run(tc.pattern+"/"+tc.rel, func(t *testing.T) {
			stack := &ignoreStack{layers: []ignoreLayer{{rules: [3][]ignoreRule{parseIgnoreRules([]byte(tc.pattern+"\n"), false)}}}}
			if got := stack.isIgnored(tc.rel, path.Base(tc.rel), tc.isDir); got != tc.want {
				t.Errorf("ignored = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIgnoreRuleBraceExpansionIsBounded(t *testing.T) {
	for _, pattern := range []string{"{unclosed", "{nested,{a,b}}", strings.Repeat("{a,b}", 8), strings.Repeat("{x}", maxIgnoreBraceGroups+1)} {
		if rules := parseIgnoreRules([]byte(pattern), false); len(rules) != 0 {
			t.Errorf("pattern %q should be ignored", pattern)
		}
	}
}

func TestIgnoreDirGlobKeepsUnignoredDescendant(t *testing.T) {
	rules := parseIgnoreRules([]byte("dir/**\n!dir/keep.txt\n"), false)
	stack := &ignoreStack{layers: []ignoreLayer{{rules: [3][]ignoreRule{rules}}}}
	for _, tc := range []struct {
		rel   string
		isDir bool
		want  bool
	}{
		{"dir", true, false},
		{"dir/keep.txt", false, false},
		{"dir/drop.txt", false, true},
	} {
		if got := stack.isIgnored(tc.rel, path.Base(tc.rel), tc.isDir); got != tc.want {
			t.Errorf("%s: ignored = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestIgnoreStackRespectsFilePolicy(t *testing.T) {
	for _, mode := range []string{"protected", "denied", "symlink", "hardlink", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			ignorePath := filepath.Join(root, ".rgignore")
			cfg := fspolicy.Config{Workspace: root}
			if mode == "symlink" || mode == "hardlink" {
				target := filepath.Join(t.TempDir(), "rules")
				testutil.NoError(t, os.WriteFile(target, []byte("secret\n"), 0600))
				link := os.Symlink
				if mode == "hardlink" {
					link = os.Link
				}
				if err := link(target, ignorePath); err != nil {
					t.Skipf("%s unavailable: %v", mode, err)
				}
			} else {
				contents := "secret\n"
				if mode == "oversized" {
					contents = strings.Repeat("x", maxIgnoreFileBytes+1)
				}
				testutil.NoError(t, os.WriteFile(ignorePath, []byte(contents), 0600))
				if mode == "protected" {
					cfg.DenyPaths = []string{ignorePath}
				} else if mode == "denied" {
					cfg.DenyNames = []string{".rgignore"}
				}
			}
			p, err := fspolicy.New(cfg)
			testutil.NoError(t, err)
			defer p.Close()
			rootPath, err := p.Resolve(".")
			testutil.NoError(t, err)
			dir, err := hostfs.OpenDirResolved(root)
			testutil.NoError(t, err)
			defer dir.Close()
			for _, candidates := range []*[3]bool{nil, {true, false, false}} {
				stack := newIgnoreStack()
				testutil.Require(t, !stack.pushDirWithCandidates(dir, rootPath, "", p, p.SnapshotProtected(), candidates), "read an inaccessible ignore file")
			}
		})
	}
}

func BenchmarkIgnoreStack(b *testing.B) {
	for _, tc := range []struct {
		name    string
		pattern string
	}{
		{"ordinary", "missing/never.go\n"},
		{"globstar", "missing/**/never.go\n"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			root := b.TempDir()
			p := testExecutor(b, testConfig{Workspace: root}).policy
			stack := &ignoreStack{caseInsensitive: true}
			rel := ""
			for _, part := range []string{"", "LayerA", "LayerB", "LayerC", "LayerD"} {
				if part != "" {
					rel = path.Join(rel, part)
				}
				dirName := filepath.Join(root, filepath.FromSlash(rel))
				for _, name := range standardSearchIgnoreNames {
					testWrite(b, filepath.Join(dirName, name), strings.Repeat(tc.pattern, 8))
				}
				resolveRel := rel
				if resolveRel == "" {
					resolveRel = "."
				}
				dirPath, err := p.Resolve(resolveRel)
				if err != nil {
					b.Fatal(err)
				}
				pushTestRules(b, stack, p, dirPath, rel)
			}
			target := rel + "/package/src/Main.go"
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if stack.isIgnored(target, "Main.go", false) {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}
