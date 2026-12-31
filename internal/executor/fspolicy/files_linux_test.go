package fspolicy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func makeDir(t *testing.T, name string) {
	t.Helper()
	testutil.NoError(t, os.MkdirAll(name, 0755))
}

func makeLink(t *testing.T, target, name string) {
	t.Helper()
	testutil.NoError(t, os.Symlink(target, name))
}

func newTestPolicy(t *testing.T, cfg Config) *Policy {
	t.Helper()
	p, err := New(cfg)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestContainedCleanAbsMatchesPathContainment(t *testing.T) {
	paths := []string{"/", "/tmp", "/tmp/a", "/tmp/a/b", "/tmp/ab", "/tmp/中文", "/tmp/中文/文"}
	for _, base := range paths {
		for _, name := range paths {
			rel, err := filepath.Rel(base, name)
			got, want := containedCleanAbs(base, name), err == nil && filepath.IsLocal(rel)
			if got != want {
				t.Errorf("containedCleanAbs(%q, %q) = %v, want %v", base, name, got, want)
			}
		}
	}
}

func TestCheckProtectedPathBoundaries(t *testing.T) {
	workspace := t.TempDir()
	p := newTestPolicy(t, Config{Workspace: workspace, DenyPaths: []string{filepath.Join(workspace, "protected")}})
	for _, tc := range []struct {
		path     string
		mutation bool
		denied   bool
	}{
		{"protected", false, true},
		{"protected/child", false, true},
		{"protected-sibling", false, false},
		{".", false, false},
		{".", true, true},
	} {
		path, err := p.Resolve(tc.path)
		testutil.NoError(t, err)
		if err := p.CheckPrefix(path, tc.mutation); (err != nil) != tc.denied {
			t.Errorf("CheckPrefix(%q, mutation=%v) = %v", tc.path, tc.mutation, err)
		}
	}
}

func TestCheckOpenedRechecksAtomicallyRetargetedProtectedPaths(t *testing.T) {
	for _, ancestor := range []bool{false, true} {
		name := "final path"
		if ancestor {
			name = "ancestor"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			workspace := filepath.Join(base, "workspace")
			makeDir(t, workspace)
			victim := filepath.Join(workspace, "visible")
			testutil.NoError(t, os.WriteFile(victim, []byte("content"), 0600))
			protected := filepath.Join(base, "protected")
			staged := filepath.Join(base, "new-link")
			if ancestor {
				initial := filepath.Join(base, "initial")
				makeDir(t, initial)
				makeLink(t, initial, protected)
				makeLink(t, workspace, staged)
			} else {
				testutil.NoError(t, os.WriteFile(protected, []byte("other"), 0600))
				makeLink(t, victim, staged)
			}
			protectedFile := protected
			if ancestor {
				protectedFile = filepath.Join(protected, "visible")
			}
			p := newTestPolicy(t, Config{Workspace: workspace, DenyPaths: []string{protectedFile}})
			path, err := p.Resolve("visible")
			testutil.NoError(t, err)
			f, meta, finalPath, err := p.OpenRead(path)
			testutil.NoError(t, err)
			defer f.Close()
			if err := p.CheckOpened(path, meta, finalPath, false); err != nil {
				t.Fatalf("initially unrelated file denied: %v", err)
			}
			snapshot := p.SnapshotProtected()
			testutil.NoError(t, os.Rename(staged, protected))
			if err := snapshot.Check(meta); err != nil {
				t.Fatalf("snapshot lost point-in-time semantics: %v", err)
			}
			if err := p.CheckOpened(path, meta, finalPath, false); err == nil || err.Error() != "file aliases a protected path" {
				t.Fatalf("opened object still allowed after retarget: %v", err)
			}
			if err := p.CheckLiveProtected(path, meta); err == nil || err.Error() != "file aliases a protected path" {
				t.Fatalf("retargeted protected path was not detected: %v", err)
			}
			testutil.Require(t, p.SnapshotProtected().Check(meta) != nil, "new snapshot omitted the current protected identity")
		})
	}
}

func TestCheckReadonlyPathBoundaries(t *testing.T) {
	workspace := t.TempDir()
	ro, both := filepath.Join(workspace, "docs", "ro"), filepath.Join(workspace, "both")
	p := newTestPolicy(t, Config{
		Workspace: workspace, ReadonlyPaths: []string{ro, both}, DenyPaths: []string{both},
	})
	for _, tc := range []struct {
		path     string
		mutation bool
		denied   bool
	}{
		{"docs/ro", false, false},
		{"docs/ro/file", false, false},
		{"docs/ro", true, true},
		{"docs/ro/file", true, true},
		{"docs", true, true},
		{".", true, true},
		{"docs/ro-sibling", true, false},
		{"docs/new.txt", true, false},
		{"both", false, true},
		{"both/file", false, true},
	} {
		path, err := p.Resolve(tc.path)
		testutil.NoError(t, err)
		if err := p.CheckPrefix(path, tc.mutation); (err != nil) != tc.denied {
			t.Errorf("CheckPrefix(%q, mutation=%v) = %v", tc.path, tc.mutation, err)
		}
	}
}

func TestIndependentRootsReportingAndValidation(t *testing.T) {
	base := t.TempDir()
	workspace, other, sibling := filepath.Join(base, "workspace"), filepath.Join(base, "other"), filepath.Join(base, "sibling")
	for _, name := range []string{workspace, other, sibling} {
		makeDir(t, name)
	}
	alias := filepath.Join(base, "other-link")
	makeLink(t, other, alias)
	workspaceAlias := filepath.Join(base, "workspace-link")
	makeLink(t, workspace, workspaceAlias)
	for _, cfg := range []Config{
		{Workspace: workspace},
		{Workspace: workspace, AllowedRoots: []string{workspace, filepath.Join(workspace, ".")}},
	} {
		if got := newTestPolicy(t, cfg).ReportedAllowedRoots(); got != nil {
			t.Fatalf("workspace-only roots = %q, want nil", got)
		}
	}
	aliasPolicy := newTestPolicy(t, Config{Workspace: workspaceAlias})
	if got, want := aliasPolicy.ReportedAllowedRoots(), []string{workspace}; !reflect.DeepEqual(got, want) {
		t.Fatalf("symlinked workspace roots = %q, want %q", got, want)
	}
	p := newTestPolicy(t, Config{Workspace: workspace, AllowedRoots: []string{alias, workspace, other, alias}})
	if got, want := p.ReportedAllowedRoots(), []string{other, workspace}; !reflect.DeepEqual(got, want) {
		t.Fatalf("reported roots = %q, want %q", got, want)
	}
	inWorkspace, err := p.Resolve("sub/note.txt")
	testutil.NoError(t, err)
	inExternal, err := p.Resolve(filepath.Join(alias, "sub/ext.txt"))
	testutil.NoError(t, err)
	if got := p.ErrorPath(inWorkspace); got != filepath.Join("sub", "note.txt") {
		t.Fatalf("ErrorPath(inWorkspace) = %q, want workspace-relative", got)
	}
	if got, want := p.ErrorPath(inExternal), filepath.Join(other, "sub", "ext.txt"); got != want {
		t.Fatalf("ErrorPath(inExternal) = %q, want %q", got, want)
	}
	for _, name := range []string{filepath.Join(sibling, "file"), "../other/file"} {
		if _, err := p.Resolve(name); err == nil {
			t.Errorf("unexpectedly allowed %q", name)
		}
	}
	for _, invalid := range []string{"relative", filepath.Join(base, "missing"), filepath.Join(base, "file")} {
		if invalid == filepath.Join(base, "file") {
			testutil.NoError(t, os.WriteFile(invalid, nil, 0600))
		}
		p, err := New(Config{Workspace: workspace, AllowedRoots: []string{invalid}})
		if err == nil {
			p.Close()
			t.Errorf("invalid root %q accepted", invalid)
		}
	}
}

func TestNestedRootsSelectMostSpecificAcrossAliases(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "real", "workspace")
	nested := filepath.Join(workspace, "nested")
	makeDir(t, nested)
	aliasDir := filepath.Join(base, "a", "long", "alias", "path")
	makeDir(t, aliasDir)
	alias := filepath.Join(aliasDir, "workspace")
	makeLink(t, workspace, alias)
	protected := filepath.Join(nested, "protected.txt")
	testutil.NoError(t, os.WriteFile(protected, []byte("secret"), 0600))
	p := newTestPolicy(t, Config{
		Workspace: alias, AllowedRoots: []string{alias, nested},
		DenyNames: []string{"nested"}, DenyPaths: []string{protected},
	})
	for _, name := range []string{"nested/visible.txt", filepath.Join(alias, "nested/visible.txt"), filepath.Join(nested, "visible.txt")} {
		path, err := p.Resolve(name)
		if err != nil || path.root.real != nested || path.Rel != "visible.txt" || path.Display != filepath.Join(nested, "visible.txt") || path.GlobRel != "nested/visible.txt" {
			t.Errorf("Resolve(%q) = %+v, %v", name, path, err)
		}
	}
	for _, name := range []string{"nested/protected.txt", filepath.Join(alias, "nested/protected.txt"), protected} {
		path, err := p.Resolve(name)
		testutil.NoError(t, err)
		if err := p.CheckPrefix(path, false); err == nil {
			t.Errorf("protected path %q allowed", name)
		}
	}
	if path, err := p.Resolve("nested/new/child/file.txt"); err != nil {
		t.Fatal(err)
	} else if _, err := p.EnsureParents(context.Background(), path); err != nil {
		t.Fatalf("create parents beneath nested root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(nested, "new/child")); err != nil {
		t.Fatal(err)
	}
}

func TestRootAliasesRemainPinnedAndPathsBelowDoNotFollowLinks(t *testing.T) {
	base := t.TempDir()
	workspace, external, sibling := filepath.Join(base, "workspace"), filepath.Join(base, "external"), filepath.Join(base, "sibling")
	for _, dir := range []string{workspace, external, sibling} {
		makeDir(t, dir)
	}
	for dir, content := range map[string]string{external: "allowed", sibling: "forbidden"} {
		testutil.NoError(t, os.WriteFile(filepath.Join(dir, "file"), []byte(content), 0600))
	}
	alias := filepath.Join(base, "alias")
	makeLink(t, external, alias)
	makeLink(t, sibling, filepath.Join(external, "escape"))
	p := newTestPolicy(t, Config{Workspace: workspace, AllowedRoots: []string{alias}})
	testutil.NoError(t, os.Remove(alias))
	makeLink(t, sibling, alias)
	path, err := p.Resolve(filepath.Join(alias, "file"))
	testutil.Requiref(t, err == nil && path.Display == filepath.Join(external, "file"), "resolved pinned alias = %+v, %v", path, err)
	f, meta, finalPath, err := p.OpenRead(path)
	testutil.NoError(t, err)
	if err := p.CheckOpened(path, meta, finalPath, false); err != nil {
		f.Close()
		t.Fatal(err)
	}
	b := make([]byte, 16)
	n, err := f.Read(b)
	f.Close()
	if err != nil || string(b[:n]) != "allowed" {
		t.Fatalf("pinned root read = %q, %v", b[:n], err)
	}
	path, err = p.Resolve(filepath.Join(alias, "escape/file"))
	testutil.NoError(t, err)
	if f, _, _, err := p.OpenRead(path); err == nil {
		f.Close()
		t.Fatal("followed symlink below allowed root")
	}
}

func TestOpenRejectsSymlinksAtEveryDepth(t *testing.T) {
	workspace := t.TempDir()
	file := filepath.Join(workspace, "one", "two", "three", "file")
	makeDir(t, filepath.Dir(file))
	testutil.NoError(t, os.WriteFile(file, []byte("data"), 0600))
	for _, link := range []struct{ name, target string }{
		{"alias-one", filepath.Join(workspace, "one")},
		{"one/alias-two", filepath.Join(workspace, "one", "two")},
		{"one/two/alias-three", filepath.Join(workspace, "one", "two", "three")},
		{"one/two/three/alias-file", file},
	} {
		makeLink(t, link.target, filepath.Join(workspace, link.name))
	}
	p := newTestPolicy(t, Config{Workspace: workspace})
	for _, tc := range []struct {
		name    string
		dir     bool
		allowed bool
	}{
		{".", true, true},
		{"one", true, true},
		{"one/two/three/file", false, true},
		{"alias-one", true, false},
		{"alias-one/two/three/file", false, false},
		{"one/alias-two/three/file", false, false},
		{"one/two/alias-three/file", false, false},
		{"one/two/three/alias-file", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, err := p.Resolve(tc.name)
			testutil.NoError(t, err)
			var openErr error
			if tc.dir {
				dir, _, err := p.OpenDir(path)
				openErr = err
				if err == nil {
					dir.Close()
				}
			} else {
				f, _, _, err := p.OpenRead(path)
				openErr = err
				if err == nil {
					f.Close()
				}
			}
			if (openErr == nil) != tc.allowed {
				t.Fatalf("opening %q = %v, allowed = %v", tc.name, openErr, tc.allowed)
			}
		})
	}
}

func TestWorkspaceAliasChoosesCanonicalRoot(t *testing.T) {
	base := t.TempDir()
	aliasParent, canonicalParent := filepath.Join(base, "x"), filepath.Join(base, "y")
	workspace := filepath.Join(canonicalParent, "deep", "home")
	makeDir(t, aliasParent)
	makeDir(t, workspace)
	alias := filepath.Join(aliasParent, "worklink")
	makeLink(t, workspace, alias)
	testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "file.txt"), []byte("contents"), 0600))
	p := newTestPolicy(t, Config{Workspace: alias, AllowedRoots: []string{aliasParent, canonicalParent}})
	for _, name := range []string{"file.txt", filepath.Join(alias, "file.txt")} {
		path, err := p.Resolve(name)
		testutil.Requiref(t, err == nil && path.root.real == canonicalParent && path.Display == filepath.Join(workspace, "file.txt") && path.GlobRel == "file.txt", "Resolve(%q) = %+v, %v", name, path, err)
		f, _, _, err := p.OpenRead(path)
		testutil.Requiref(t, err == nil, "open %q: %v", name, err)
		f.Close()
	}
}

func TestRelativeWorkspacePathCannotUseExternalRootAlias(t *testing.T) {
	base := t.TempDir()
	workspace, external := filepath.Join(base, "workspace"), filepath.Join(base, "external")
	makeDir(t, workspace)
	makeDir(t, external)
	alias := filepath.Join(workspace, "link")
	makeLink(t, external, alias)
	p := newTestPolicy(t, Config{Workspace: workspace, AllowedRoots: []string{workspace, alias}})
	if _, err := p.Resolve("link/file.txt"); err == nil {
		t.Fatal("relative path reached an external allowed root through a workspace link")
	}
	path, err := p.Resolve(filepath.Join(alias, "file.txt"))
	if err != nil || path.root.real != external || path.Display != filepath.Join(external, "file.txt") {
		t.Fatalf("absolute alias resolution = %+v, %v", path, err)
	}
}

func TestWorkspaceNeedNotBeReadableWhenNotAnAllowedRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read directories regardless of permission bits")
	}
	base := t.TempDir()
	workspace, external := filepath.Join(base, "workspace"), filepath.Join(base, "external")
	makeDir(t, workspace)
	makeDir(t, external)
	testutil.NoError(t, os.Chmod(workspace, 0111))
	t.Cleanup(func() { _ = os.Chmod(workspace, 0755) })
	p := newTestPolicy(t, Config{Workspace: workspace, AllowedRoots: []string{external}})
	if _, err := p.Resolve(filepath.Join(external, "file.txt")); err != nil {
		t.Fatal(err)
	}
}

func TestAllowedRootUnderSearchOnlyAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read directories regardless of permission bits")
	}
	ancestor := filepath.Join(t.TempDir(), "ancestor")
	workspace := filepath.Join(ancestor, "nested", "workspace")
	makeDir(t, workspace)
	testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "visible.txt"), nil, 0600))
	testutil.NoError(t, os.Chmod(ancestor, 0111))
	t.Cleanup(func() { _ = os.Chmod(ancestor, 0755) })
	p := newTestPolicy(t, Config{Workspace: workspace})
	path, err := p.Resolve(".")
	testutil.NoError(t, err)
	dir, _, err := p.OpenDir(path)
	testutil.NoError(t, err)
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	testutil.Requiref(t, err == nil && len(entries) == 1 && entries[0].Name() == "visible.txt", "allowed root listing = %v, %v", entries, err)
}

func TestChildRejectsReplacementOfPinnedNestedDirectory(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "workspace")
	nested := filepath.Join(ws, "nested")
	makeDir(t, nested)
	p := newTestPolicy(t, Config{Workspace: ws, AllowedRoots: []string{ws, nested}})
	rootPath, err := p.Resolve(".")
	testutil.NoError(t, err)
	dir, _, err := p.OpenDir(rootPath)
	testutil.NoError(t, err)
	defer dir.Close()
	testutil.NoError(t, os.Rename(nested, filepath.Join(base, "original")))
	makeDir(t, nested)

	child, transit, err := p.Child(rootPath, "nested")
	testutil.Requiref(t, err == nil && !transit, "resolving nested root: transit = %t, err = %v", transit, err)
	f, meta, finalPath, err := dir.OpenEntryNoFollow("nested")
	testutil.NoError(t, err)
	defer f.Close()
	if err := p.CheckOpened(child, meta, finalPath, false); !errors.Is(err, hostfs.ErrIdentityChanged) {
		t.Fatalf("replacement nested root: %v, want %v", err, hostfs.ErrIdentityChanged)
	}
	anchored, anchoredMeta, err := p.OpenDir(child)
	testutil.NoError(t, err)
	defer anchored.Close()
	if err := p.CheckOpened(child, anchoredMeta, anchored.Path(), false); err != nil {
		t.Fatalf("original pinned root denied: %v", err)
	}
}
