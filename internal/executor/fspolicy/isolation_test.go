//go:build linux || windows || darwin

package fspolicy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestProtectedPathsRejectDanglingSymlinks(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	link := filepath.Join(base, "protected-link")
	if err := os.Symlink(filepath.Join(workspace, "future"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, path := range []string{link, filepath.Join(link, "child")} {
		for _, tc := range []struct {
			name string
			set  func(*Config)
		}{
			{"deny", func(c *Config) { c.DenyPaths = []string{path} }},
			{"readonly", func(c *Config) { c.ReadonlyPaths = []string{path} }},
			{"required", func(c *Config) { c.RequiredProtectedPaths = []string{path} }},
		} {
			t.Run(tc.name+"/"+filepath.Base(path), func(t *testing.T) {
				cfg := Config{Workspace: workspace}
				tc.set(&cfg)
				p, err := New(cfg)
				if err == nil {
					p.Close()
					t.Fatal("accepted unresolved protected symlink")
				}
			})
		}
	}
	// A genuinely absent path is still a valid future protected path.
	p, err := New(Config{Workspace: workspace, DenyPaths: []string{filepath.Join(workspace, "future", "file")}})
	testutil.Requiref(t, err == nil, "missing protected path rejected: %v", err)
	p.Close()
}

func TestIsolatedPathConflictsWithRootOrWorkspace(t *testing.T) {
	base := t.TempDir()
	workspaceParent, rootParent := filepath.Join(base, "workspace"), filepath.Join(base, "allowed")
	workspace := filepath.Join(workspaceParent, "child")
	root := filepath.Join(rootParent, "child")
	for _, dir := range []string{workspace, root} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	p, err := New(Config{Workspace: workspace, AllowedRoots: []string{root}})
	testutil.NoError(t, err)
	defer p.Close()
	for _, tc := range []struct {
		path       string
		root, both bool
	}{
		{root, true, true},
		{filepath.Join(root, "child"), true, true},
		{rootParent, true, true},
		{workspace, false, true},
		{workspaceParent, false, true},
		{base, true, true},
		{filepath.Join(workspace, "child"), false, false},
		{filepath.Join(base, "unrelated"), false, false},
	} {
		if got := p.OverlapsAllowedRoots(tc.path); got != tc.root {
			t.Errorf("root overlap %q = %v, want %v", tc.path, got, tc.root)
		}
		if got := p.ConflictsWithIsolatedPath(tc.path); got != tc.both {
			t.Errorf("isolation conflict %q = %v, want %v", tc.path, got, tc.both)
		}
	}
}

func TestChildAndOpenedPathStayWithinSelectedEntry(t *testing.T) {
	workspace := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "entry"), nil, 0600))
	p, err := New(Config{Workspace: workspace})
	testutil.NoError(t, err)
	defer p.Close()
	parent, err := p.Resolve(".")
	testutil.NoError(t, err)
	for _, name := range []string{"", ".", "..", "nested/file", "../outside"} {
		if _, _, err := p.Child(parent, name); err == nil {
			t.Errorf("Child accepted %q", name)
		}
	}
	child, transit, err := p.Child(parent, "entry")
	testutil.Requiref(t, err == nil && !transit, "Child(entry): transit = %t, err = %v", transit, err)
	f, meta, canonicalPath, err := p.OpenRead(child)
	testutil.NoError(t, err)
	defer f.Close()
	testutil.NoError(t, p.CheckOpened(child, meta, canonicalPath, false))
	other, _, err := p.Child(parent, "other")
	testutil.NoError(t, err)
	testutil.Require(t, p.CheckOpened(other, meta, canonicalPath, false) != nil, "CheckOpened accepted a handle from a different path")
}
