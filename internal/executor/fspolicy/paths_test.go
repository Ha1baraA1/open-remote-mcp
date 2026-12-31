//go:build linux || windows || darwin

package fspolicy

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

func TestFoldedCleanAbsRelative(t *testing.T) {
	for _, tc := range []struct {
		base, name, rel string
		ok              bool
	}{
		{`C:\`, `c:\`, ".", true},
		{`C:\`, `c:\Project\file`, `Project\file`, true},
		{`C:\Project`, `c:\project`, ".", true},
		{`C:\Project`, `c:\project\child`, "child", true},
		{`C:\Project`, `c:\projected\child`, "", false},
		{`C:\Project`, `D:\project\child`, "", false},
		{`C:\Project\K`, `c:\project\K`, ".", true},
		{`C:\Project\K`, `c:\project\K\child`, "child", true},
		{`C:\Project\K`, `c:\project\K\child`, "child", true},
		{`C:\Project\ſ\K`, `c:\project\S\K\nested\file`, `nested\file`, true},
		{`C:\Project\K`, `c:\project\KExtra\child`, "", false},
		{`C:\Project\K`, `c:\project\KExtra\child`, "", false},
		{`C:\Project\K\child`, `c:\project\K`, "", false},
		{`\\server\K\`, `\\SERVER\k\child`, "child", true},
		{`\\server\K\scope`, `\\SERVER\K\SCOPE\file`, "file", true},
		{`\\server\K\scope`, `\\SERVER\K\SCOPEX\file`, "", false},
	} {
		got, ok := device.WindowsRelative(tc.base, tc.name)
		if got != tc.rel || ok != tc.ok {
			t.Errorf("WindowsRelative(%q, %q) = %q, %v; want %q, %v", tc.base, tc.name, got, ok, tc.rel, tc.ok)
		}
	}
	for _, tc := range []struct {
		base, name, rel string
		ok              bool
	}{
		{"/", "/", ".", true},
		{"/", "/Project/file", "Project/file", true},
		{"/Project", "/project", ".", true},
		{"/Project", "/project/child", "child", true},
		{"/Project", "/projected/child", "", false},
		{"/Project/K", "/project/K", ".", true},
		{"/Project/K", "/project/K/child", "child", true},
		{"/Project/K", "/project/K/child", "child", true},
		{"/Project/ſ/K", "/project/S/K/nested/file", "nested/file", true},
		{"/Project/K", "/project/KExtra/child", "", false},
		{"/Project/K/child", "/project/K", "", false},
	} {
		got, ok := device.POSIXRelativeFold(tc.base, tc.name)
		if got != tc.rel || ok != tc.ok {
			t.Errorf("POSIXRelativeFold(%q, %q) = %q, %v; want %q, %v", tc.base, tc.name, got, ok, tc.rel, tc.ok)
		}
	}
}

func TestResolveRelativePathOutsideAllowedRootsReportsWorkspacePath(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	allowed := filepath.Join(base, "allowed")
	sibling := filepath.Join(base, "sibling-secret")
	for _, dir := range []string{workspace, allowed, sibling} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p, err := New(Config{Workspace: workspace, AllowedRoots: []string{allowed}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })

	realWorkspace, _ := p.PinnedPaths()
	wantResolved := filepath.Join(realWorkspace, "Packages", "demo.shader")
	if _, err := p.Resolve(filepath.Join("Packages", "demo.shader")); err == nil ||
		!strings.Contains(err.Error(), wantResolved) ||
		!strings.Contains(err.Error(), "outside allowed roots") ||
		!strings.Contains(err.Error(), "absolute path") {
		t.Fatalf("relative outside-root error = %v, want resolved workspace path %q", err, wantResolved)
	}

	absOutside := filepath.Join(sibling, "secret.txt")
	if _, err := p.Resolve(absOutside); err == nil || err.Error() != "path is outside allowed roots" {
		t.Fatalf("absolute outside-root error = %v, want generic outside-roots error", err)
	}

	if runtime.GOOS != "windows" {
		if err := os.Symlink(sibling, filepath.Join(workspace, "escape")); err != nil {
			t.Fatal(err)
		}
		wantLexical := filepath.Join(realWorkspace, "escape", "secret.txt")
		if _, err := p.Resolve("escape/secret.txt"); err == nil ||
			!strings.Contains(err.Error(), wantLexical) ||
			strings.Contains(err.Error(), "sibling-secret") {
			t.Fatalf("symlink relative error = %v, must report lexical %q without leaking symlink target", err, wantLexical)
		}
	}
}
