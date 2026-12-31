//go:build windows

package fspolicy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/windows"
)

func newWinPolicy(t *testing.T, cfg Config) *Policy {
	t.Helper()
	p, err := New(cfg)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func TestWindowsContainedCleanAbsCaseInsensitive(t *testing.T) {
	cases := []struct {
		base, name string
		want       bool
	}{
		{`C:\Dev`, `c:\dev`, true},
		{`C:\Dev`, `c:\dev\sub\file.txt`, true},
		{`C:\Dev`, `C:\DevOther\file.txt`, false},
		{`C:\`, `c:\file.txt`, true},
		{`C:\`, `D:\file.txt`, false},
		{`C:\Project\K`, `c:\project\K`, true},
		{`C:\Project\K`, `c:\project\K\file.txt`, true},
		{`C:\Project\K`, `c:\project\K\file.txt`, true},
		{`C:\Project\K`, `c:\project\KExtra\file.txt`, false},
		{`C:\Project\K`, `c:\project\KExtra\file.txt`, false},
	}
	for _, tc := range cases {
		if got := containedCleanAbs(tc.base, tc.name); got != tc.want {
			t.Errorf("containedCleanAbs(%q, %q) = %v, want %v", tc.base, tc.name, got, tc.want)
		}
	}
}

func TestWindowsProtectedPathUnicodeCaseFolding(t *testing.T) {
	for _, tc := range []struct {
		protected, rel string
		mutation       bool
		denied         bool
	}{
		{`C:\Project\K`, `K\child`, false, true},
		{`C:\Project\K`, `K\child`, false, true},
		{`C:\Project\K\secret`, `K`, true, true},
		{`C:\Project\K\secret`, `K`, true, true},
		{`C:\Project\K`, `KExtra\child`, false, false},
	} {
		p := &Policy{protected: []string{tc.protected}}
		path := Path{root: &root{real: `C:\Project`}, Rel: tc.rel}
		if err := p.CheckPrefix(path, tc.mutation); (err != nil) != tc.denied {
			t.Errorf("CheckPrefix(%q with protected %q, mutation=%v) = %v", tc.rel, tc.protected, tc.mutation, err)
		}
	}
}

func TestWindowsPolicyNegativeBoundaries(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "Workspace")
	outside := filepath.Join(base, "Outside")
	for _, d := range []string{workspace, outside} {
		testutil.NoError(t, os.MkdirAll(d, 0755))
	}
	protected := filepath.Join(workspace, "Agent.json")
	testutil.NoError(t, os.WriteFile(protected, []byte(`{}`), 0600))

	p := newWinPolicy(t, Config{
		Workspace: workspace,
		DenyNames: []string{".env", "secrets"},
		DenyPaths: []string{protected},
	})

	rejectResolve := []string{
		`..\Outside\a.txt`,
		filepath.Join(outside, "a.txt"),
		`\\server\share\a.txt`,
		`\\?\` + filepath.Join(workspace, "a.txt"),
		`\\.\` + filepath.Join(workspace, "a.txt"),
		`C:relative.txt`,
		`\Windows\win.ini`,
		`notes.txt:ads`,
		`NUL`,
		`con.txt`,
		`.env`,
		`.ENV`,
		`sub\.Env`,
		`.env.`,
		`.env `,
		`SECRETS\key.txt`,
		`.REMOTE-MCP-temp`,
	}
	for _, name := range rejectResolve {
		if _, err := p.Resolve(name); err == nil {
			t.Errorf("Resolve(%q) succeeded, want error", name)
		}
	}

	// Protected path check must be case-insensitive.
	for _, cand := range []string{"agent.json", "AGENT.JSON", strings.ToLower(protected), strings.ToUpper(protected)} {
		resolved, err := p.Resolve(cand)
		testutil.Requiref(t, err == nil, "Resolve(%q) unexpected error: %v", cand, err)
		if err := p.CheckPrefix(resolved, false); err == nil {
			t.Errorf("CheckPrefix(%q) allowed protected path", cand)
		}
	}
}

func TestWindowsJunctionEscapeAndHardLinkBlocked(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "ws")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{workspace, outside} {
		testutil.NoError(t, os.MkdirAll(d, 0755))
	}
	outsideFile := filepath.Join(outside, "secret.txt")
	testutil.NoError(t, os.WriteFile(outsideFile, []byte("secret"), 0600))
	junction := filepath.Join(workspace, "junc")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}
	hardLink := filepath.Join(workspace, "hard.txt")
	if err := os.Link(outsideFile, hardLink); err != nil {
		t.Fatalf("os.Link failed: %v", err)
	}

	p := newWinPolicy(t, Config{Workspace: workspace})

	// All handle-relative traversal must reject a junction.
	jPath, err := p.Resolve(`junc\secret.txt`)
	testutil.Requiref(t, err == nil, "Resolve(junc\\secret.txt): %v", err)
	if f, _, _, err := p.OpenRead(jPath); err == nil {
		f.Close()
		t.Fatal("OpenRead followed directory junction")
	}
	if parent, _, err := p.Parent(jPath); err == nil {
		parent.Close()
		t.Fatal("Parent followed directory junction")
	}
	jNested, err := p.Resolve(`junc\newdir\file.txt`)
	testutil.NoError(t, err)
	if _, err := p.EnsureParents(context.Background(), jNested); err == nil {
		t.Fatal("EnsureParents traversed directory junction")
	}

	hPath, err := p.Resolve("hard.txt")
	testutil.NoError(t, err)
	f, meta, finalPath, err := p.OpenRead(hPath)
	testutil.Requiref(t, err == nil, "OpenRead(hard.txt): %v", err)
	defer f.Close()
	if err := p.CheckOpened(hPath, meta, finalPath, false); !errors.Is(err, hostfs.ErrHardLink) {
		t.Fatalf("CheckOpened(hard.txt) = %v, want %v", err, hostfs.ErrHardLink)
	}
}

func TestWindowsIndependentAllowedRoots(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	extra := filepath.Join(base, "extra")
	for _, d := range []string{ws, extra} {
		testutil.NoError(t, os.MkdirAll(d, 0755))
	}
	p := newWinPolicy(t, Config{Workspace: ws, AllowedRoots: []string{ws, extra}})
	reported := p.ReportedAllowedRoots()
	testutil.Requiref(t, len(reported) == 2, "ReportedAllowedRoots = %v, want 2 roots", reported)
	rp, err := p.Resolve(filepath.Join(extra, "hello.txt"))
	testutil.Requiref(t, err == nil, "Resolve extra root: %v", err)
	if !strings.EqualFold(rp.Display, filepath.Join(extra, "hello.txt")) {
		t.Fatalf("extra root Display = %q", rp.Display)
	}
	testutil.Require(t, p.InsideAllowedRoots(strings.ToLower(filepath.Join(extra, "sub"))), "InsideAllowedRoots should match case-insensitively")
}

func shortPathName(t *testing.T, full string) (string, bool) {
	t.Helper()
	in, err := windows.UTF16PtrFromString(full)
	testutil.NoError(t, err)
	buf := make([]uint16, 512)
	n, err := windows.GetShortPathName(in, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) >= len(buf) {
		return "", false
	}
	return windows.UTF16ToString(buf[:n]), true
}

func TestWindowsShortNameBypassBlocked(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	protDir := filepath.Join(ws, "agent-config-secret")
	testutil.NoError(t, os.MkdirAll(protDir, 0755))
	deniedFile := filepath.Join(ws, "credentials.json")
	testutil.NoError(t, os.WriteFile(deniedFile, []byte(`{"secret":1}`), 0600))
	protFile := filepath.Join(protDir, "agent.json")
	testutil.NoError(t, os.WriteFile(protFile, []byte(`{"protected":true}`), 0600))

	p := newWinPolicy(t, Config{
		Workspace: ws,
		DenyNames: []string{"credentials.json"},
		DenyPaths: []string{protDir},
	})

	testedAny := false
	if shortDenied, ok := shortPathName(t, deniedFile); ok {
		shortBase := filepath.Base(shortDenied)
		if !strings.EqualFold(shortBase, "credentials.json") {
			testedAny = true
			rp, err := p.Resolve(shortBase)
			if err == nil {
				if f, _, _, openErr := p.OpenRead(rp); openErr == nil {
					f.Close()
					t.Fatalf("OpenRead allowed 8.3 short name %q bypassing denied_names", shortBase)
				}
			}
		}
	}
	if shortProtDir, ok := shortPathName(t, protDir); ok {
		shortDirBase := filepath.Base(shortProtDir)
		if !strings.EqualFold(shortDirBase, "agent-config-secret") {
			testedAny = true
			rp, err := p.Resolve(filepath.Join(shortDirBase, "agent.json"))
			if err == nil {
				if f, _, _, openErr := p.OpenRead(rp); openErr == nil {
					f.Close()
					t.Fatalf("OpenRead allowed 8.3 short directory name %q bypassing directory protected_paths", shortDirBase)
				}
				if parent, _, parentErr := p.Parent(rp); parentErr == nil {
					parent.Close()
					t.Fatalf("Parent allowed 8.3 short directory name %q bypassing directory protected_paths", shortDirBase)
				}
			}
		}
	}
	if !testedAny {
		t.Skip("8.3 short names are disabled on this test volume")
	}
}
