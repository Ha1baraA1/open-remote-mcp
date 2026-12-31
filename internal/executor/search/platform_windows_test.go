//go:build windows

package search

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func TestWindowsTrustedRGRejectsWritablePATHCandidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rg.exe")
	testutil.NoError(t, os.WriteFile(path, []byte("fixture"), 0600))
	setRGFixtureACL(t, path, "(A;;GW;;;WD)")

	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	f, err := os.Open(path)
	testutil.NoError(t, err)
	defer f.Close()
	if err := winsec.VerifyHandleSecurity(windows.Handle(f.Fd()), user, winsec.SecExecutable, false, "test rg"); err == nil {
		t.Fatal("fixture did not expose the untrusted write ACL")
	}
	if got, err := trustedRG(t.Context(), []string{"PATH=" + dir}, func(string) bool { return true }); err == nil {
		t.Fatalf("accepted a writable PATH candidate: %q", got)
	}
}

func setRGFixtureACL(t *testing.T, path, extraACE string) {
	t.Helper()
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.String() + ")" + extraACE)
	testutil.NoError(t, err)
	acl, _, err := sd.DACL()
	testutil.NoError(t, err)
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	testutil.NoError(t, err)
	h, err := windows.CreateFile(name, windows.WRITE_DAC, winsec.ShareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	defer windows.CloseHandle(h)
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	runtime.KeepAlive(sd)
	testutil.NoError(t, err)
}

func TestWindowsRGPathRejectsLongAndCancelledSearches(t *testing.T) {
	longPath := "C:\\" + strings.Repeat("long\\", 65)
	meta := hostfs.FileMeta{IsDir: true}
	_, err := pinRGPath(t.Context(), longPath, nil, meta)
	var pathErr *rgPathError
	testutil.Requiref(t, errors.As(err, &pathErr) && strings.Contains(err.Error(), "path limit"), "long path error = %v", err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := pinRGPath(ctx, "C:\\somewhere", nil, meta); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled path pin = %v", err)
	}
}

func TestWindowsRGPathPinsAndRechecksDirectory(t *testing.T) {
	root := t.TempDir()
	// Authenticated Users can modify every child of this workspace parent.
	setRGFixtureACL(t, root, "(A;OICI;0x1301bf;;;AU)")
	path := filepath.Join(root, "search-root")
	testutil.NoError(t, os.Mkdir(path, 0700))
	checked, err := hostfs.OpenDirResolved(path)
	testutil.NoError(t, err)
	defer checked.Close()
	path = checked.Path()
	testutil.Require(t, checked.VerifySecurity(hostfs.SecExecutable, "workspace") != nil, "workspace did not inherit the writable ACL")
	meta, err := checked.Stat()
	testutil.NoError(t, err)
	release, err := pinRGPath(t.Context(), path, nil, meta)
	testutil.Requiref(t, err == nil, "pin directory: %v", err)
	defer release()
	moved := filepath.Join(filepath.Dir(path), "moved")
	testutil.Require(t, os.Rename(path, moved) != nil, "pinned directory could be renamed")
	release()
	if err := os.Rename(path, moved); err != nil {
		t.Fatalf("rename after releasing pins: %v", err)
	}
	testutil.NoError(t, os.Mkdir(path, 0700))
	releaseReplacement, err := pinRGPath(t.Context(), path, nil, meta)
	if err == nil {
		releaseReplacement()
		t.Fatal("accepted a replacement for the checked directory")
	}
	testutil.Requiref(t, errors.As(err, new(*rgPathError)), "replacement returned unexpected error: %v", err)
	if err := os.Rename(path, filepath.Join(filepath.Dir(path), "replacement")); err != nil {
		t.Fatalf("failed pin left a directory locked: %v", err)
	}
}

func TestWindowsSearchLiveHardLinkCheck(t *testing.T) {
	root := t.TempDir()
	const name = "report.txt"
	filePath := filepath.Join(root, name)
	testutil.NoError(t, os.WriteFile(filePath, []byte("search content\n"), 0600))
	p, err := fspolicy.New(fspolicy.Config{Workspace: root})
	testutil.NoError(t, err)
	defer p.Close()
	e := &Engine{policy: p}
	path, f, _, err := e.openFile(name)
	testutil.NoError(t, err)
	defer f.Close()
	if err := os.Link(filePath, filepath.Join(root, "new-link.txt")); err != nil {
		t.Fatalf("create hard link: %v", err)
	}
	if err := checkSearchFileCurrent(e, path, f); !errors.Is(err, hostfs.ErrHardLink) {
		t.Fatalf("live check of hard link created after opening = %v", err)
	}
}

func TestWindowsSearchLiveCanonicalPathCheck(t *testing.T) {
	root := t.TempDir()
	const name = "before.txt"
	filePath := filepath.Join(root, name)
	testutil.NoError(t, os.WriteFile(filePath, []byte("content"), 0600))
	p, err := fspolicy.New(fspolicy.Config{Workspace: root})
	testutil.NoError(t, err)
	defer p.Close()
	e := &Engine{policy: p}
	path, f, _, err := e.openFile(name)
	testutil.NoError(t, err)
	defer f.Close()
	if err := os.Rename(filePath, filepath.Join(root, "after.txt")); err != nil {
		t.Fatalf("rename opened file: %v", err)
	}
	testutil.Require(t, checkSearchFileCurrent(e, path, f) != nil, "live check accepted a file moved after opening")
}

func TestWindowsSearchConfigPathScopes(t *testing.T) {
	for _, tc := range []struct {
		base, name, rel string
		ok              bool
	}{
		{`C:\Project\Scope`, `c:\PROJECT\SCOPE`, ".", true},
		{`C:\Project\Scope`, `c:\PROJECT\SCOPE\dir\file.txt`, `dir\file.txt`, true},
		{`C:\`, `c:\Project\file.txt`, `Project\file.txt`, true},
		{`C:\Project\Scope`, `C:\Project\ScopeExtra\file.txt`, `..\ScopeExtra\file.txt`, false},
		{`C:\Project\Scope`, `D:\Project\Scope\file.txt`, "", false},
		{`\\server\share\Scope`, `\\SERVER\SHARE\scope\file.txt`, "file.txt", true},
		{`C:\Project\K`, `c:\project\K\file.txt`, "file.txt", true},
		{`C:\Project\K`, `c:\project\K`, ".", true},
		{`C:\Project\K`, `c:\project\K`, ".", true},
		{`C:\Project\K`, `c:\project\K\file.txt`, "file.txt", true},
		{`C:\Project\K`, `c:\project\KExtra\file.txt`, `..\KExtra\file.txt`, false},
		{`C:\Project\Scope`, `C:\Project\Scope\CON`, "CON", false},
	} {
		gotRel, gotOK := searchPathRelative(tc.base, tc.name)
		if gotRel != tc.rel || gotOK != tc.ok {
			t.Errorf("searchPathRelative(%q, %q) = %q, %v; want %q, %v", tc.base, tc.name, gotRel, gotOK, tc.rel, tc.ok)
		}
	}

	settings := &searchSettings{ignoreRules: []config.SearchIgnoreRule{
		{Path: `C:\Project\Scope\Deep`, Mode: config.SearchIgnoreRespect},
		{Path: `C:\Project\Scope`, Mode: config.SearchIgnoreSkip},
	}}
	for _, tc := range []struct {
		name       string
		overlaps   bool
		respects   bool
		descendant bool
	}{
		{`c:\PROJECT`, true, true, true},
		{`c:\PROJECT\SCOPE`, true, false, true},
		{`c:\PROJECT\SCOPE\DEEP`, true, true, false},
		{`c:\PROJECT\SCOPEEXTRA`, false, true, false},
		{`D:\PROJECT`, false, true, false},
	} {
		if got := settings.forSearch(tc.name) != nil; got != tc.overlaps {
			t.Errorf("forSearch(%q) overlaps = %v, want %v", tc.name, got, tc.overlaps)
		}
		if got := settings.respectsIgnore(tc.name); got != tc.respects {
			t.Errorf("respectsIgnore(%q) = %v, want %v", tc.name, got, tc.respects)
		}
		if got := settings.hasIgnoreModeDescendant(tc.name, config.SearchIgnoreRespect); got != tc.descendant {
			t.Errorf("hasIgnoreModeDescendant(%q) = %v, want %v", tc.name, got, tc.descendant)
		}
	}
}

func TestWindowsSearchConfigRejectsCaseVariantDuplicate(t *testing.T) {
	e := testExecutor(t, testConfig{Workspace: t.TempDir()})
	_, err := e.prepareSearchSettings(config.SearchConfig{IgnoreRules: []config.SearchIgnoreRule{
		{Path: "Scope", Mode: config.SearchIgnoreSkip},
		{Path: "scope", Mode: config.SearchIgnoreRespect},
	}}, false)
	testutil.Requiref(t, err != nil && strings.Contains(err.Error(), "must resolve to distinct paths"), "case-variant duplicate configuration error = %v", err)
}

func TestWindowsSearchConfigMostSpecificUnicodeScope(t *testing.T) {
	workspace := t.TempDir()
	e := testExecutor(t, testConfig{Workspace: workspace})
	settings, err := e.prepareSearchSettings(config.SearchConfig{IgnoreRules: []config.SearchIgnoreRule{
		{Path: "ſſſſ", Mode: config.SearchIgnoreRespect},
		{Path: `ssss\x`, Mode: config.SearchIgnoreSkip},
	}}, false)
	testutil.NoError(t, err)
	if len(filepath.Join(workspace, "ſſſſ")) <= len(filepath.Join(workspace, "ssss", "x")) {
		t.Fatal("test requires the parent path to occupy more bytes than the child")
	}
	if settings.respectsIgnore(filepath.Join(workspace, "SSSS", "x", "file.txt")) {
		t.Error("most specific case-folded scope should select skip mode")
	}
}
