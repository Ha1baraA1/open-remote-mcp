//go:build darwin

package search

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type darwinRGTestInfo struct {
	mode fs.FileMode
	uid  uint32
	gid  uint32
}

func (i darwinRGTestInfo) Name() string       { return "rg" }
func (i darwinRGTestInfo) Size() int64        { return 0 }
func (i darwinRGTestInfo) Mode() fs.FileMode  { return i.mode }
func (i darwinRGTestInfo) ModTime() time.Time { return time.Time{} }
func (i darwinRGTestInfo) IsDir() bool        { return i.mode.IsDir() }
func (i darwinRGTestInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid, Gid: i.gid} }

func TestDarwinTrustedRGInfoAllowsAdminHomebrewAndRejectsUnprivilegedWrite(t *testing.T) {
	const uid = 501
	for _, tc := range []struct {
		name string
		info os.FileInfo
		want bool
	}{
		{"homebrew admin 0775 dir", darwinRGTestInfo{mode: fs.ModeDir | 0o775, uid: uid, gid: 80}, true},
		{"root wheel 0775 dir", darwinRGTestInfo{mode: fs.ModeDir | 0o775, uid: 0, gid: 0}, true},
		{"staff 0775 dir rejected", darwinRGTestInfo{mode: fs.ModeDir | 0o775, uid: uid, gid: 20}, false},
		{"world writable admin 0777 rejected", darwinRGTestInfo{mode: fs.ModeDir | 0o777, uid: uid, gid: 80}, false},
		{"foreign owner rejected", darwinRGTestInfo{mode: fs.ModeDir | 0o755, uid: 502, gid: 80}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedRGInfo(tc.info, uid); got != tc.want {
				t.Fatalf("trustedRGInfo(%+v, %d) = %v, want %v", tc.info, uid, got, tc.want)
			}
		})
	}
}

func TestDarwinNativeAndRGCaseInsensitiveParityAndSymlinkEscape(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)
	ws := filepath.Join(base, "ws")
	outside := filepath.Join(base, "outside")
	testutil.NoError(t, os.MkdirAll(filepath.Join(ws, "sub"), 0o700))
	testutil.NoError(t, os.MkdirAll(outside, 0o700))

	testWrite(t, filepath.Join(ws, ".gitignore"), "ignored/\n")
	testWrite(t, filepath.Join(ws, "ignored", "skip.go"), "darwin_needle\n")
	testWrite(t, filepath.Join(ws, "sub", "Readme.MD"), "darwin_needle line\n")
	testWrite(t, filepath.Join(outside, "escape.md"), "darwin_needle outside\n")
	testutil.NoError(t, os.Symlink(outside, filepath.Join(ws, "linked-dir")))
	testutil.NoError(t, os.Symlink(filepath.Join(outside, "escape.md"), filepath.Join(ws, "linked.md")))

	engines := []string{SearchEngineNative}
	probeExec := testExecutor(t, testConfig{Workspace: ws, SearchEngine: SearchEngineNative})
	if _, err := trustedRG(t.Context(), probeExec.env, probeExec.permitsRGExecutable); err == nil {
		engines = append(engines, SearchEngineRG)
	} else {
		t.Logf("trusted rg unavailable on this host (%v); running native engine parity assertions", err)
	}

	wantReadme := filepath.Join(ws, "sub", "Readme.MD")
	var baselineFiles []string
	for i, eng := range engines {
		e := testExecutor(t, testConfig{Workspace: ws, SearchEngine: eng})
		filesRes, err := e.Files(t.Context(), ".", "*.md", "", 100, maxOutputBytes, false)
		testutil.NoError(t, err)
		got := slices.Clone(filesRes.Matches)
		slices.Sort(got)
		if i == 0 {
			baselineFiles = got
			if !slices.Equal(got, []string{wantReadme}) {
				t.Fatalf("native case-insensitive files = %v, want [%s]", got, wantReadme)
			}
		} else if !slices.Equal(got, baselineFiles) {
			t.Fatalf("rg vs native files mismatch: rg=%v native=%v", got, baselineFiles)
		}

		contentRes, err := e.Content(t.Context(), "sub", "darwin_needle", "*.md", 0, 100, maxOutputBytes, false)
		testutil.NoError(t, err)
		if len(contentRes.Matches) != 1 || contentRes.Matches[0].Path != wantReadme {
			t.Fatalf("engine %s scoped content matches = %+v, want [%s]", eng, contentRes.Matches, wantReadme)
		}
	}
}
