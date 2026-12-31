//go:build linux

package search

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestRGDrainsStdoutAfterProcessExit(t *testing.T) {
	workspace := t.TempDir()
	want := strings.Repeat("needle\n", 96)
	testWrite(t, filepath.Join(workspace, "sample.txt"), want)
	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineRG})
	if _, err := trustedRG(t.Context(), e.env, e.permitsRGExecutable); err != nil {
		t.Skipf("rg unavailable: %v", err)
	}
	root, err := e.openRoot(".")
	testutil.NoError(t, err)
	defer root.close()

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var got []byte
	args := append(e.rgArguments(root.path, false), "--no-heading", "--no-filename", "--", "needle")
	err = e.runRG(ctx, root, args, func(reader *bufio.Reader) (bool, error) {
		// This short output fits in the kernel pipe, letting rg finish while
		// parsing is delayed beyond the former one-second exec WaitDelay.
		timer := time.NewTimer(1500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timer.C:
		}
		var err error
		got, err = io.ReadAll(reader)
		return false, err
	})
	if err != nil || string(got) != want {
		t.Fatalf("received %d of %d output bytes; search error = %v", len(got), len(want), err)
	}
}

type rgTestFileInfo struct {
	mode os.FileMode
	uid  uint32
}

func (i rgTestFileInfo) Name() string       { return "rg" }
func (i rgTestFileInfo) Size() int64        { return 0 }
func (i rgTestFileInfo) Mode() os.FileMode  { return i.mode }
func (i rgTestFileInfo) ModTime() time.Time { return time.Time{} }
func (i rgTestFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i rgTestFileInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid} }

func TestTrustedRGPathChecksOwnerAndWritePermissions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		info       rgTestFileInfo
		allowedUID uint32
		want       bool
	}{
		{"root owned executable", rgTestFileInfo{mode: 0755}, 0, true},
		{"non-root owner on Linux", rgTestFileInfo{mode: 0755, uid: 1000}, 0, false},
		{"current owner on Android", rgTestFileInfo{mode: 0755, uid: 1000}, 1000, true},
		{"different owner on Android", rgTestFileInfo{mode: 0755, uid: 1001}, 1000, false},
		{"group writable", rgTestFileInfo{mode: 0775}, 0, false},
		{"world writable", rgTestFileInfo{mode: 0757, uid: 1000}, 1000, false},
		{"root owned symlink", rgTestFileInfo{mode: os.ModeSymlink | 0777}, 0, true},
		{"non-root symlink on Linux", rgTestFileInfo{mode: os.ModeSymlink | 0777, uid: 1000}, 0, false},
		{"current owner symlink on Android", rgTestFileInfo{mode: os.ModeSymlink | 0777, uid: 1000}, 1000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := trustedRGInfo(tc.info, tc.allowedUID); got != tc.want {
				t.Fatalf("trustedRGInfo(%+v, %d) = %v, want %v", tc.info, tc.allowedUID, got, tc.want)
			}
		})
	}
}

func TestRGCandidatePriority(t *testing.T) {
	environment := []string{"PREFIX=relative", "PATH=/path-bin:relative", "PREFIX=/termux/usr"}
	system := []string{"/system/bin/rg"}
	for _, tc := range []struct {
		name    string
		android bool
		want    []string
	}{
		{"linux", false, []string{"/system/bin/rg", "/path-bin/rg"}},
		{"android", true, []string{"/termux/usr/bin/rg", "/system/bin/rg", "/path-bin/rg"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rgCandidatePaths(environment, system, tc.android); !slices.Equal(got, tc.want) {
				t.Fatalf("candidate order = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTrustedRGPathFallbackAppliesTrustChecks(t *testing.T) {
	dir := t.TempDir()
	candidate := filepath.Join(dir, "rg")
	testutil.NoError(t, os.WriteFile(candidate, []byte("fixture"), 0755))
	testutil.NoError(t, os.Chmod(dir, 0777))
	if got, err := trustedRGFromLocations(t.Context(), []string{"PATH=" + dir}, nil, nil, false); err == nil {
		t.Fatalf("accepted rg under a writable directory: %q", got)
	}
	// Exercise the same PATH branch with a genuine trusted system executable.
	resolved, _, err := checkedRGExecutable(t.Context(), "/usr/bin/rg", false)
	if err != nil {
		t.Skip("trusted system rg is unavailable")
	}
	env := []string{"PATH=" + filepath.Dir(resolved)}
	got, err := trustedRGFromLocations(t.Context(), env, nil, nil, false)
	testutil.Requiref(t, err == nil && got == resolved, "trusted PATH candidate = %q, %v; want %q", got, err, resolved)
	if got, err := trustedRGFromLocations(t.Context(), env, nil, func(path string) bool {
		return path != resolved
	}, false); err == nil {
		t.Fatalf("accepted rg rejected by the canonical path policy: %q", got)
	}
}

func TestRGCommandUsesOpenedRoot(t *testing.T) {
	executable, err := os.Executable()
	testutil.NoError(t, err)
	for _, kind := range []string{"directory", "file"} {
		t.Run(kind, func(t *testing.T) {
			workspace := filepath.Join(t.TempDir(), "workspace")
			name := filepath.Join(workspace, "sample.txt")
			testWrite(t, name, "opened root")
			dir, err := hostfs.OpenDirNoFollow(workspace)
			testutil.NoError(t, err)
			defer dir.Close()

			root := searchRoot{dir: dir}
			replaced := workspace
			if kind == "file" {
				file, _, _, err := dir.OpenFileReadNoFollow("sample.txt")
				testutil.NoError(t, err)
				defer file.Close()
				root = searchRoot{file: file}
				replaced = name
			}
			testutil.NoError(t, os.Rename(replaced, replaced+".moved"))
			testWrite(t, name, "replacement by name")

			var output bytes.Buffer
			args := []string{"-test.run=^TestRGReadOpenedRootProcess$"}
			err = runRGCommand(t.Context(), executable, root, args, func(cmd *exec.Cmd) error {
				cmd.Env = []string{"REMOTE_MCP_TEST_RG_FD=1", "GORACE=atexit_sleep_ms=0"}
				cmd.Stdout = &output
				return procgroup.Run(t.Context(), cmd, procgroup.Options{})
			})
			if err != nil || output.String() != "opened root" {
				t.Fatalf("checked %s returned %q, %v", kind, output.String(), err)
			}
		})
	}
}

func TestRGReadOpenedRootProcess(t *testing.T) {
	if os.Getenv("REMOTE_MCP_TEST_RG_FD") != "1" {
		return
	}
	target := os.Args[len(os.Args)-1]
	if target == "." {
		target = filepath.Join(target, "sample.txt")
	}
	data, err := os.ReadFile(target)
	testutil.NoError(t, err)
	fmt.Print(string(data))
	os.Exit(0)
}

func TestSearchPreviewRejectsReplacedLinks(t *testing.T) {
	workspace, outside := t.TempDir(), t.TempDir()
	path, secret := filepath.Join(workspace, "visible.txt"), filepath.Join(outside, "secret")
	testWrite(t, path, "safe\nsecond\n")
	testWrite(t, secret, "private secret\n")
	e := testExecutor(t, testConfig{Workspace: workspace, ProtectedPaths: []string{secret}})
	state := &searchReader{}
	defer state.close()
	if match, _, err := e.searchPreview(context.Background(), state, "visible.txt", 1, 0); err != nil || match.Text != "safe" {
		t.Fatalf("safe preview = %+v, %v", match, err)
	}
	for _, link := range []func(string, string) error{os.Symlink, os.Link} {
		testutil.NoError(t, os.Remove(path))
		testutil.NoError(t, link(secret, path))
		if match, _, err := e.searchPreview(context.Background(), state, "visible.txt", 1, 0); err == nil {
			t.Fatalf("replaced link returned %+v", match)
		}
	}
}

func TestSearchPreviewRechecksRetargetedProtectedPath(t *testing.T) {
	for _, tc := range []struct {
		name            string
		initiallyExists bool
	}{
		{"new protected path", false},
		{"retargeted protected path", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			workspace := filepath.Join(base, "workspace")
			victim := filepath.Join(workspace, "visible.txt")
			initial := filepath.Join(base, "initial.txt")
			protected := filepath.Join(base, "protected")
			testWrite(t, victim, "first\nsecond\n")
			if tc.initiallyExists {
				testWrite(t, initial, "initial\n")
				testutil.NoError(t, os.Symlink(initial, protected))
			}
			e := testExecutor(t, testConfig{Workspace: workspace, ProtectedPaths: []string{protected}})
			state := &searchReader{}
			defer state.close()
			if match, _, err := e.searchPreview(context.Background(), state, "visible.txt", 1, 1); err != nil || match.Text != "first" {
				t.Fatalf("initial preview = %+v, %v", match, err)
			}
			if tc.initiallyExists {
				testutil.NoError(t, os.Remove(protected))
			}
			testutil.NoError(t, os.Symlink(victim, protected))
			current, err := hostfs.CaptureVersion(state.file)
			testutil.NoError(t, err)
			testutil.Require(t, state.ver.Equal(current), "protected path changed the opened file version")
			testutil.Require(t, checkSearchFileCurrent(e, state.path, state.file) != nil, "retargeted path did not protect the opened file")
			if match, _, err := e.searchPreview(context.Background(), state, "visible.txt", 2, 1); err == nil {
				t.Fatalf("protected file returned %+v", match)
			}
		})
	}
}

func TestSearchAutoFallbackWhenRGIncompatibleShim(t *testing.T) {
	workspace, shimDir := t.TempDir(), t.TempDir()
	testWrite(t, filepath.Join(workspace, "a.txt"), "alpha\nbeta needle\n")

	// Fake older rg shim: responds to --version with ripgrep 11.0.0,
	// but exits with code 2 when --max-columns-preview is passed.
	shim := filepath.Join(shimDir, "rg")
	script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo 'ripgrep 11.0.0'\n  exit 0\nfi\necho 'error: Found argument --max-columns-preview which was not expected' >&2\nexit 2\n"
	testutil.NoError(t, os.WriteFile(shim, []byte(script), 0755))

	e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: SearchEngineAuto})
	withMockLocateRG(e, func([]string) (string, error) {
		return shim, nil
	})

	content, err := e.Content(context.Background(), ".", "needle", "", 0, 100, maxOutputBytes, false)
	testutil.Requiref(t, err == nil, "searchContent with incompatible rg shim failed: %v", err)
	if content.Engine != SearchEngineNative || content.FallbackReason != "rg_probe_failed" ||
		len(content.Matches) != 1 || content.Matches[0].Path != filepath.Join(workspace, "a.txt") || content.Matches[0].Line != 2 {
		t.Fatalf("unexpected fallback result: %+v", content)
	}
}

func TestSearchRejectsInvalidRegex(t *testing.T) {
	workspace := t.TempDir()
	testWrite(t, filepath.Join(workspace, "a.txt"), "hello world\n")

	for _, engine := range []string{SearchEngineAuto, SearchEngineRG, SearchEngineNative} {
		t.Run(engine, func(t *testing.T) {
			e := testExecutor(t, testConfig{Workspace: workspace, SearchEngine: engine})
			if _, err := e.Content(context.Background(), ".", "[unclosed", "", 0, 100, maxOutputBytes, false); err == nil {
				t.Fatalf("engine %s accepted invalid regex", engine)
			}
		})
	}
}

func TestSearchNativeRechecksRetargetedProtectedPath(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	victim := filepath.Join(workspace, "visible.txt")
	protected := filepath.Join(base, "protected")
	testWrite(t, victim, "needle\n")

	e := testExecutor(t, testConfig{Workspace: workspace, ProtectedPaths: []string{protected}, SearchEngine: SearchEngineNative})
	// Open the file before protected symlink exists (simulating snapshot taken before retarget).
	root, err := e.openRoot("visible.txt")
	testutil.NoError(t, err)
	defer root.file.Close()

	// Now retarget protected symlink to point at victim while handle is already open.
	testutil.NoError(t, os.Symlink(victim, protected))
	req := searchRequest{
		Root:         root,
		Pattern:      "needle",
		MaxResults:   10,
		OutputBudget: maxOutputBytes,
	}
	res, err := (nativeBackend{e: e}).SearchContent(context.Background(), req)
	testutil.Requiref(t, err == nil, "SearchContent returned error: %v", err)
	testutil.Requiref(t, len(res.Matches) == 0 && res.Skipped != 0, "retargeted protected file leaked or was not skipped: %+v", res)
}

func BenchmarkSearchPreviewDeepLine(b *testing.B) {
	workspace := b.TempDir()
	const lines = 5000000
	if err := os.WriteFile(filepath.Join(workspace, "large.txt"), []byte(strings.Repeat("x\n", lines)+"needle\n"), 0600); err != nil {
		b.Fatal(err)
	}
	e := testExecutor(b, testConfig{Workspace: workspace})
	b.ResetTimer()
	for b.Loop() {
		state := &searchReader{}
		match, _, err := e.searchPreview(context.Background(), state, "large.txt", lines+1, 0)
		state.close()
		if err != nil || match.Text != "needle" {
			b.Fatalf("preview = %+v, %v", match, err)
		}
	}
}
