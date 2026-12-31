//go:build windows

package executor

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	searchengine "github.com/Ha1baraA1/open-remote-mcp/internal/executor/search"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func execCall(t *testing.T, e *Executor, tool string, args map[string]any) device.Result {
	t.Helper()
	return callFileTool(t, t.Context(), e, tool, args)
}

func makeMoveDirLink(t *testing.T, target, name string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", name, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v (%s)", err, out)
	}
}

func TestWindowsWriteFileRejectsModeBeforeCreatingParents(t *testing.T) {
	dir := t.TempDir()
	e := testExecutor(t, Config{Workspace: dir})
	res := execCall(t, e, "write_file", map[string]any{"path": `missing\file`, "content": "data", "mode": "0600", "if_absent": true})
	if !res.IsError || !strings.Contains(res.Value.(map[string]string)["error"], "mode is unsupported on Windows") {
		t.Fatalf("write_file with mode = %+v", res.Value)
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("write_file created a parent: %v", err)
	}
}

func TestWindowsFileReplacementPreservesDACL(t *testing.T) {
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	for _, protected := range []bool{true, false} {
		t.Run(fmt.Sprintf("protected=%t", protected), func(t *testing.T) {
			workspace := t.TempDir()
			const name = "document.txt"
			path := filepath.Join(workspace, name)
			testWrite(t, path, "before\n")
			setReplacementTestDACL(t, path, user, protected)
			before, beforeProtected := replacementTestDACL(t, path)
			testutil.Requiref(t, beforeProtected == protected, "fixture DACL protection = %t, want %t", beforeProtected, protected)
			e := testExecutor(t, Config{Workspace: workspace})
			for _, tc := range []struct {
				tool string
				args map[string]any
				want string
			}{
				{"write_file", map[string]any{"path": name, "content": "written\n"}, "written\n"},
				{"edit_file", map[string]any{"path": name, "old_text": "written", "new_text": "edited"}, "edited\n"},
			} {
				tc.args["if_revision"] = readFileRevision(t, e, name)
				res := execCall(t, e, tc.tool, tc.args)
				if res.IsError {
					t.Fatalf("%s: %+v", tc.tool, res.Value)
				}
				if got, err := os.ReadFile(path); err != nil || string(got) != tc.want {
					t.Fatalf("after %s, content = %q, %v", tc.tool, got, err)
				}
				if got, gotProtected := replacementTestDACL(t, path); got != before || gotProtected != protected {
					t.Fatalf("after %s, DACL = %q (protected=%t), want %q (protected=%t)", tc.tool, got, gotProtected, before, protected)
				}
			}
		})
	}
}

func openReplacementTestFile(t *testing.T, path string, access uint32) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	testutil.NoError(t, err)
	h, err := windows.CreateFile(name, access, winsec.ShareAll, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	return h
}

func setReplacementTestDACL(t *testing.T, path string, user *windows.SID, protected bool) {
	t.Helper()
	h := openReplacementTestFile(t, path, windows.WRITE_DAC)
	defer windows.CloseHandle(h)
	// Use an explicit ACE absent from the parent's default permissions.
	sd, err := windows.SecurityDescriptorFromString("D:(D;;0x20;;;WD)(A;;FA;;;" + user.String() + ")")
	testutil.NoError(t, err)
	dacl, _, err := sd.DACL()
	testutil.NoError(t, err)
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if protected {
		flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil)
	runtime.KeepAlive(sd)
	testutil.NoError(t, err)
}

func replacementTestDACL(t *testing.T, path string) (string, bool) {
	t.Helper()
	h := openReplacementTestFile(t, path, windows.READ_CONTROL)
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	testutil.NoError(t, err)
	control, _, err := sd.Control()
	testutil.NoError(t, err)
	_, entries, ok := strings.Cut(sd.String(), "(")
	testutil.Require(t, ok, "fixture has no DACL entries")
	return entries, control&windows.SE_DACL_PROTECTED != 0
}

func TestWindowsFileToolsEndToEnd(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "ws")
	outside := filepath.Join(base, "outside")
	testutil.NoError(t, os.MkdirAll(ws, 0755))
	testutil.NoError(t, os.MkdirAll(outside, 0755))
	cfgFile := filepath.Join(base, "agent.json")
	testutil.NoError(t, os.WriteFile(cfgFile, []byte(`{"secret":true}`), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(outside, "escape.txt"), []byte("needle-outside\n"), 0600))
	// Create a junction inside workspace pointing outside.
	makeMoveDirLink(t, outside, filepath.Join(ws, "junc"))
	// Create a denied file with uppercase name.
	testutil.NoError(t, os.WriteFile(filepath.Join(ws, ".ENV"), []byte("needle-denied\n"), 0600))

	e, err := New(Config{
		Workspace:              ws,
		DenyNames:              []string{".env"},
		RequiredProtectedPaths: []string{cfgFile},
		Environment:            os.Environ(),
	}, nil)
	testutil.NoError(t, err)
	defer e.Close()

	realWS, err := filepath.EvalSymlinks(ws)
	testutil.NoError(t, err)
	realWS = filepath.Clean(realWS)
	if len(realWS) >= 2 && realWS[1] == ':' && realWS[0] >= 'a' && realWS[0] <= 'z' {
		realWS = string(realWS[0]-'a'+'A') + realWS[1:]
	}
	helloAbs := filepath.Join(realWS, "nested", "hello.txt")
	movedAbs := filepath.Join(realWS, "nested", "moved.txt")
	sampleAbs := filepath.Join(realWS, "sample.png")

	// 1. write_file with nested parent creation
	res := execCall(t, e, "write_file", map[string]any{
		"path":      `nested\hello.txt`,
		"if_absent": true,
		"content":   "line1\nneedle-inside\nline3\n",
	})
	if res.IsError {
		t.Fatalf("write_file failed: %+v", res.Value)
	}
	if got := res.Value.(map[string]any)["path"]; got != helloAbs {
		t.Fatalf("write_file path = %q, want canonical %q", got, helloAbs)
	}

	// 2. read_file with line range and beyond-EOF empty tail page
	res = execCall(t, e, "read_file", map[string]any{
		"path":       `nested\hello.txt`,
		"start_line": 2,
		"end_line":   2,
	})
	if res.IsError {
		t.Fatalf("read_file failed: %+v", res.Value)
	}
	if m := res.Value.(map[string]any); m["content"] != "needle-inside\n" || m["path"] != helloAbs {
		t.Fatalf("read_file = %+v, want path %q and needle-inside", m, helloAbs)
	}
	res = execCall(t, e, "read_file", map[string]any{
		"path":       `nested\hello.txt`,
		"start_line": 99,
	})
	if res.IsError {
		t.Fatalf("beyond-EOF read_file failed: %+v", res.Value)
	}
	if m := res.Value.(map[string]any); m["path"] != helloAbs || m["content"] != "" || m["end_line"] != 0 || m["total_lines"] != 3 || m["truncated"] != false {
		t.Fatalf("beyond-EOF read_file = %+v", m)
	}

	// 3. edit_file (canonical absolute path + workspace-relative unified diff header)
	res = execCall(t, e, "edit_file", map[string]any{
		"path":        `nested\hello.txt`,
		"if_revision": requireCommittedRevision(t, res),
		"old_text":    "line3",
		"new_text":    "line3-edited",
	})
	if res.IsError {
		t.Fatalf("edit_file failed: %+v", res.Value)
	}
	editMap := res.Value.(map[string]any)
	if editMap["path"] != helloAbs {
		t.Fatalf("edit_file path = %q, want canonical %q", editMap["path"], helloAbs)
	}
	if diff := editMap["diff"].(string); !strings.HasPrefix(diff, "--- a/nested/hello.txt\n+++ b/nested/hello.txt\n") || !strings.Contains(diff, "+line3-edited") {
		t.Fatalf("unexpected diff: %s", diff)
	}

	// 4. get_file_info
	res = execCall(t, e, "get_file_info", map[string]any{"path": `nested\hello.txt`})
	if res.IsError {
		t.Fatalf("get_file_info failed: %+v", res.Value)
	}
	if m := res.Value.(map[string]any); m["type"] != "file" || m["path"] != helloAbs {
		t.Fatalf("get_file_info = %+v, want path %q", m, helloAbs)
	}

	// 5. list_directory skips junction and .ENV and reports canonical absolute paths
	res = execCall(t, e, "list_directory", map[string]any{"path": ".", "depth": 2})
	if res.IsError {
		t.Fatalf("list_directory failed: %+v", res.Value)
	}
	listMap := res.Value.(map[string]any)
	if listMap["path"] != realWS {
		t.Fatalf("list_directory root path = %q, want canonical %q", listMap["path"], realWS)
	}
	entries := listMap["entries"].([]map[string]any)
	for _, entry := range entries {
		rawPath := entry["path"].(string)
		if !filepath.IsAbs(rawPath) || !strings.HasPrefix(strings.ToLower(rawPath), strings.ToLower(realWS+`\`)) {
			t.Fatalf("list_directory entry path = %q, want canonical child of %q", rawPath, realWS)
		}
		p := strings.ToLower(rawPath)
		testutil.Requiref(t, !strings.Contains(p, "junc") && !strings.Contains(p, ".env"), "list_directory exposed forbidden entry: %+v", entry)
	}

	// 6. move_file (success + no-replace rejection)
	res = execCall(t, e, "move_file", map[string]any{
		"source":      `nested\hello.txt`,
		"destination": `nested\moved.txt`,
	})
	if res.IsError {
		t.Fatalf("move_file failed: %+v", res.Value)
	}
	if m := res.Value.(map[string]any); m["source"] != helloAbs || m["destination"] != movedAbs {
		t.Fatalf("move_file = %+v, want source %q destination %q", m, helloAbs, movedAbs)
	}
	// Create another file and ensure move_file refuses to overwrite it.
	if r := execCall(t, e, "write_file", map[string]any{"path": `nested\target.txt`, "content": "keep", "if_absent": true}); r.IsError {
		t.Fatalf("write target failed: %+v", r.Value)
	}
	if r := execCall(t, e, "move_file", map[string]any{"source": `nested\moved.txt`, "destination": `nested\target.txt`}); !r.IsError {
		t.Fatalf("move_file overwrote existing destination: %+v", r.Value)
	}

	// 7. read_image
	img := image.NewRGBA(image.Rect(0, 0, 120, 80))
	for y := 0; y < 80; y++ {
		for x := 0; x < 120; x++ {
			img.Set(x, y, color.RGBA{R: 10, G: 120, B: 200, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	testutil.NoError(t, png.Encode(&pngBuf, img))
	testutil.NoError(t, os.WriteFile(filepath.Join(ws, "sample.png"), pngBuf.Bytes(), 0600))
	res = execCall(t, e, "read_image", map[string]any{"path": "sample.png", "max_dimension": 64})
	testutil.Requiref(t, !res.IsError && res.Image != nil && len(res.Image.Data) != 0, "read_image failed: %+v", res)
	if m := res.Value.(map[string]any); m["path"] != sampleAbs || m["width"].(int) != 64 || !m["resized"].(bool) {
		t.Fatalf("read_image unexpected metadata: %+v, want path %q", m, sampleAbs)
	}

	// 8. Negative security checks: junction, UNC, ADS, protected config
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"read_file", map[string]any{"path": `junc\escape.txt`}},
		{"write_file", map[string]any{"path": `junc\pwn.txt`, "content": "x", "if_absent": true}},
		{"read_file", map[string]any{"path": `\\localhost\nonexistent\sample.txt`}},
		{"write_file", map[string]any{"path": `nested\moved.txt:ads`, "content": "x", "if_absent": true}},
		{"read_file", map[string]any{"path": strings.ToUpper(cfgFile)}},
	} {
		if r := execCall(t, e, tc.tool, tc.args); !r.IsError {
			t.Errorf("%s(%v) succeeded, want error", tc.tool, tc.args)
		}
	}

	// 9. search_files and search_content (requires rg.exe in PATH/WinGet)
	testutil.NoError(t, e.UpdateSearchConfig(config.SearchConfig{Engine: config.SearchEngineRG}, nil))
	res = execCall(t, e, "search_files", map[string]any{"path": ".", "pattern": "*.txt"})
	if res.IsError {
		if message := res.Value.(map[string]string)["error"]; message == "rg.exe executable not found in system locations or the host PATH" {
			t.Skipf("rg.exe unavailable: %s", message)
		}
		t.Fatalf("search_files failed: %+v", res.Value)
	}
	fileMatches := res.Value.(searchengine.FileResult).Matches
	foundMoved := false
	for _, m := range fileMatches {
		if !filepath.IsAbs(m) || !strings.HasPrefix(strings.ToLower(m), strings.ToLower(realWS+`\`)) {
			t.Fatalf("search_files match = %q, want canonical child of %q", m, realWS)
		}
		if strings.Contains(strings.ToLower(m), "junc") || strings.Contains(strings.ToLower(m), "escape") {
			t.Fatalf("search_files escaped through junction: %v", fileMatches)
		}
		if strings.EqualFold(m, movedAbs) {
			foundMoved = true
		}
	}
	testutil.Requiref(t, foundMoved, "search_files did not find canonical %q: %v", movedAbs, fileMatches)

	res = execCall(t, e, "search_content", map[string]any{"path": ".", "pattern": "needle-"})
	if res.IsError {
		t.Fatalf("search_content failed: %+v", res.Value)
	}
	contentMatches := res.Value.(searchengine.ContentResult).Matches
	testutil.Requiref(t, len(contentMatches) == 1, "search_content matches = %+v, want exactly 1 (inside workspace only)", contentMatches)
	if contentMatches[0].Text != "needle-inside" || !strings.EqualFold(contentMatches[0].Path, movedAbs) {
		t.Fatalf("unexpected match: %+v, want path %q", contentMatches[0], movedAbs)
	}

	// Single-file search_content
	res = execCall(t, e, "search_content", map[string]any{"path": `nested\moved.txt`, "pattern": "line3-edited"})
	if res.IsError {
		t.Fatalf("single-file search_content failed: %+v", res.Value)
	}
	if matches := res.Value.(searchengine.ContentResult).Matches; len(matches) != 1 || !strings.EqualFold(matches[0].Path, movedAbs) {
		t.Fatalf("single-file search_content matches = %+v, want 1 at %q", matches, movedAbs)
	}

	// Fast-exit rg.exe (empty directory / no matches) must not fail Job Object attach.
	emptyDir := filepath.Join(ws, "empty")
	testutil.NoError(t, os.MkdirAll(emptyDir, 0755))
	for i := range 15 {
		if r := execCall(t, e, "search_files", map[string]any{"path": "empty", "pattern": "*.none"}); r.IsError {
			t.Fatalf("fast-exit search_files iteration %d failed: %+v", i, r.Value)
		}
		if r := execCall(t, e, "search_content", map[string]any{"path": "empty", "pattern": "never-matches"}); r.IsError {
			t.Fatalf("fast-exit search_content iteration %d failed: %+v", i, r.Value)
		}
	}
}
