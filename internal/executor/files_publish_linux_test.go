package executor

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

// Linux POSIX ACL xattr version 2. The named user may read, but the
// owning group may not, even though stat reports group read permission.
var testAccessACL = []byte{
	2, 0, 0, 0,
	1, 0, 6, 0, 255, 255, 255, 255, // user::rw-
	2, 0, 4, 0, 254, 255, 0, 0, // user:65534:r--
	4, 0, 0, 0, 255, 255, 255, 255, // group::---
	16, 0, 4, 0, 255, 255, 255, 255, // mask::r--
	32, 0, 0, 0, 255, 255, 255, 255, // other::---
}

func TestTextReplacementPreservesAccessACL(t *testing.T) {
	acl := testAccessACL
	const access = "system.posix_acl_access"
	for _, tool := range []string{"write_file", "edit_file"} {
		for _, tc := range []string{"explicit", "directory default"} {
			t.Run(tool+"/"+tc, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "sample.txt")
				testWrite(t, path, "before")
				// Exercise group restoration when the caller has another group.
				groups, err := os.Getgroups()
				testutil.NoError(t, err)
				for _, gid := range groups {
					if gid != os.Getegid() {
						testutil.NoError(t, os.Chown(path, -1, gid))
						break
					}
				}
				testutil.NoError(t, os.Chmod(path, 0640))
				target, attr := path, access
				if tc == "directory default" {
					// Only the stage inherits this ACL, the destination has none.
					target, attr = dir, "system.posix_acl_default"
				}
				if err := unix.Setxattr(target, attr, acl, 0); err == unix.EOPNOTSUPP {
					t.Skip("filesystem lacks POSIX ACL support")
				} else if err != nil {
					t.Fatal(err)
				}
				var before, after unix.Stat_t
				testutil.NoError(t, unix.Stat(path, &before))
				args := map[string]any{"path": "sample.txt", "content": "after"}
				if tool == "edit_file" {
					args = map[string]any{"path": "sample.txt", "old_text": "before", "new_text": "after"}
				}
				e := testExecutor(t, Config{Workspace: dir})
				args["if_revision"] = readFileRevision(t, e, "sample.txt")
				if result := callFileTool(t, t.Context(), e, tool, args); result.IsError {
					t.Fatal(result.Value)
				}
				testutil.NoError(t, unix.Stat(path, &after))
				if before.Uid != after.Uid || before.Gid != after.Gid || before.Mode != after.Mode {
					t.Fatalf("uid:gid mode %d:%d %o changed to %d:%d %o", before.Uid, before.Gid, before.Mode, after.Uid, after.Gid, after.Mode)
				}
				got := make([]byte, len(acl))
				n, err := unix.Getxattr(path, access, got)
				if tc == "explicit" {
					testutil.Requiref(t, err == nil && n == len(acl) && bytes.Equal(got, acl), "access ACL = %x, %v", got, err)
				} else if err != unix.ENODATA {
					t.Fatalf("unexpected inherited ACL = %x, %v", got, err)
				}
			})
		}
	}
}

func TestWriteFileMode(t *testing.T) {
	dir := t.TempDir()
	e := testExecutor(t, Config{Workspace: dir})
	oldMask := unix.Umask(0077)
	defer unix.Umask(oldMask)
	for _, mode := range []os.FileMode{0600, 0644, 0700, 0755} {
		octal := "0" + strconv.FormatUint(uint64(mode), 8)
		args := map[string]any{"path": octal, "mode": octal, "if_absent": true}
		for i, content := range []string{"initial", "replacement"} {
			args["content"] = content
			result := callFileTool(t, t.Context(), e, "write_file", args)
			if result.IsError || result.Value.(map[string]any)["created"] != (i == 0) {
				t.Fatalf("write_file(%s) = %+v", octal, result.Value)
			}
			delete(args, "if_absent")
			args["if_revision"] = requireCommittedRevision(t, result)
			path := filepath.Join(dir, octal)
			if info, err := os.Stat(path); err != nil || info.Mode() != mode {
				t.Fatalf("write_file(%s) permissions = %v, %v", octal, info, err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != content {
				t.Fatalf("write_file(%s) content = %q, %v", octal, data, err)
			}
		}
	}
	// The final chmod must not depend on reopening the stage for reading.
	unix.Umask(0777)
	if result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": "owner", "content": "", "mode": "0700", "if_absent": true}); result.IsError {
		t.Fatal(result.Value)
	}
	if info, err := os.Stat(filepath.Join(dir, "owner")); err != nil || info.Mode() != 0700 {
		t.Fatalf("explicit mode under umask 0777 = %v, %v", info, err)
	}
	unix.Umask(0077)
	for _, invalid := range []any{nil, "", 644, "644", "0777", "4755", "2755", "1755"} {
		result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": "missing/new", "content": "", "mode": invalid, "if_absent": true})
		if !result.IsError {
			t.Errorf("accepted invalid mode %#v", invalid)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("invalid mode created a parent: %v", err)
	}
}

func TestWriteFileModeRejectsPermissionChanges(t *testing.T) {
	dir := t.TempDir()
	e := testExecutor(t, Config{Workspace: dir})
	path := filepath.Join(dir, "script")
	testWrite(t, path, "original")
	for _, mode := range []os.FileMode{0600, os.ModeSticky | 0755} {
		testutil.NoError(t, os.Chmod(path, mode))
		result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": "script", "content": "replacement", "mode": "0755", "if_revision": readFileRevision(t, e, "script")})
		if !result.IsError || !strings.Contains(result.Value.(map[string]string)["error"], "mode differs") {
			t.Fatalf("expected a permission mismatch for %v to 0755, got %+v", mode, result)
		}
		if info, err := os.Stat(path); err != nil || info.Mode() != mode {
			t.Fatalf("permission change after failure: %v, %v", info, err)
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "original" {
			t.Fatalf("content changed after failure: %q, %v", data, err)
		}
	}
}

func TestStaleRevisionPrecedesWriteModeMismatch(t *testing.T) {
	dir := t.TempDir()
	e := testExecutor(t, Config{Workspace: dir})
	path := filepath.Join(dir, "script")
	testWrite(t, path, "same")
	testutil.NoError(t, os.Chmod(path, 0644))
	revision := readFileRevision(t, e, "script")
	testutil.NoError(t, os.Rename(path, path+".old"))
	testWrite(t, path, "same")
	requireFileConflict(t, callFileTool(t, t.Context(), e, "write_file", map[string]any{
		"path": "script", "content": "stale", "mode": "0644", "if_revision": revision,
	}), "file_changed")
	got, err := os.ReadFile(path)
	testutil.NoError(t, err)
	testutil.Require(t, string(got) == "same", "stale request replaced the new file")
}

func TestWriteFileModeWithDefaultACL(t *testing.T) {
	dir := t.TempDir()
	e := testExecutor(t, Config{Workspace: dir})
	if err := unix.Setxattr(dir, "system.posix_acl_default", testAccessACL, 0); err == unix.EOPNOTSUPP {
		t.Skip("filesystem lacks POSIX ACL support")
	} else if err != nil {
		t.Fatal(err)
	}
	const access = "system.posix_acl_access"
	path := filepath.Join(dir, "existing")
	testWrite(t, path, "original")
	before, err := os.Stat(path)
	testutil.NoError(t, err)
	testutil.Requiref(t, before.Mode() == 0600, "fixture mode = %v", before.Mode())
	result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": "existing", "content": "replacement", "mode": "0600", "if_revision": readFileRevision(t, e, "existing")})
	if !result.IsError || !strings.Contains(result.Value.(map[string]string)["error"], "ACL") {
		t.Fatalf("expected rejection of existing access ACL: %+v", result.Value)
	}
	after, err := os.Stat(path)
	testutil.NoError(t, err)
	if data, err := os.ReadFile(path); err != nil || string(data) != "original" || !os.SameFile(before, after) {
		t.Fatalf("file replaced despite access ACL: %q, %v", data, err)
	}
	result = callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": "new", "content": "script", "mode": "0755", "if_absent": true})
	if result.IsError {
		t.Fatal(result.Value)
	}
	path = filepath.Join(dir, "new")
	if info, err := os.Stat(path); err != nil || info.Mode() != 0755 {
		t.Fatalf("new file permissions = %v, %v", info, err)
	}
	if _, err := unix.Getxattr(path, access, nil); err != unix.ENODATA {
		t.Fatalf("new file retained an inherited ACL: %v", err)
	}
}

func TestWriteFileCreatesSafeParents(t *testing.T) {
	workspace, outside := t.TempDir(), t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace, DenyNames: []string{"private"}, DenyPaths: []string{filepath.Join(workspace, "protected")}})
	create := func(path string) bool {
		return !callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": path, "content": "hello\n", "if_absent": true}).IsError
	}
	testutil.Require(t, create("new/nested/file.txt"), "creating new parents failed")
	path := filepath.Join(workspace, "new/nested/file.txt")
	if b, err := os.ReadFile(path); err != nil || string(b) != "hello\n" {
		t.Fatalf("created file = %q, %v", b, err)
	}
	testutil.NoError(t, os.Chmod(path, 0640))
	replace := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": path, "content": "hello\n", "if_revision": readFileRevision(t, e, path)})
	testutil.Requiref(t, !replace.IsError, "replacing the file failed: %+v", replace.Value)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("replacement permissions: %v, %v", info, err)
	}
	testutil.NoError(t, os.Symlink(outside, filepath.Join(workspace, "link")))
	testutil.NoError(t, os.Symlink(filepath.Join(workspace, "new"), filepath.Join(workspace, "inside-link")))
	testWrite(t, filepath.Join(workspace, "regular"), "file")
	for _, path := range []string{"private/nested/secret", "protected/nested/secret", "link/new/escaped", "inside-link/new/escaped", "../escaped", "regular/new/file"} {
		if create(path) {
			t.Errorf("write %q succeeded", path)
		}
	}
	for _, path := range []string{filepath.Join(outside, "new"), filepath.Join(workspace, "private"), filepath.Join(workspace, "protected")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("forbidden parent %q was created: %v", path, err)
		}
	}
}

func TestWriteFileReportsParentWhenOpeningNewDirectoryFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open directories regardless of the fixture's mode bits")
	}
	workspace := t.TempDir()
	e := testExecutor(t, Config{Workspace: workspace})
	message := func() string {
		oldMask := unix.Umask(0755)
		defer unix.Umask(oldMask)
		// mkdir succeeds in the workspace, but the new directory has no
		// permissions and cannot be opened by the caller.
		result := callFileTool(t, t.Context(), e, "write_file", map[string]any{"path": "created/file.txt", "content": "content", "if_absent": true})
		if !result.IsError {
			t.Fatalf("write_file succeeded: %+v", result.Value)
		}
		return result.Value.(map[string]string)["error"]
	}()
	if !strings.Contains(message, strconv.Quote("created")) || strings.Contains(message, workspace) {
		t.Fatalf("write_file error = %q, want retained parent without workspace path", message)
	}
	path := filepath.Join(workspace, "created")
	testutil.NoError(t, os.Chmod(path, 0700))
	if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
		t.Fatalf("retained parent = %v, %v, want empty directory", entries, err)
	}
}

type fileProbeReader func([]byte) (int, error)

func (read fileProbeReader) Read(buf []byte) (int, error) { return read(buf) }

func TestAtomicReplacePreservesDestinationWhenStagingFails(t *testing.T) {
	readFailure := errors.New("source read failed")
	for _, tc := range []struct {
		name        string
		previous    string
		mode        os.FileMode
		intervening string
		cancel      bool
		denyStage   bool
		moveStage   bool
		inputErr    error
		wantErr     error
		wantMessage string
	}{
		{name: "destination created", intervening: "concurrent creation", wantErr: os.ErrExist},
		{name: "destination created with requested mode", mode: 0755, intervening: "concurrent creation", wantErr: os.ErrExist},
		{name: "stage moved before chmod", mode: 0755, moveStage: true, wantErr: os.ErrNotExist},
		{name: "destination changed", previous: "initial", intervening: "concurrent edit", wantMessage: "file changed during write"},
		{name: "context canceled", previous: "initial", cancel: true, wantErr: context.Canceled},
		{name: "source read failed", previous: "initial", inputErr: readFailure, wantErr: readFailure},
		{name: "cannot reopen private stage", previous: "initial", denyStage: true, wantErr: os.ErrPermission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.denyStage && os.Geteuid() == 0 {
				t.Skip("root can open the private stage regardless of mode")
			}
			workspace := t.TempDir()
			target := filepath.Join(workspace, "file.txt")
			if tc.previous != "" {
				testWrite(t, target, tc.previous)
			}
			e := testExecutor(t, Config{Workspace: workspace})
			s := e.acquire()
			defer e.release(s)
			path, err := s.policy.Resolve("file.txt")
			testutil.NoError(t, err)
			parent, name, err := s.policy.Parent(path)
			testutil.NoError(t, err)
			defer parent.Close()

			var previous *hostfs.FileVersion
			if tc.previous != "" {
				file, version, err := s.openMutationFile(parent, name, path)
				testutil.NoError(t, err)
				testutil.NoError(t, file.Close())
				previous = &version
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			started := false
			source := fileProbeReader(func(buf []byte) (int, error) {
				if started {
					return 0, io.EOF
				}
				started = true
				if tc.intervening != "" {
					testWrite(t, target, tc.intervening)
				}
				if tc.cancel {
					cancel()
				}
				if tc.denyStage || tc.mode != 0 {
					paths, err := filepath.Glob(filepath.Join(workspace, ".remote-mcp-*"))
					testutil.Requiref(t, err == nil && len(paths) == 1, "stages = %v, %v", paths, err)
					if info, err := os.Stat(paths[0]); err != nil || info.Mode()&0077 != 0 {
						t.Fatalf("stage was not private during write: %v, %v", info, err)
					}
					if tc.denyStage {
						testutil.NoError(t, os.Chmod(paths[0], 0))
					}
					if tc.moveStage {
						testutil.NoError(t, os.Rename(paths[0], target))
					}
				}
				return copy(buf, "new content"), tc.inputErr
			})
			revision, err := s.atomicReplace(ctx, path, parent, name, source, previous, tc.mode)
			if revision != "" || !started || err == nil || (tc.wantErr != nil && !errors.Is(err, tc.wantErr)) ||
				(tc.wantMessage != "" && !strings.Contains(err.Error(), tc.wantMessage)) {
				t.Fatalf("publication result = %v, staging started = %v", err, started)
			}
			want := tc.previous
			if tc.intervening != "" {
				want = tc.intervening
				status := "file_exists"
				if previous != nil {
					status = "file_changed"
				}
				requireFileConflict(t, fileFailure(err), status)
			}
			if tc.moveStage {
				want = "new content"
				if info, err := os.Stat(target); err != nil || info.Mode()&0077 != 0 {
					t.Fatalf("moved stage received requested permissions: %v, %v", info, err)
				}
			}
			if got, err := os.ReadFile(target); err != nil || string(got) != want {
				t.Fatalf("destination = %q, %v, want %q", got, err, want)
			}
			entries, err := os.ReadDir(workspace)
			testutil.Requiref(t, err == nil && len(entries) == 1 && entries[0].Name() == "file.txt", "unexpected stage entries = %v, %v", entries, err)
		})
	}
}
