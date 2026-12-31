//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
)

// ctime also changes on a same-size rewrite with restored mtime. O_PATH supports execute-only binaries.
func executableRevision(file *os.File) (string, error) {
	v, err := hostfs.CaptureVersion(file)
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(v.Ctime.UnixNano(), 10), nil
}

func verifyAndPinCapability(ctx context.Context, pinned pinnedCapability, req *terminal.ExecutableRequest) (_ func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(pinned.cleanExec)
	if err != nil || !hostfs.SamePath(resolved, pinned.canonicalExec) {
		return nil, errApprovalContextChanged
	}
	exe, meta, err := openPinnedExecutable(pinned.canonicalExec, false)
	if err != nil {
		return nil, err
	}
	req.ExtraFiles = []*os.File{exe}
	release := func() {
		if req.CwdDir != nil {
			req.CwdDir.Close()
		}
		for _, f := range req.ExtraFiles {
			f.Close()
		}
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	revision, err := executableRevision(exe)
	if err != nil {
		return nil, err
	}
	if meta.ID != pinned.execID || meta.Size != pinned.execSize || !meta.ModTime.Equal(pinned.execModTime) || revision != pinned.execRevision {
		return nil, hostfs.ErrIdentityChanged
	}
	if pinned.cleanCwd != "" {
		resolved, err := filepath.EvalSymlinks(pinned.cleanCwd)
		if err != nil || !hostfs.SamePath(resolved, pinned.canonicalCwd) {
			return nil, errApprovalContextChanged
		}
		req.CwdDir, err = hostfs.OpenDirNoFollow(pinned.canonicalCwd)
		if err != nil {
			return nil, err
		}
		info, err := req.CwdDir.Stat()
		if err != nil {
			return nil, err
		}
		if info.ID != pinned.cwdID {
			return nil, hostfs.ErrIdentityChanged
		}
	}
	for _, pf := range pinned.protected {
		resolved, err := filepath.EvalSymlinks(pf.cleanPath)
		if err != nil || !hostfs.SamePath(resolved, pf.canonicalPath) {
			return nil, errApprovalContextChanged
		}
		file, id, digest, err := openPinnedProtectedFile(pf.canonicalPath)
		if err != nil {
			return nil, err
		}
		if pf.passFile {
			req.ExtraFiles = append(req.ExtraFiles, file)
		} else {
			file.Close()
		}
		if id != pf.id || digest != pf.sha256 {
			return nil, hostfs.ErrIdentityChanged
		}
	}
	return release, nil
}
