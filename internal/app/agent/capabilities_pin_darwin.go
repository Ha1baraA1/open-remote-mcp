//go:build darwin

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
)

func executableRevision(file *os.File) (string, error) {
	v, err := hostfs.CaptureVersion(file)
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d:%s", v.Ctime.UnixNano(), hex.EncodeToString(digest.Sum(nil))), nil
}

func verifyAndPinCapability(ctx context.Context, pinned pinnedCapability, _ *terminal.ExecutableRequest) (_ func(), err error) {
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
	revision, revErr := executableRevision(exe)
	_ = exe.Close()
	if revErr != nil {
		return nil, revErr
	}
	if meta.ID != pinned.execID || meta.Size != pinned.execSize || !meta.ModTime.Equal(pinned.execModTime) || revision != pinned.execRevision {
		return nil, hostfs.ErrIdentityChanged
	}
	if pinned.cleanCwd != "" {
		resolved, err := filepath.EvalSymlinks(pinned.cleanCwd)
		if err != nil || !hostfs.SamePath(resolved, pinned.canonicalCwd) {
			return nil, errApprovalContextChanged
		}
		cwdDir, err := hostfs.OpenDirNoFollow(pinned.canonicalCwd)
		if err != nil {
			return nil, err
		}
		info, statErr := cwdDir.Stat()
		_ = cwdDir.Close()
		if statErr != nil {
			return nil, statErr
		}
		if err := checkPinnedDirMeta(info); err != nil {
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
		_ = file.Close()
		if id != pf.id || digest != pf.sha256 {
			return nil, hostfs.ErrIdentityChanged
		}
	}
	return func() {}, nil
}
