//go:build windows

package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
)

func executableRevision(file *os.File) (string, error) {
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func verifyAndPinCapability(ctx context.Context, pinned pinnedCapability, _ *terminal.ExecutableRequest) (_ func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var releases []func()
	releaseAll := func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}
	defer func() {
		if err != nil {
			releaseAll()
		}
	}()

	pinOne := func(canonical string, opts winsec.PinOpts) (*os.File, hostfs.FileMeta, error) {
		pins, rel, err := winsec.PinPath(ctx, canonical, nil, opts)
		if err != nil {
			return nil, hostfs.FileMeta{}, err
		}
		releases = append(releases, rel)
		leaf := pins[len(pins)-1]
		if !sameWindowsPath(leaf.Name(), canonical) {
			return nil, hostfs.FileMeta{}, hostfs.ErrReparsePoint
		}
		meta, err := hostfs.StatFile(leaf)
		if err != nil {
			return nil, hostfs.FileMeta{}, err
		}
		return leaf, meta, nil
	}

	resolvedExec, err := filepath.EvalSymlinks(pinned.cleanExec)
	if err != nil || !sameWindowsPath(resolvedExec, pinned.canonicalExec) {
		return nil, errApprovalContextChanged
	}
	execFile, execMeta, err := pinOne(pinned.canonicalExec, winsec.PinOpts{DenyWrite: true})
	if err != nil {
		return nil, err
	}
	if err := checkPinnedRegularMeta(execMeta); err != nil {
		return nil, err
	}
	revision, err := executableRevision(execFile)
	if err != nil {
		return nil, err
	}
	if execMeta.ID != pinned.execID || execMeta.Size != pinned.execSize || !execMeta.ModTime.Equal(pinned.execModTime) || revision != pinned.execRevision {
		return nil, hostfs.ErrIdentityChanged
	}

	if pinned.cleanCwd != "" {
		resolvedCwd, err := filepath.EvalSymlinks(pinned.cleanCwd)
		if err != nil || !sameWindowsPath(resolvedCwd, pinned.canonicalCwd) {
			return nil, errApprovalContextChanged
		}
		_, cwdMeta, err := pinOne(pinned.canonicalCwd, winsec.PinOpts{IsDir: true})
		if err != nil {
			return nil, err
		}
		if err := checkPinnedDirMeta(cwdMeta); err != nil {
			return nil, err
		}
		if cwdMeta.ID != pinned.cwdID {
			return nil, hostfs.ErrIdentityChanged
		}
	}

	for _, pf := range pinned.protected {
		resolved, err := filepath.EvalSymlinks(pf.cleanPath)
		if err != nil || !sameWindowsPath(resolved, pf.canonicalPath) {
			return nil, errApprovalContextChanged
		}
		leaf, pfMeta, err := pinOne(pf.canonicalPath, winsec.PinOpts{DenyWrite: true})
		if err != nil {
			return nil, err
		}
		if err := checkPinnedRegularMeta(pfMeta); err != nil {
			return nil, err
		}
		if pfMeta.ID != pf.id {
			return nil, hostfs.ErrIdentityChanged
		}
		digest, err := hashProtectedReader(leaf)
		if err != nil {
			return nil, err
		}
		if digest != pf.sha256 {
			return nil, hostfs.ErrIdentityChanged
		}
	}
	return releaseAll, nil
}
