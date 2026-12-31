//go:build windows

package agentconfig

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func primaryRunLockDir(_ string) (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_DEFAULT)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("LocalAppData must be an absolute path")
	}
	return filepath.Join(base, "ha1bara-remote-mcp-run"), nil
}

func probeSharedRunLock(f *os.File) (bool, error) {
	h := windows.Handle(f.Fd())
	var overlapped windows.Overlapped
	err := windows.LockFileEx(h, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
	switch {
	case errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		return true, nil
	case err != nil:
		return false, err
	}
	return false, windows.UnlockFileEx(h, 0, 1, 0, &overlapped)
}
