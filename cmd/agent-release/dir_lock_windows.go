package main

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

func tryLockReleaseDirectory(root *os.Root) (*os.File, error) {
	abs, err := filepath.Abs(root.Name())
	if err != nil {
		return nil, err
	}
	dir, err := hostfs.OpenDirResolved(abs)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	lock, err := dir.LockFile(".agent-release.lock", hostfs.SecPrivate)
	if errors.Is(err, hostfs.ErrBusy) {
		err = errReleaseDirectoryBusy
	}
	return lock, err
}
