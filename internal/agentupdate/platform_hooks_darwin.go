//go:build darwin

package agentupdate

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func runningExecutableStat() (unix.Stat_t, error) {
	var running unix.Stat_t
	exe, err := os.Executable()
	if err != nil {
		return running, err
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return running, err
	}
	err = unix.Lstat(resolved, &running)
	return running, err
}

func renameNoReplaceUpdate(fd int, stage, name string) error {
	return unix.RenameatxNp(fd, stage, fd, name, unix.RENAME_EXCL)
}

func isUnsupportedNoReplaceErr(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) ||
		errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTSUP)
}

func execActivatedBinary(s *lockedState, _ *os.File) error {
	return syscall.Exec(s.installer.path, s.installer.args, s.installer.restartEnv)
}
