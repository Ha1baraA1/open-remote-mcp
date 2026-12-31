//go:build linux

package agentupdate

import (
	"errors"
	"os"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

func runningExecutableStat() (unix.Stat_t, error) {
	var running unix.Stat_t
	err := unix.Stat("/proc/self/exe", &running)
	return running, err
}

func renameNoReplaceUpdate(fd int, stage, name string) error {
	return unix.Renameat2(fd, stage, fd, name, unix.RENAME_NOREPLACE)
}

func isUnsupportedNoReplaceErr(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP)
}

func execActivatedBinary(s *lockedState, stage *os.File) error {
	// Execute the verified open file without resolving the installation name again.
	return syscall.Exec("/proc/self/fd/"+strconv.FormatUint(uint64(stage.Fd()), 10),
		s.installer.args, s.installer.restartEnv)
}
