//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd || solaris

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func tryLockReleaseDirectory(root *os.Root) (*os.File, error) {
	dir, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	raw, err := dir.SyscallConn()
	if err == nil {
		var lockErr error
		err = raw.Control(func(fd uintptr) {
			lockErr = unix.Flock(int(fd), unix.LOCK_EX|unix.LOCK_NB)
		})
		err = errors.Join(err, lockErr)
	}
	if err != nil {
		dir.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			err = errReleaseDirectoryBusy
		}
		return nil, err
	}
	return dir, nil
}
