//go:build !linux && !windows && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !solaris

package main

import (
	"errors"
	"os"
)

func tryLockReleaseDirectory(*os.Root) (*os.File, error) {
	return nil, errors.New("local release directory locking is unavailable on this platform")
}
