//go:build linux || darwin

package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"golang.org/x/sys/unix"
)

func openUnixConfig(path string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open config: %w", err)
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat config: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		_ = f.Close()
		return nil, nil, errors.New("config must be a regular file of at most 1 MiB")
	}
	return f, info, nil
}

func readAgentConfig(path string) ([]byte, error) {
	f, _, err := openUnixConfig(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := hostfs.VerifySecurity(f, hostfs.SecRestricted, false, "Agent config"); err != nil {
		return nil, err
	}
	return readConfigFile(f)
}
