//go:build linux || darwin

package agentconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// Use one persistent per-user namespace even if /run/user is created or
// removed during an Agent's lifetime. Environment variables cannot select it.
func persistentRunLockDir(home string, uid uint32) (string, error) {
	if !filepath.IsAbs(home) {
		return "", errors.New("Agent user home must be an absolute path")
	}
	home = filepath.Clean(home)
	resolved, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("resolve Agent user home: %w", err)
	}
	// /run is managed as runtime state and may disappear while the Agent lives.
	if resolved == "/run" || strings.HasPrefix(resolved, "/run/") {
		return "", errors.New("Agent user home must not be in /run")
	}
	for _, path := range []string{home, resolved} {
		for current := path; ; current = filepath.Dir(current) {
			var info unix.Stat_t
			if err := unix.Lstat(current, &info); err != nil {
				return "", fmt.Errorf("check Agent user home: %w", err)
			}
			if info.Uid != 0 && info.Uid != uid || info.Mode&unix.S_IFMT != unix.S_IFLNK && (info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Mode&0022 != 0) {
				return "", errors.New("Agent user home and its parent directories must be trusted")
			}
			parent := filepath.Dir(current)
			if parent == current {
				break
			}
		}
	}
	var info unix.Stat_t
	if err := unix.Stat(resolved, &info); err != nil {
		return "", fmt.Errorf("check Agent user home: %w", err)
	}
	if info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Uid != uid {
		return "", errors.New("Agent user home must be a directory owned by the current user")
	}
	return filepath.Join(resolved, ".remote-mcp-run"), nil
}

func probeSharedRunLock(f *os.File) (bool, error) {
	fd := int(f.Fd())
	defer runtime.KeepAlive(f)
	err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB)
	switch {
	case errors.Is(err, unix.EWOULDBLOCK):
		return true, nil
	case err != nil:
		return false, err
	}
	return false, unix.Flock(fd, unix.LOCK_UN)
}
