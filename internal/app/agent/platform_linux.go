//go:build linux

package agent

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

func agentOSUser() (string, error) {
	uid := os.Geteuid()
	if uid == 0 {
		return "", errors.New("agent must run as a non-root user")
	}
	id := strconv.Itoa(uid)
	account, err := user.LookupId(id)
	if err == nil && account.Username != "" {
		return account.Username, nil
	}
	return "uid:" + id, nil
}

func currentAccountHomeDir() (string, error) {
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return "", fmt.Errorf("find Agent user home: %w", err)
	}
	return account.HomeDir, nil
}

func protectAgentProcess(_ *slog.Logger) error {
	setLinuxProcessName(os.Args[0])
	// Linux retains the original environment in /proc even after Unsetenv.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protect agent process: %w", err)
	}
	return nil
}

func agentDirectoryWritable(path string, _ bool) error {
	return unix.Faccessat(unix.AT_FDCWD, path, unix.W_OK|unix.X_OK, unix.AT_EACCESS)
}

// Restore the thread group leader's comm after a self-update via /proc/self/fd/N.
func setLinuxProcessName(arg0 string) {
	name := filepath.Base(arg0)
	if name == "." || name == "/" {
		return
	}
	name = name[:min(len(name), 15)]
	_ = os.WriteFile("/proc/self/task/"+strconv.Itoa(os.Getpid())+"/comm", []byte(name), 0)
}
