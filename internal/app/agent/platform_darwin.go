//go:build darwin

package agent

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strconv"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"golang.org/x/sys/unix"
)

func agentOSUser() (string, error) {
	uid := os.Geteuid()
	if uid == 0 {
		return "", errors.New("agent must run as a non-root user")
	}
	if account, err := hostfs.LookupUID(uid); err == nil && account.Username != "" {
		return account.Username, nil
	}
	return "uid:" + strconv.Itoa(uid), nil
}

func currentAccountHomeDir() (string, error) {
	account, err := hostfs.LookupUID(os.Geteuid())
	if err != nil {
		return "", fmt.Errorf("find Agent user home: %w", err)
	}
	return account.HomeDir, nil
}

func protectAgentProcess(_ *slog.Logger) error {
	if flag.Lookup("test.v") != nil {
		return nil
	}
	if err := unix.PtraceDenyAttach(); err != nil {
		return fmt.Errorf("protect agent process: %w", err)
	}
	return nil
}

func agentDirectoryWritable(path string, _ bool) error {
	return unix.Faccessat(unix.AT_FDCWD, path, unix.W_OK|unix.X_OK, unix.AT_EACCESS)
}
