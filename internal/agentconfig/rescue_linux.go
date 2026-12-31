//go:build linux

package agentconfig

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func androidRunLockDir(statePath string, uid int) string {
	// Direct Boot installs must use the same lock before and after unlock.
	// Select by canonical config location, never by probing Termux availability.
	parent := filepath.Dir(filepath.Dir(statePath))
	if strings.HasPrefix(parent, "/data/local/") || strings.HasPrefix(parent, "/data/user_de/") {
		return filepath.Join(parent, ".remote-mcp-run")
	}
	return filepath.Join("/data/user", strconv.Itoa(uid/100000), "com.termux/files/usr/tmp", fmt.Sprintf("ha1bara-remote-mcp-run-%d", uid))
}

func primaryRunLockDir(statePath string) (string, error) {
	if runtime.GOOS == "android" {
		dir := androidRunLockDir(statePath, os.Geteuid())
		var info unix.Stat_t
		if err := unix.Stat(filepath.Dir(dir), &info); err != nil {
			return "", err
		}
		if info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Uid != uint32(os.Geteuid()) || info.Mode&0022 != 0 && info.Mode&unix.S_ISVTX == 0 {
			return "", errors.New("Agent run lock parent must be owned by the Agent and restrict other users' writes")
		}
		return dir, nil
	}
	account, err := user.LookupId(strconv.Itoa(os.Geteuid()))
	if err != nil {
		return "", fmt.Errorf("find Agent user home: %w", err)
	}
	return persistentRunLockDir(account.HomeDir, uint32(os.Geteuid()))
}
