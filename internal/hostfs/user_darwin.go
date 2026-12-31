//go:build darwin

package hostfs

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const darwinAccountLookupTimeout = 2 * time.Second

var (
	darwinAccountMu    sync.Mutex
	darwinAccountCache = make(map[int]UserAccount)
)

// LookupUID resolves a macOS account via OpenDirectory (/usr/bin/id and
// /usr/bin/dscl -plist) independently of environment variables and CGO.
func LookupUID(uid int) (UserAccount, error) {
	if uid < 0 {
		return UserAccount{}, fmt.Errorf("invalid uid %d", uid)
	}
	darwinAccountMu.Lock()
	if cached, ok := darwinAccountCache[uid]; ok {
		darwinAccountMu.Unlock()
		return cached, nil
	}
	darwinAccountMu.Unlock()

	usernameOut, err := runCleanSystemCommand("/usr/bin/id", "-un", strconv.Itoa(uid))
	if err != nil {
		return UserAccount{}, fmt.Errorf("lookup username for uid %d: %w", uid, err)
	}
	username := strings.TrimSpace(string(usernameOut))
	if username == "" || validateComponent(username) != nil {
		return UserAccount{}, fmt.Errorf("invalid username %q for uid %d", username, uid)
	}

	plistOut, err := runCleanSystemCommand("/usr/bin/dscl", "-plist", ".", "-read", "/Users/"+username, "NFSHomeDirectory", "UserShell")
	if err != nil {
		return UserAccount{}, fmt.Errorf("read OpenDirectory record for %q: %w", username, err)
	}
	homeDir, shell, err := parseDSCLAccountPlist(plistOut)
	if err != nil {
		return UserAccount{}, fmt.Errorf("parse OpenDirectory record for %q: %w", username, err)
	}
	if !filepath.IsAbs(homeDir) || ValidateRawPath(homeDir) != nil {
		return UserAccount{}, fmt.Errorf("OpenDirectory home %q is not a valid absolute path", homeDir)
	}
	homeDir = filepath.Clean(homeDir)
	var stat unix.Stat_t
	if err := unix.Stat(homeDir, &stat); err != nil {
		return UserAccount{}, fmt.Errorf("stat OpenDirectory home %q: %w", homeDir, err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFDIR || stat.Uid != uint32(uid) {
		return UserAccount{}, errors.New("OpenDirectory home must be an existing directory owned by the target UID")
	}

	account := UserAccount{
		UID:      uid,
		Username: username,
		HomeDir:  homeDir,
		Shell:    strings.TrimSpace(shell),
	}
	darwinAccountMu.Lock()
	darwinAccountCache[uid] = account
	darwinAccountMu.Unlock()
	return account, nil
}

func runCleanSystemCommand(executable string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), darwinAccountLookupTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = []string{}
	return cmd.Output()
}
