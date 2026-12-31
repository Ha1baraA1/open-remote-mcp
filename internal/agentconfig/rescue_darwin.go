//go:build darwin

package agentconfig

import (
	"fmt"
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

func primaryRunLockDir(_ string) (string, error) {
	uid := os.Geteuid()
	account, err := hostfs.LookupUID(uid)
	if err != nil {
		return "", fmt.Errorf("find Agent user home: %w", err)
	}
	return persistentRunLockDir(account.HomeDir, uint32(uid))
}
