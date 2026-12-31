//go:build darwin

package executor

import (
	"os"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func makeMoveDirLink(t *testing.T, target, name string) {
	t.Helper()
	testutil.NoError(t, os.Symlink(target, name))
}
