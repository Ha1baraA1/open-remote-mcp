package diagnostics

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestLogRetentionKeepsAnotherWindowsWriter(t *testing.T) {
	directory := testAgentLogDirectory(t)
	active, err := OpenAgentLogFile(directory, nil)
	testutil.NoError(t, err)
	defer active.Close()

	dir, err := hostfs.OpenDirResolved(directory)
	testutil.NoError(t, err)
	defer dir.Close()
	// Ensure the active file is a candidate for pruning before any filler.
	for i := range maxRetainedAgentLogFiles - 1 {
		name := fmt.Sprintf("%s99990101T000000.%09dZ%s", agentLogFilePrefix, i, agentLogFileSuffix)
		f, err := dir.CreateFileNoFollow(name, hostfs.SecPrivate, hostfs.CreateExclusive)
		testutil.NoError(t, err)
		testutil.NoError(t, f.Close())
	}
	takeLog := func() {
		t.Helper()
		next, err := OpenAgentLogFile(directory, nil)
		testutil.NoError(t, err)
		testutil.NoError(t, next.Close())
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != maxRetainedAgentLogFiles {
			t.Fatalf("retained %d files: %v", len(entries), err)
		}
	}
	takeLog()
	if _, err := active.WriteString("still writing"); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(active.Name()); err != nil || string(data) != "still writing" {
		t.Fatalf("active log no longer readable by name: %q, %v", data, err)
	}
	testutil.NoError(t, active.Close())
	takeLog()
	if _, err := os.Stat(active.Name()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("closed log did not become eligible for pruning: %v", err)
	}
}
