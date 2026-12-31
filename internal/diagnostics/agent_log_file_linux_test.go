package diagnostics

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOpenAgentLogFileRejectsWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	testutil.NoError(t, os.Chmod(dir, 0770))
	f, err := OpenAgentLogFile(dir, nil)
	if err == nil {
		f.Close()
		t.Fatal("created a log in a group-writable directory")
	}
	entries, err := os.ReadDir(dir)
	testutil.Requiref(t, err == nil && len(entries) == 0, "directory changed on failure: %v, %v", entries, err)
}

func TestAgentLogCreationAndPruningFollowOpenedDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "logs")
	testutil.NoError(t, os.Mkdir(dir, 0700))
	for range maxRetainedAgentLogFiles {
		f, err := OpenAgentLogFile(dir, nil)
		testutil.NoError(t, err)
		testutil.NoError(t, f.Close())
	}
	moved := filepath.Join(root, "moved")
	f, err := OpenAgentLogFile(dir, func(resolved string) bool {
		testutil.NoError(t, os.Rename(resolved, moved))
		testutil.NoError(t, os.Mkdir(dir, 0700))
		return true
	})
	testutil.NoError(t, err)
	name := filepath.Base(f.Name())
	testutil.NoError(t, f.Close())
	if _, err := os.Stat(filepath.Join(moved, name)); err != nil {
		t.Fatalf("log was not created in checked directory: %v", err)
	}
	entries, err := os.ReadDir(moved)
	testutil.Requiref(t, err == nil && len(entries) == maxRetainedAgentLogFiles, "retention did not apply to checked directory: %v, %v", entries, err)
	entries, err = os.ReadDir(dir)
	testutil.Requiref(t, err == nil && len(entries) == 0, "replacement directory changed: %v, %v", entries, err)
}
