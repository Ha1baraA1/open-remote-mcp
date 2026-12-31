//go:build linux || windows || darwin

package fspolicy_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestEnsureParentsLeavesRelocatedWorkspaceUntouched(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	p, err := fspolicy.New(fspolicy.Config{Workspace: workspace})
	testutil.NoError(t, err)
	defer p.Close()
	path, err := p.Resolve(filepath.Join("new", "nested", "file.txt"))
	testutil.NoError(t, err)
	moved := filepath.Join(base, "relocated")
	testutil.NoError(t, os.Rename(workspace, moved))
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	created, ensureErr := p.EnsureParents(t.Context(), path)
	testutil.Requiref(t, len(created) == 0, "unexpected created parent report for relocated workspace: %v", created)
	if _, statErr := os.Stat(filepath.Join(moved, "new")); !errors.Is(ensureErr, hostfs.ErrIdentityChanged) || !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("EnsureParents = %v, stat in relocated workspace = %v", ensureErr, statErr)
	}
	if _, err := os.Stat(filepath.Join(workspace, "new")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("stat in the new workspace directory = %v, want not exist", err)
	}
}
