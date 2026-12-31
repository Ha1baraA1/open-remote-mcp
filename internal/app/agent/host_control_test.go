//go:build linux || windows || darwin

package agent

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestProtectedControlPathsDarwinIsolationAndRunLockExemption(t *testing.T) {
	home := filepath.FromSlash("/Users/alice")
	configPath := filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.json")
	statePath := filepath.Join(home, ".config", "ha1bara-remote-mcp", ".remote-mcp-agent-mac", "config.json")
	exe := filepath.Join(home, ".local", "bin", "agent")
	primaryLock := filepath.Join(home, ".remote-mcp-run", "agent-1234.run")

	required, isolated := protectedControlPaths(
		configPath, statePath, exe, exe, "darwin", []string{home}, primaryLock, nil,
	)

	for _, mustProtect := range []string{
		filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.json"),
		filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.env"),
		filepath.Join(home, ".config", "ha1bara-remote-mcp", "install.json"),
		filepath.Join(home, ".local", "libexec", "ha1bara-remote-mcp", "run-agent.sh"),
		filepath.Join(home, "Library", "LaunchAgents", "com.ha1bara.remote-mcp.agent.plist"),
	} {
		if !slices.Contains(required, mustProtect) {
			t.Fatalf("darwin required missing %q: %v", mustProtect, required)
		}
		if !slices.Contains(isolated, mustProtect) {
			t.Fatalf("darwin isolated missing %q: %v", mustProtect, isolated)
		}
	}

	lockDir := filepath.Dir(primaryLock)
	if !slices.Contains(required, primaryLock) || !slices.Contains(required, lockDir) {
		t.Fatalf("darwin required must retain run lock and dir: %v", required)
	}
	if slices.Contains(isolated, primaryLock) || slices.Contains(isolated, lockDir) {
		t.Fatalf("darwin isolated must exempt .remote-mcp-run so ~ can be an allowed root: %v", isolated)
	}
}
