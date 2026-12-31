//go:build linux

package terminal

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDiscoverShellsAndSelection(t *testing.T) {
	shells := discoverShells(nil)
	if len(shells) == 0 {
		t.Skip("no shell is installed")
	}
	autos := 0
	for _, s := range shells {
		if s.Auto {
			autos++
			testutil.Requiref(t, s.Supported, "auto-selected an unsupported shell: %+v", s)
		}
		if family, supported := classifyShell(s.Path); family != s.Family || supported != s.Supported {
			t.Fatalf("classification mismatch: %+v", s)
		}
	}
	testutil.Requiref(t, autos == 1, "want exactly one auto shell, got %d in %+v", autos, shells)
	if family, supported := classifyShell("/usr/bin/fish"); family != "fish" || supported {
		t.Fatal("fish must be shown but not selectable")
	}
	idx := slices.IndexFunc(shells, func(s device.Shell) bool { return s.Supported })
	if idx < 0 {
		t.Skip("no supported shell is installed")
	}
	supported := shells[idx].Path
	if got, err := selectShell(Config{Shell: supported, Listed: true}); err != nil || got != supported {
		t.Fatalf("listed supported shell: %q %v", got, err)
	}
	if _, err := selectShell(Config{Shell: supported, AllowShell: func(string) bool { return false }}); err == nil {
		t.Fatal("accepted a shell outside the allow list")
	}
	if _, err := selectShell(Config{AllowShell: func(string) bool { return false }}); err == nil {
		t.Fatal("auto-selected a shell outside the allow list")
	}
	if !ShellUsable(supported, nil) || ShellUsable("/nonexistent/shell", nil) || ShellUsable("", nil) {
		t.Fatal("ShellUsable disagrees with discovery")
	}
}

func TestTerminalPrepareAppliesOnlyToNewCommands(t *testing.T) {
	workspace := t.TempDir()
	term, err := New(context.Background(), Config{Workspace: workspace, ExtraEnv: map[string]string{"RMCP_MARK": "old"}}, nil)
	if err != nil {
		t.Skipf("terminal unavailable: %v", err)
	}
	defer term.Close()
	run := func() string {
		result := term.Execute(context.Background(), device.ExecRequest{Name: "run_command", Args: json.RawMessage(`{"command":"printf %s \"$RMCP_MARK\""}`)})
		value, _ := result.Value.(commandResult)
		return value.Stdout
	}
	if got := run(); got != "old" {
		t.Fatalf("initial environment: %q", got)
	}
	install, err := term.Prepare(context.Background(), Config{Workspace: workspace, ExtraEnv: map[string]string{"RMCP_MARK": "new"}})
	testutil.NoError(t, err)
	if got := run(); got != "old" {
		t.Fatalf("prepared but not installed settings were used: %q", got)
	}
	install.Install()
	if got := run(); got != "new" {
		t.Fatalf("installed environment: %q", got)
	}
	if _, err := term.Prepare(context.Background(), Config{Workspace: workspace, Shell: "/nonexistent/shell"}); err == nil {
		t.Fatal("prepared an invalid shell")
	}
	if got := run(); got != "new" {
		t.Fatalf("failed preparation changed the environment: %q", got)
	}
}
