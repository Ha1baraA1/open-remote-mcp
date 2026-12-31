package hub

import (
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestPlanConfigReportsShellRestrictionOnce(t *testing.T) {
	report := testConfigReport("pc")
	snap := ConfigSnapshot{
		Reported: &report.State.Effective, Capabilities: &report.Capabilities,
		LocalRestrictions: &config.LocalRestrictions{Shells: []string{"/bin/sh"}},
	}
	content := config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Shell: "/bin/bash"}}
	plan, err := PlanForVersion(snap, content, nil)
	if err != nil || len(plan.Errors) != 1 || plan.Errors[0].Code != config.CodeShellDenied {
		t.Fatalf("want one denial for a supported but restricted shell, got %+v, %v", plan.Errors, err)
	}
}

func TestPlanConfigIsolatesWorkspaceAndRoots(t *testing.T) {
	for _, tc := range []struct {
		name, platform, workspace, isolated, field string
		roots                                      []string
	}{
		{"workspace inside control", "linux", "/control/child", "/control", "workspace", []string{"/data"}},
		{"root inside control", "linux", "/work", "/control", "files.allowed_roots", []string{"/control/child"}},
		{"root contains control", "linux", "/work", "/control", "files.allowed_roots", []string{"/"}},
		{"implicit root contains control", "linux", "/", "/control", "files.allowed_roots", nil},
		{"workspace contains control with separate root", "linux", "/", "/control", "", []string{"/data"}},
		{"linux distinct case control allowed", "linux", "/work", "/Users/alice/.config/ha1bara-remote-mcp", "", []string{"/Users/alice/.CONFIG"}},
		{"darwin folded workspace", "darwin", "/Users/alice/.CONFIG/ha1bara-remote-mcp/sub", "/Users/alice/.config/ha1bara-remote-mcp", "workspace", []string{"/Users/alice/dev"}},
		{"darwin folded root", "darwin", "/Users/alice/dev", "/Users/alice/.config/ha1bara-remote-mcp/agent.json", "files.allowed_roots", []string{"/users/ALICE/.CONFIG"}},
		{"windows folded workspace", "windows", `C:\Control\ſub`, `c:\control\Sub`, "workspace", []string{`C:\data`}},
		{"windows folded root", "windows", `C:\work`, `c:\control\Sub`, "files.allowed_roots", []string{`C:\control\ſub\child`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := config.ManagedConfig{Workspace: tc.workspace, Files: config.FilesConfig{AllowedRoots: tc.roots}}
			reported := candidate.Report()
			caps := &proto.AgentCapabilities{ConfigSchema: config.ManagedSchema, ManagedFields: config.ManagedFields()}
			platform := tc.platform
			if device.IsWindowsHostPath(tc.workspace) {
				platform = "windows"
			}
			plan, err := PlanForVersion(ConfigSnapshot{
				Reported: &reported, Capabilities: caps, Platform: platform, IsolatedPaths: []string{tc.isolated},
			}, candidate, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.field == "" {
				if err := plan.Err(); err != nil {
					t.Fatalf("unexpected isolation error: %v", err)
				}
				return
			}
			for _, e := range plan.Errors {
				if e.Field == tc.field && e.Code == config.CodeIsolatedPath {
					return
				}
			}
			t.Fatalf("missing %s isolation error: %+v", tc.field, plan.Errors)
		})
	}
}
