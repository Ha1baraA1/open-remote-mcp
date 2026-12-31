package config

import (
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestReportedConfigValidEnvironment(t *testing.T) {
	goodRef := ReportedEnv{Ref: "${env:HOME}"}
	goodHash := ReportedEnv{Hash: EnvHash("KEY", "secret")}
	for _, tc := range []struct {
		name, workspace string
		env             map[string]ReportedEnv
		want            bool
	}{
		{"Linux reference", "/work", map[string]ReportedEnv{"KEY": goodRef}, true},
		{"Linux hash", "/work", map[string]ReportedEnv{"KEY": goodHash}, true},
		{"Linux reserved reference", "/work", map[string]ReportedEnv{"KEY": {Ref: "${env:REMOTE_MCP_SECRET}"}}, false},
		{"Linux lowercase reserved reference", "/work", map[string]ReportedEnv{"KEY": {Ref: "${env:remote_mcp_secret}"}}, false},
		{"Linux signing reference", "/work", map[string]ReportedEnv{"KEY": {Ref: "${env:agent_release_signing_keys}"}}, false},
		{"Windows reserved reference", `C:\work`, map[string]ReportedEnv{"KEY": {Ref: "${env:remote_mcp_secret}"}}, false},
		{"Windows duplicate names", `C:\work`, map[string]ReportedEnv{"Path": goodRef, "PATH": goodRef}, false},
		{"Linux distinct names", "/work", map[string]ReportedEnv{"Path": goodRef, "PATH": goodRef}, true},
		{"reserved name", "/work", map[string]ReportedEnv{"REMOTE_MCP_SECRET": goodRef}, false},
		{"invalid reference", "/work", map[string]ReportedEnv{"KEY": {Ref: "prefix-${env:HOME}"}}, false},
		{"both ref and hash", "/work", map[string]ReportedEnv{"KEY": {Ref: goodRef.Ref, Hash: goodHash.Hash}}, false},
		{"neither ref nor hash", "/work", map[string]ReportedEnv{"KEY": {}}, false},
		{"short hash", "/work", map[string]ReportedEnv{"KEY": {Hash: strings.Repeat("a", 63)}}, false},
		{"uppercase hash", "/work", map[string]ReportedEnv{"KEY": {Hash: strings.Repeat("A", 64)}}, false},
		{"non-hex hash", "/work", map[string]ReportedEnv{"KEY": {Hash: strings.Repeat("z", 64)}}, false},
		{"non-ASCII hash", "/work", map[string]ReportedEnv{"KEY": {Hash: strings.Repeat("é", 32)}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := ReportedConfig{Workspace: tc.workspace, Terminal: ReportedTerminal{Env: tc.env}}
			if got := r.Valid(); got != tc.want {
				t.Fatalf("Valid() = %v, want %v", got, tc.want)
			}
		})
	}
	for _, workspace := range []string{"/work", `C:\work`} {
		m := ManagedConfig{Workspace: workspace, Terminal: TerminalConfig{Env: map[string]string{"KEY": "secret", "REF": "${env:HOME}"}}}
		if err := m.Validate(); err != nil || !m.Report().Valid() {
			t.Fatalf("valid configuration does not produce a valid report: %v", err)
		}
	}
}

func TestReportedConfigEqualUsesDiffPathSemantics(t *testing.T) {
	before := ReportedConfig{
		Workspace: `C:\ſrc`,
		Files: FilesConfig{
			AllowedRoots: []string{`C:\Alpha`, `C:\z`}, DenyNames: []string{".Env", "ſecret"},
			DenyPaths: []string{`C:\Data\Σ`}, ReadonlyPaths: []string{`C:\Data\ſ`},
		},
		Terminal: ReportedTerminal{Shell: `C:\Bin\old\..\pwsh.exe`},
	}
	after := ReportedConfig{
		Workspace: `c:\Src`,
		Files: FilesConfig{
			AllowedRoots: []string{`c:\Z`, `c:\alpha`}, DenyNames: []string{"Secret", ".env"},
			DenyPaths: []string{`c:\data\ς`}, ReadonlyPaths: []string{`c:\data\S`},
		},
		Terminal: ReportedTerminal{Shell: `c:\bin\PWSH.exe`},
	}
	testutil.Require(t, before.Valid() && after.Valid(), "test configurations must be valid")
	if got := before.normalized().Terminal.Shell; got != `C:\Bin\pwsh.exe` {
		t.Fatalf("normalized shell = %q", got)
	}
	testutil.Require(t, before.Equal(after) && after.Equal(before), "fold-equivalent reports differ")
	if got := Diff(before, after); len(got) != 0 {
		t.Fatalf("fold-equivalent reports have differences: %+v", got)
	}
	if got := Escalations(before, after); len(got) != 0 {
		t.Fatalf("fold-equivalent reports escalated: %+v", got)
	}

	linux := ReportedConfig{Workspace: "/work", Terminal: ReportedTerminal{Shell: "/bin/./sh"}}
	clean := ReportedConfig{Workspace: "/work", Terminal: ReportedTerminal{Shell: "/bin/sh"}}
	if !linux.Equal(clean) || len(Diff(linux, clean)) != 0 || len(Escalations(linux, clean)) != 0 {
		t.Fatal("lexically equivalent Linux shell paths differ")
	}
}
