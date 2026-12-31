package config

import (
	"slices"
	"testing"
)

func fields(es []Escalation) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Field)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestEscalations(t *testing.T) {
	base := ManagedConfig{
		Workspace: "/home/a/dev",
		Files: FilesConfig{
			AllowedRoots: []string{"/home/a/dev", "/srv/data"}, DenyNames: []string{".git", ".env"},
			DenyPaths: []string{"/home/a/dev/secrets"}, ReadonlyPaths: []string{"/srv/data"},
		},
		Terminal: TerminalConfig{Shell: "/bin/bash", Env: map[string]string{"A": "1"}},
	}
	mutate := func(f func(*ManagedConfig)) ManagedConfig { m := base.Clone(); f(&m); return m }
	for name, tc := range map[string]struct {
		next ManagedConfig
		want []string
	}{
		"unchanged":              {base, nil},
		"narrowed roots":         {mutate(func(m *ManagedConfig) { m.Files.AllowedRoots = []string{"/home/a/dev"} }), nil},
		"subdirectory root":      {mutate(func(m *ManagedConfig) { m.Files.AllowedRoots = []string{"/home/a/dev/app", "/srv/data"} }), nil},
		"new root":               {mutate(func(m *ManagedConfig) { m.Files.AllowedRoots = append(m.Files.AllowedRoots, "/etc") }), []string{"files.allowed_roots"}},
		"root widened to parent": {mutate(func(m *ManagedConfig) { m.Files.AllowedRoots = []string{"/home/a", "/srv/data"} }), []string{"files.allowed_roots"}},
		"workspace outside":      {mutate(func(m *ManagedConfig) { m.Workspace = "/tmp" }), []string{"workspace"}},
		"workspace inside":       {mutate(func(m *ManagedConfig) { m.Workspace = "/home/a/dev/app" }), nil},
		"deny name dropped":      {mutate(func(m *ManagedConfig) { m.Files.DenyNames = []string{".git"} }), []string{"files.deny_names"}},
		"deny name added":        {mutate(func(m *ManagedConfig) { m.Files.DenyNames = append(m.Files.DenyNames, ".ssh") }), nil},
		"deny path removed":      {mutate(func(m *ManagedConfig) { m.Files.DenyPaths = nil }), []string{"files.deny_paths"}},
		"deny path narrowed":     {mutate(func(m *ManagedConfig) { m.Files.DenyPaths = []string{"/home/a/dev/secrets/keys"} }), []string{"files.deny_paths"}},
		"deny path widened":      {mutate(func(m *ManagedConfig) { m.Files.DenyPaths = []string{"/home/a/dev"} }), nil},
		"readonly dropped":       {mutate(func(m *ManagedConfig) { m.Files.ReadonlyPaths = nil }), []string{"files.readonly_paths"}},
		"readonly upgraded to deny": {mutate(func(m *ManagedConfig) {
			m.Files.ReadonlyPaths, m.Files.DenyPaths = nil, append(m.Files.DenyPaths, "/srv/data")
		}), nil},
		"shell changed": {mutate(func(m *ManagedConfig) { m.Terminal.Shell = "/bin/zsh" }), []string{"terminal.shell"}},
		"shell to auto": {mutate(func(m *ManagedConfig) { m.Terminal.Shell = "" }), []string{"terminal.shell"}},
		"login env enabled": {mutate(func(m *ManagedConfig) {
			f := false
			base2 := base.Clone()
			base2.Terminal.LoginEnv = &f
			_ = base2
			m.Terminal.LoginEnv = nil
		}), nil},
		"env value changed": {mutate(func(m *ManagedConfig) { m.Terminal.Env = map[string]string{"A": "2"} }), []string{"terminal.env"}},
		"env removed":       {mutate(func(m *ManagedConfig) { m.Terminal.Env = nil }), []string{"terminal.env"}},
		"search only":       {mutate(func(m *ManagedConfig) { m.Search.Engine = "native" }), nil},
	} {
		if got := fields(Escalations(base.Report(), tc.next.Report())); !slices.Equal(got, tc.want) {
			t.Errorf("%s: escalations %v, want %v", name, got, tc.want)
		}
	}
	off := mutate(func(m *ManagedConfig) { f := false; m.Terminal.LoginEnv = &f })
	if got := fields(Escalations(off.Report(), base.Report())); !slices.Equal(got, []string{"terminal.login_env"}) {
		t.Errorf("login_env false->true: %v", got)
	}
	if got := Escalations(base.Report(), off.Report()); len(got) != 0 {
		t.Errorf("login_env true->false: %v", got)
	}
	win := ManagedConfig{Workspace: `C:\Users\A\dev`}
	if got := Escalations(win.Report(), ManagedConfig{Workspace: `c:\users\a\dev\app`}.Report()); len(got) != 0 {
		t.Errorf("windows paths compare case-insensitively: %v", got)
	}
}

func TestEscalationsUseEffectiveAllowedRoots(t *testing.T) {
	for _, tc := range []struct {
		name, workspace, previousRoot string
		want                          bool
	}{
		{"clearing child root widens access", "/home/a", "/home/a/sub", true},
		{"clearing covered root does not widen access", "/home/a", "/home", false},
		{"windows clearing child root widens access", `C:\Users\Alice`, `c:\users\alice\sub`, true},
		{"windows clearing covered root does not widen access", `C:\Users\Alice`, `c:\users`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := ManagedConfig{Workspace: tc.workspace, Files: FilesConfig{AllowedRoots: []string{tc.previousRoot}}}
			next := ManagedConfig{Workspace: tc.workspace}
			got := Escalations(prev.Report(), next.Report())
			if tc.want {
				if len(got) != 1 || got[0].Field != "files.allowed_roots" || got[0].Detail != next.Report().Workspace {
					t.Fatalf("got %v, want effective workspace root escalation", got)
				}
			} else if len(got) != 0 {
				t.Fatalf("unexpected escalation: %v", got)
			}
		})
	}
}

func TestDiffHidesEnvironmentValues(t *testing.T) {
	a := ManagedConfig{Workspace: "/w", Terminal: TerminalConfig{Env: map[string]string{"KEEP": "x", "TOKEN": "old-secret", "REF": "${env:HOME}"}}}
	b := ManagedConfig{Workspace: "/w2", Files: FilesConfig{DenyNames: []string{".env"}}, Terminal: TerminalConfig{Env: map[string]string{"KEEP": "x", "TOKEN": "new-secret", "NEW": "${env:USER}"}}}
	changes := Diff(a.Report(), b.Report())
	byField := map[string]Change{}
	for _, c := range changes {
		byField[c.Field] = c
	}
	for _, c := range changes {
		for _, v := range []any{c.Before, c.After} {
			if s, _ := v.(string); s == "old-secret" || s == "new-secret" {
				t.Fatalf("secret leaked in diff: %+v", c)
			}
		}
	}
	if byField["terminal.env.TOKEN"].Op != "change" || byField["terminal.env.NEW"].After != "${env:USER}" || byField["terminal.env.REF"].Op != "remove" ||
		byField["workspace"].After != "/w2" || byField["files.deny_names"].Op != "add" {
		t.Fatalf("unexpected diff: %+v", changes)
	}
	if _, ok := byField["terminal.env.KEEP"]; ok {
		t.Fatal("unchanged variable reported")
	}
}

func TestDiffAndEscalationsUseWindowsSimpleFold(t *testing.T) {
	before := ManagedConfig{
		Workspace: `C:\ſrc`,
		Files: FilesConfig{AllowedRoots: []string{`C:\ſrc`}, DenyNames: []string{"ſecret"},
			DenyPaths: []string{`C:\Data\Σ`}, ReadonlyPaths: []string{`C:\Data\ſ`}},
	}
	after := ManagedConfig{
		Workspace: `c:\Src`,
		Files: FilesConfig{AllowedRoots: []string{`c:\Src`}, DenyNames: []string{"Secret"},
			DenyPaths: []string{`c:\data\ς`}, ReadonlyPaths: []string{`c:\data\S`}},
	}
	if changes := Diff(before.Report(), after.Report()); len(changes) != 0 {
		t.Fatalf("fold-equivalent paths changed: %+v", changes)
	}
	if escalations := Escalations(before.Report(), after.Report()); len(escalations) != 0 {
		t.Fatalf("fold-equivalent paths escalated: %+v", escalations)
	}
}

func TestDarwinDiffAndEscalationsFoldCase(t *testing.T) {
	before := ManagedConfig{
		Workspace: "/Users/alice/ſrc",
		Files: FilesConfig{
			AllowedRoots:  []string{"/Users/alice/ſrc"},
			DenyNames:     []string{"ſecret", ".env"},
			DenyPaths:     []string{"/Users/alice/Data/Keys"},
			ReadonlyPaths: []string{"/Users/alice/Data/ſ"},
		},
		Terminal: TerminalConfig{Shell: "/bin/zsh"},
	}.Report()
	after := ManagedConfig{
		Workspace: "/users/ALICE/Src",
		Files: FilesConfig{
			AllowedRoots:  []string{"/users/ALICE/Src"},
			DenyNames:     []string{"Secret", ".ENV"},
			DenyPaths:     []string{"/users/alice/data/Keys"},
			ReadonlyPaths: []string{"/users/alice/data/S"},
		},
		Terminal: TerminalConfig{Shell: "/BIN/ZSH"},
	}.Report()
	if changes := DiffForPlatform(before, after, "darwin"); len(changes) != 0 {
		t.Fatalf("darwin fold-equivalent paths changed: %+v", changes)
	}
	if escalations := EscalationsForPlatform(before, after, "darwin"); len(escalations) != 0 {
		t.Fatalf("darwin fold-equivalent paths escalated: %+v", escalations)
	}
	if changes := DiffForPlatform(before, after, "linux"); len(changes) == 0 {
		t.Fatal("linux DiffForPlatform ignored case")
	}
}

func TestDiffAndEscalationsKeepLinuxCaseSensitive(t *testing.T) {
	base := ManagedConfig{
		Workspace: "/work",
		Files: FilesConfig{
			AllowedRoots: []string{"/data"}, DenyNames: []string{".env"},
			DenyPaths: []string{"/deny"}, ReadonlyPaths: []string{"/readonly"},
		},
		Terminal: TerminalConfig{Shell: "/bin/sh"},
	}.Report()
	for _, tc := range []struct {
		field  string
		mutate func(*ReportedConfig)
	}{
		{"workspace", func(r *ReportedConfig) { r.Workspace = "/WORK" }},
		{"files.allowed_roots", func(r *ReportedConfig) { r.Files.AllowedRoots = []string{"/DATA"} }},
		{"files.deny_names", func(r *ReportedConfig) { r.Files.DenyNames = []string{".ENV"} }},
		{"files.deny_paths", func(r *ReportedConfig) { r.Files.DenyPaths = []string{"/DENY"} }},
		{"files.readonly_paths", func(r *ReportedConfig) { r.Files.ReadonlyPaths = []string{"/READONLY"} }},
		{"terminal.shell", func(r *ReportedConfig) { r.Terminal.Shell = "/bin/SH" }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			next := base
			tc.mutate(&next)
			if base.Equal(next) || next.Equal(base) {
				t.Fatalf("case-sensitive change to %s compared equal", tc.field)
			}
			if changes := Diff(base, next); !slices.ContainsFunc(changes, func(c Change) bool { return c.Field == tc.field }) {
				t.Fatalf("%s missing from changes: %+v", tc.field, changes)
			}
			if escalations := Escalations(base, next); !slices.ContainsFunc(escalations, func(e Escalation) bool { return e.Field == tc.field }) {
				t.Fatalf("%s missing from escalations: %+v", tc.field, escalations)
			}
		})
	}
}

func TestDiffAcrossPlatformsDoesNotFoldNames(t *testing.T) {
	windows := ManagedConfig{Workspace: `C:\work`, Files: FilesConfig{DenyNames: []string{".Env"}}}.Report()
	linux := ManagedConfig{Workspace: "/work", Files: FilesConfig{DenyNames: []string{".env"}}}.Report()
	for _, tc := range []struct {
		name         string
		before, next ReportedConfig
	}{
		{"Windows to Linux", windows, linux},
		{"Linux to Windows", linux, windows},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if changes := Diff(tc.before, tc.next); !slices.ContainsFunc(changes, func(c Change) bool { return c.Field == "files.deny_names" }) {
				t.Fatalf("case-sensitive name change missing: %+v", changes)
			}
			if escalations := Escalations(tc.before, tc.next); !slices.ContainsFunc(escalations, func(e Escalation) bool { return e.Field == "files.deny_names" }) {
				t.Fatalf("case-sensitive name escalation missing: %+v", escalations)
			}
		})
	}
}

func TestReportedConfigSearchComparisonPreservesOrder(t *testing.T) {
	before := ReportedConfig{Workspace: `C:\work`, Search: SearchConfig{IgnoreRules: []SearchIgnoreRule{
		{Path: "one", Mode: SearchIgnoreRespect}, {Path: "two", Mode: SearchIgnoreSkip},
	}}}
	after := before
	after.Search.IgnoreRules = slices.Clone(before.Search.IgnoreRules)
	slices.Reverse(after.Search.IgnoreRules)
	if before.Equal(after) {
		t.Fatal("search rule order was ignored")
	}
	if changes := Diff(before, after); len(changes) != 1 || changes[0].Field != "search" {
		t.Fatalf("unexpected changes: %+v", changes)
	}
}
