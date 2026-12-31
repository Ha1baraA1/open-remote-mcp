package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestLocalRestrictionsValidateBoundsAndErrorOrder(t *testing.T) {
	tools := make([]string, MaxManagedList+1)
	for i := range tools {
		tools[i] = "read_file"
	}
	r := &LocalRestrictions{
		RootBoundaries: []string{"bad"}, DenyPaths: []string{"bad"}, ReadonlyPaths: []string{"bad"},
		Shells: []string{"bad"}, DenyNames: []string{"bad/name"}, DenyTools: tools,
	}
	want := []string{
		"local_restrictions.root_boundaries[0]", "local_restrictions.deny_paths[0]",
		"local_restrictions.readonly_paths[0]", "local_restrictions.shells[0]",
		"local_restrictions.deny_names[0]", "local_restrictions.deny_tools",
	}
	for range 20 {
		var verr ValidationError
		if err := r.Validate(false); !errors.As(err, &verr) {
			t.Fatalf("expected validation errors, got %v", err)
		}
		fields := make([]string, len(verr))
		for i, entry := range verr {
			fields[i] = entry.Field
		}
		testutil.Requiref(t, reflect.DeepEqual(fields, want) && verr[len(verr)-1].Code == CodeTooMany, "unexpected ordered errors: %+v", verr)
	}
	if err := (&LocalRestrictions{DenyTools: tools[:MaxManagedList]}).Validate(false); err != nil {
		t.Fatalf("maximum allowed list rejected: %v", err)
	}
}

func TestValidateHostIsolatesWorkspaceAndRoots(t *testing.T) {
	base := t.TempDir()
	workspace, root, control := filepath.Join(base, "workspace"), filepath.Join(base, "root"), filepath.Join(base, "control")
	child := filepath.Join(control, "child")
	for _, dir := range []string{workspace, root, child} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	for _, tc := range []struct {
		name, workspace string
		roots           []string
		wantField       string
	}{
		{"workspace inside control", child, []string{root}, "workspace"},
		{"workspace equals control", control, []string{root}, "workspace"},
		{"root inside control", workspace, []string{child}, "files.allowed_roots"},
		{"root contains control", workspace, []string{base}, "files.allowed_roots"},
		{"implicit root contains control", base, nil, "files.allowed_roots"},
		{"workspace contains control with separate root", base, []string{root}, ""},
		{"disjoint", workspace, []string{root}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := ManagedConfig{Workspace: tc.workspace, Files: FilesConfig{AllowedRoots: tc.roots}}
			err := ValidateHost(m, nil, HostIsolation{Isolated: []string{control}})
			if tc.wantField == "" {
				testutil.Requiref(t, err == nil, "unexpected isolation error: %v", err)
				return
			}
			var verr ValidationError
			if !errors.As(err, &verr) || verr[0].Code != CodeIsolatedPath || verr[0].Field != tc.wantField {
				t.Fatalf("expected %s isolation error, got %v", tc.wantField, err)
			}
		})
	}
	t.Run("root resolves inside control", func(t *testing.T) {
		alias := filepath.Join(base, "alias")
		if err := os.Symlink(child, alias); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		var verr ValidationError
		err := ValidateHost(ManagedConfig{Workspace: workspace, Files: FilesConfig{AllowedRoots: []string{alias}}}, nil, HostIsolation{Isolated: []string{control}})
		testutil.Requiref(t, errors.As(err, &verr) && verr[0].Code == CodeIsolatedPath, "resolved root escaped isolation: %v", err)
		err = ValidateHost(ManagedConfig{Workspace: alias, Files: FilesConfig{AllowedRoots: []string{root}}}, nil, HostIsolation{Isolated: []string{control}})
		if !errors.As(err, &verr) || verr[0].Field != "workspace" || verr[0].Code != CodeIsolatedPath {
			t.Fatalf("resolved workspace escaped isolation: %v", err)
		}
	})
}

func TestValidateAgentIsolatesStateDirectory(t *testing.T) {
	base := t.TempDir()
	configPath, safe := filepath.Join(base, "agent.json"), filepath.Join(base, "workspace")
	stateDir := filepath.Dir(agentconfig.Path(configPath, "pc"))
	for _, dir := range []string{safe, filepath.Join(stateDir, "child")} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	c := AgentConfig{Path: configPath, ManagedConfig: ManagedConfig{Workspace: filepath.Join(stateDir, "child"), Files: FilesConfig{AllowedRoots: []string{safe}}},
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect"}
	var verr ValidationError
	if err := c.Validate(); !errors.As(err, &verr) || verr[0].Field != "workspace" || verr[0].Code != CodeIsolatedPath {
		t.Fatalf("state directory workspace accepted: %v", err)
	}
	c.Workspace, c.Files.AllowedRoots = safe, []string{filepath.Join(stateDir, "child")}
	if err := c.Validate(); !errors.As(err, &verr) || verr[0].Field != "files.allowed_roots" || verr[0].Code != CodeIsolatedPath {
		t.Fatalf("state directory root accepted: %v", err)
	}
}

func TestAgentCapabilitiesStayOutsideWorkspaceWithSeparateRoots(t *testing.T) {
	base := t.TempDir()
	workspace, root := filepath.Join(base, "workspace"), filepath.Join(base, "root")
	for _, dir := range []string{workspace, root} {
		testutil.NoError(t, os.Mkdir(dir, 0700))
	}
	outside, inside := filepath.Join(base, "tool.exe"), filepath.Join(workspace, "tool.exe")
	for _, path := range []string{outside, inside} {
		testutil.NoError(t, os.WriteFile(path, []byte("tool"), 0700))
	}
	c := AgentConfig{
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect",
		Path:          filepath.Join(workspace, "agent.json"),
		ManagedConfig: ManagedConfig{Workspace: workspace, Files: FilesConfig{AllowedRoots: []string{root}}},
		Capabilities: []CapabilityConfig{{
			Name: "tool", Summary: "Run tool", Executable: outside, Argv: []CapabilityArgSpec{{Lit: strPtr("check")}},
		}},
	}
	testutil.NoError(t, c.Validate()) // ordinary control files may still live below the workspace
	check := func(t *testing.T, executable, protected string) {
		t.Helper()
		c.Capabilities[0].Executable = executable
		c.Capabilities[0].ProtectedPaths = []string{protected}
		var verr ValidationError
		if err := c.Validate(); !errors.As(err, &verr) || verr[0].Code != CodeIsolatedPath || verr[0].Field != "workspace" {
			t.Fatalf("executable %q or protected path %q escaped workspace isolation: %v", executable, protected, err)
		}
	}
	check(t, inside, outside)
	check(t, outside, inside)
	t.Run("aliases", func(t *testing.T) {
		inward, outward := filepath.Join(base, "in.exe"), filepath.Join(workspace, "out.exe")
		if err := os.Symlink(inside, inward); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		testutil.NoError(t, os.Symlink(outside, outward))
		for _, path := range []string{inward, outward} {
			check(t, path, outside)
			check(t, outside, path)
		}
	})
}

func TestPinnedHostRechecksIsolationAndBoundaries(t *testing.T) {
	base := t.TempDir()
	workspace := filepath.Join(base, "workspace")
	control := filepath.Join(base, "control")
	root := filepath.Join(control, "child")
	for _, dir := range []string{workspace, root} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	var verr ValidationError
	if err := ValidatePinnedHost(workspace, []string{root}, nil, HostIsolation{Isolated: []string{control}}); !errors.As(err, &verr) || verr[0].Code != CodeIsolatedPath {
		t.Fatalf("pinned root inside control accepted: %v", err)
	}
	if err := ValidatePinnedHost(workspace, []string{root}, &LocalRestrictions{RootBoundaries: []string{workspace}}, HostIsolation{}); !errors.As(err, &verr) || verr[0].Code != CodeOutsideBoundary {
		t.Fatalf("pinned root outside local boundary accepted: %v", err)
	}
	if err := ValidatePinnedHost(workspace, []string{root}, nil, HostIsolation{Reserved: []string{control}}); !errors.As(err, &verr) || verr[0].Code != CodeIsolatedPath {
		t.Fatalf("pinned root inside reserved path accepted: %v", err)
	}
}

func TestReservedPathAllowsAncestors(t *testing.T) {
	base := t.TempDir()
	reserved := filepath.Join(base, ".remote-mcp-run")
	child := filepath.Join(reserved, "child")
	testutil.NoError(t, os.MkdirAll(child, 0700))
	if err := ValidateHost(ManagedConfig{Workspace: base}, nil, HostIsolation{Reserved: []string{reserved}}); err != nil {
		t.Fatalf("reserved path blocked its parent workspace: %v", err)
	}
	for _, m := range []ManagedConfig{
		{Workspace: child},
		{Workspace: base, Files: FilesConfig{AllowedRoots: []string{child}}},
	} {
		var verr ValidationError
		if err := ValidateHost(m, nil, HostIsolation{Reserved: []string{reserved}}); !errors.As(err, &verr) || verr[0].Code != CodeIsolatedPath {
			t.Fatalf("workspace or root inside reserved path accepted: %v", err)
		}
	}
}
