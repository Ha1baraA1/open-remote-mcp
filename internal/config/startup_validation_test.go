package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestStartupValidatesBeforeNormalization(t *testing.T) {
	dir := t.TempDir()
	workspace := filepath.Join(dir, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	agent := AgentConfig{
		Path:     filepath.Join(dir, "agent.json"),
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect",
	}
	agent.ManagedConfig = ManagedConfig{Workspace: workspace}
	if err := agent.Validate(); err != nil {
		t.Fatalf("valid startup rejected: %v", err)
	}
	many := func(value string, n int) []string {
		return slices.Repeat([]string{value}, n)
	}
	sep := string(filepath.Separator)
	for _, tc := range []struct {
		name, workspace, field, code string
		files                        FilesConfig
	}{
		{"duplicate roots", workspace, "files.allowed_roots", CodeDuplicate, FilesConfig{AllowedRoots: []string{workspace, workspace + sep + "."}}},
		{"duplicate deny names", workspace, "files.deny_names", CodeDuplicate, FilesConfig{DenyNames: []string{"secret", "secret"}}},
		{"duplicate deny paths", workspace, "files.deny_paths", CodeDuplicate, FilesConfig{DenyPaths: []string{workspace, workspace + sep + "."}}},
		{"duplicate readonly paths", workspace, "files.readonly_paths", CodeDuplicate, FilesConfig{ReadonlyPaths: []string{workspace, workspace + sep + "."}}},
		{"too many roots", workspace, "files.allowed_roots", CodeTooMany, FilesConfig{AllowedRoots: many(workspace, device.MaxAllowedRoots+1)}},
		{"too many deny names", workspace, "files.deny_names", CodeTooMany, FilesConfig{DenyNames: many("secret", MaxManagedList+1)}},
		{"too many deny paths", workspace, "files.deny_paths", CodeTooMany, FilesConfig{DenyPaths: many(workspace, MaxManagedList+1)}},
		{"too many readonly paths", workspace, "files.readonly_paths", CodeTooMany, FilesConfig{ReadonlyPaths: many(workspace, MaxManagedList+1)}},
		{"overlong cleaned path", workspace, "files.allowed_roots[0]", CodeInvalid, FilesConfig{AllowedRoots: []string{workspace + sep + strings.Repeat("x", device.MaxHostPathLength) + sep + ".."}}},
		{"Windows folded roots", `C:\work`, "files.allowed_roots", CodeDuplicate, FilesConfig{AllowedRoots: []string{`C:\ſrc`, `c:/Src`}}},
		{"Windows folded names", `C:\work`, "files.deny_names", CodeDuplicate, FilesConfig{DenyNames: []string{"ſecret", "Secret"}}},
		{"Windows folded deny paths", `C:\work`, "files.deny_paths", CodeDuplicate, FilesConfig{DenyPaths: []string{`C:\Σ`, `c:\ς`}}},
		{"Windows folded readonly paths", `C:\work`, "files.readonly_paths", CodeDuplicate, FilesConfig{ReadonlyPaths: []string{`C:\Data`, `c:\data`}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var verr ValidationError
			c := agent
			c.ManagedConfig = ManagedConfig{Workspace: tc.workspace, Files: tc.files}
			err := c.Validate()
			if !errors.As(err, &verr) || !slices.ContainsFunc(verr, func(e FieldError) bool {
				return e.Field == tc.field && e.Code == tc.code
			}) {
				t.Fatalf("got %v, want %s %s", err, tc.field, tc.code)
			}
		})
	}
}

func TestLoadAgentForManagedRetainsStaticValidation(t *testing.T) {
	base := AgentConfig{
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect",
		ManagedConfig: ManagedConfig{Workspace: filepath.Join(t.TempDir(), "missing")},
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	write := func(c AgentConfig) {
		t.Helper()
		raw, err := json.Marshal(c)
		testutil.NoError(t, err)
		testutil.NoError(t, os.WriteFile(path, raw, 0600))
	}
	write(base)
	if _, err := LoadAgentForManaged(path); err != nil {
		t.Fatalf("missing startup path must be deferred: %v", err)
	}
	if _, err := LoadAgent(path); err == nil {
		t.Fatal("ordinary loading must still require the startup workspace")
	}
	for _, tc := range []struct {
		name, want string
		change     func(*AgentConfig)
	}{
		{"device identity", "device_id", func(c *AgentConfig) { c.DeviceID = "../bad" }},
		{"URL", "hub_ws_url", func(c *AgentConfig) { c.HubWSURL = "invalid" }},
		{"workspace syntax", "workspace", func(c *AgentConfig) { c.Workspace = "relative" }},
		{"duplicate roots", "files.allowed_roots", func(c *AgentConfig) { c.Files.AllowedRoots = []string{c.Workspace, c.Workspace} }},
		{"restriction syntax", "local_restrictions.shells", func(c *AgentConfig) { c.LocalRestrictions = &LocalRestrictions{Shells: []string{"relative"}} }},
		{"token reference", "must not reference", func(c *AgentConfig) { c.Terminal.Env = map[string]string{"OTHER": "${env:AGENT_TOKEN}"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.change(&c)
			write(c)
			if _, err := LoadAgentForManaged(path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadAgentForManaged error = %v, want %q", err, tc.want)
			}
		})
	}
}
