package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestHubMCPAllowedOriginsRequireExactOrigins(t *testing.T) {
	cfg := HubConfig{
		PublicURL: "https://mcp.example.com", ConsoleOrigin: "https://console.example.com",
		AllowedOrigins: []string{"https://client.example.com", "http://127.0.0.1:8080"},
	}
	testutil.NoError(t, cfg.Validate())
	for _, invalid := range []string{"https://client.example.com/", "https://example.com:", "https://example.com:65536", "https://[invalid]"} {
		cfg.AllowedOrigins[0] = invalid
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allowed_origins") {
			t.Errorf("allowed origin %q validation = %v", invalid, err)
		}
	}
}

func TestAgentSecurityConfiguration(t *testing.T) {
	dir := t.TempDir()
	workspace := filepath.Join(dir, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	base := AgentConfig{Path: filepath.Join(dir, "agent.json"), ManagedConfig: ManagedConfig{Workspace: workspace}, DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect"}
	testutil.NoError(t, base.Validate())
	for _, name := range []string{"unknown_tool", "ping", "list_devices"} {
		c := base
		c.LocalRestrictions = &LocalRestrictions{DenyTools: []string{name}}
		testutil.Requiref(t, c.Validate() != nil, "accepted local_restrictions.deny_tools %q", name)
	}
	for _, name := range []string{"AGENT_TOKEN", "REMOTE_MCP_SECRET", "INVALID=NAME"} {
		c := base
		c.Terminal.Env = map[string]string{name: "secret"}
		testutil.Requiref(t, c.Validate() != nil, "accepted sensitive/invalid terminal.env %q", name)
	}
	c := base
	c.Terminal.Env = map[string]string{"EXPORTED": "prefix-${env:AGENT_TOKEN}-suffix"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "must not reference the Agent token") {
		t.Fatalf("accepted reference to Agent token: %v", err)
	}
	c.Terminal.Env = map[string]string{"EXPORTED": "${env:OTHER_TOKEN}"}
	if err := c.Validate(); err != nil {
		t.Fatalf("rejected unrelated environment reference: %v", err)
	}
	c = base
	c.Path = filepath.Join(workspace, "agent.json")
	testutil.Require(t, c.Validate() != nil, "accepted Agent configuration inside exported workspace")
}

func TestValidateAgentTokenEnvUsesPlatformCaseRules(t *testing.T) {
	for _, tc := range []struct {
		name, workspace, token, key, value string
		windows, rejected                  bool
	}{
		{"Linux exact reference", "/work", "AGENT_TOKEN", "EXPORTED", "${env:AGENT_TOKEN}", false, true},
		{"Linux distinct reference", "/work", "AGENT_TOKEN", "EXPORTED", "${env:agent_token}", false, false},
		{"Windows folded reference", `C:\work`, "AGENT_TOKEN", "EXPORTED", "${env:agent_token}", true, true},
		{"Windows folded override", `C:\work`, "AGENT_TOKEN", "agent_token", "value", true, true},
		{"unrelated reference", `C:\work`, "AGENT_TOKEN", "EXPORTED", "${env:OTHER_TOKEN}", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			managed := ManagedConfig{Workspace: tc.workspace, Terminal: TerminalConfig{Env: map[string]string{tc.key: tc.value}}}
			if err := validateAgentTokenEnv(managed, tc.token, tc.windows); (err != nil) != tc.rejected {
				t.Fatalf("got %v, rejected = %v", err, tc.rejected)
			}
		})
	}
}

func TestAgentAllowedRoots(t *testing.T) {
	home := t.TempDir()
	dev := filepath.Join(home, "dev")
	docs := filepath.Join(home, "Documents", "notes")
	configDir := filepath.Join(home, ".config", "ha1bara-remote-mcp")
	for _, dir := range []string{dev, docs, configDir} {
		testutil.NoError(t, os.MkdirAll(dir, 0700))
	}
	path := filepath.Join(configDir, "agent.json")
	testutil.NoError(t, os.WriteFile(path, []byte("{}"), 0600))
	base := AgentConfig{
		Path: path, ManagedConfig: ManagedConfig{Workspace: home, Files: FilesConfig{AllowedRoots: []string{dev, docs}}},
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("home workspace with XDG config: %v", err)
	}
	sibling := base
	sibling.Workspace = dev
	if err := sibling.Validate(); err != nil {
		t.Fatalf("allowed root outside workspace: %v", err)
	}
	alias := filepath.Join(home, "config-alias")
	testutil.NoError(t, os.Symlink(configDir, alias))
	for _, tc := range []struct {
		name  string
		roots []string
		want  string
	}{
		{"default root contains config", nil, "outside allowed_roots"},
		{"explicit root contains config", []string{dev, configDir}, "outside allowed_roots"},
		{"symlink root contains config", []string{dev, alias}, "outside allowed_roots"},
		{"empty entry", []string{""}, "absolute path"},
		{"relative entry", []string{"dev"}, "absolute path"},
		{"missing entry", []string{filepath.Join(home, "missing")}, "allowed_roots entry"},
		{"file entry", []string{path}, "existing directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Files.AllowedRoots = tc.roots
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
	for _, workspace := range []string{"", "dev", filepath.Join(home, "missing"), path} {
		c := base
		c.Workspace = workspace
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "workspace") {
			t.Errorf("workspace %q: %v", workspace, err)
		}
	}
}

func TestLoadAgentRoleAndMemoryLimit(t *testing.T) {
	dir := t.TempDir()
	workspace := filepath.Join(dir, "workspace")
	testutil.NoError(t, os.Mkdir(workspace, 0700))
	path := filepath.Join(dir, "agent.json")
	encodedWorkspace, err := json.Marshal(workspace)
	testutil.NoError(t, err)
	base := fmt.Sprintf(`"device_id":"pc","token_env":"AGENT_TOKEN","hub_ws_url":"ws://127.0.0.1:8081/agent/connect","workspace":%s`, encodedWorkspace)
	for _, tc := range []struct {
		name   string
		extra  string
		suffix string
		want   string
		limit  int
	}{
		{name: "default"},
		{name: "disabled", extra: `,"memory_limit_mib":-1`, limit: -1},
		{name: "minimum", extra: `,"memory_limit_mib":32`, limit: 32},
		{name: "maximum", extra: `,"memory_limit_mib":4096`, limit: 4096},
		{name: "below range", extra: `,"memory_limit_mib":31`, want: "memory_limit_mib"},
		{name: "above range", extra: `,"memory_limit_mib":4097`, want: "memory_limit_mib"},
		{name: "null limit", extra: `,"memory_limit_mib":null`, want: "memory_limit_mib"},
		{name: "Hub field", extra: `,"public_url":"https://mcp.example.com"`, want: "unknown field"},
		{name: "case-folded duplicate", extra: `,"WORKSPACE":"/var/tmp"`, want: "duplicate JSON field"},
		{name: "nested duplicate", extra: `,"terminal":{"env":{"APP_HOME":"a","APP_HOME":"b"}}`, want: "duplicate JSON field"},
		{name: "trailing object", suffix: ` {}`, want: "single JSON object"},
		{name: "insecure release origin", extra: `,"allowed_release_origins":["http://releases.example.com"]`, want: "allowed_release_origins"},
		{name: "invalid release key", extra: `,"release_verify_keys":["not-a-key"]`, want: "release_verify_keys"},
		{name: "signing env key", extra: `,"terminal":{"env":{"agent_release_signing_keys":"forbidden"}}`, want: "variables are reserved"},
		{name: "Hub env reference", extra: `,"terminal":{"env":{"APP_HOME":"${env:remote_mcp_database_url}"}}`, want: "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "{" + base + tc.extra + "}" + tc.suffix
			testutil.NoError(t, os.WriteFile(path, []byte(body), 0600))
			c, err := LoadAgent(path)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("LoadAgent: got %v, want %q", err, tc.want)
				}
				return
			}
			testutil.NoError(t, err)
			testutil.Requiref(t, filepath.IsAbs(c.Path) && c.MemoryLimitMiB == tc.limit && c.Workspace == workspace, "unexpected role config: %+v", c)
		})
	}
}

func TestLocalRestrictionAskTools(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tools []string
		want  string
	}{
		{name: "sort and deduplicate", tools: []string{"write_file", "read_file", "read_file"}},
		{name: "unknown tool", tools: []string{"ping"}, want: "local_restrictions.ask_tools[0]"},
		{name: "entry cap", tools: slices.Repeat([]string{"read_file"}, MaxManagedList+1), want: "local_restrictions.ask_tools"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restrictions := LocalRestrictions{AskTools: tc.tools}
			err := restrictions.Validate(false)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("Validate: got %v, want %q", err, tc.want)
				}
				return
			}
			testutil.NoError(t, err)
			if got := restrictions.Normalize(false).AskTools; !slices.Equal(got, []string{"read_file", "write_file"}) {
				t.Fatalf("normalized ask tools: %v", got)
			}
		})
	}
}

func TestConsoleConfiguration(t *testing.T) {
	for _, tc := range []struct {
		origin   string
		insecure bool
		valid    bool
	}{
		{"https://mcp-console.example.com", false, true},
		{"http://127.0.0.1:8083", true, true},
		{"http://localhost:8083", true, true},
		{"", false, false},
		{"https://example.com/", false, false},
		{"https://example.com/path", false, false},
		{"https://user@example.com", false, false},
		{"https://example.com:65536", false, false},
		{"https://example.com:", false, false},
		{"https://[invalid]", false, false},
		{"https://example.com?", false, false},
		{"https://example.com#", false, false},
		{"https://*.example.com", false, false},
		{"http://example.com", true, false},
		{"http://127.0.0.1:8083", false, false},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			c := &HubConfig{PublicURL: "https://mcp.example.com", ConsoleOrigin: tc.origin, AllowInsecureLoopback: tc.insecure}
			if err := c.Validate(); (err == nil) != tc.valid {
				t.Fatalf("console origin %q: %v", tc.origin, err)
			}
			if c.Listen.Console != "127.0.0.1:8083" {
				t.Fatalf("unexpected console default %q", c.Listen.Console)
			}
		})
	}
	for _, ws := range []struct {
		url   string
		valid bool
	}{
		{"", true},
		{"wss://agent.example.com/agent/connect", true},
		{"wss://[::1]:65535/agent/connect", true},
		{"wss://agent.example.com:/agent/connect", false},
		{"wss://agent.example.com:0/agent/connect", false},
		{"wss://agent.example.com:65536/agent/connect", false},
		{"wss://[invalid]/agent/connect", false},
		{"ws://127.0.0.1:8081/agent/connect", true},
		{"ws://10.0.0.5:8081/agent/connect", true},
		{"ws://agent.example.com/agent/connect", false},
		{"https://agent.example.com/agent/connect", false},
		{"wss://agent.example.com/other", false},
	} {
		c := &HubConfig{PublicURL: "https://mcp.example.com", ConsoleOrigin: "https://mcp-console.example.com", AgentWSURL: ws.url}
		if err := c.Validate(); (err == nil) != ws.valid {
			t.Fatalf("agent_ws_url %q: %v", ws.url, err)
		}
	}
}
