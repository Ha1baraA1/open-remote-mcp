package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }
func strPtr(v string) *string { return &v }

func TestLoadAgentCapabilityContract(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	raw, err := json.Marshal(AgentConfig{
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws://127.0.0.1:8081/agent/connect",
		ManagedConfig: ManagedConfig{Workspace: filepath.Join(dir, "workspace")},
		Capabilities: []CapabilityConfig{{
			Name: "diag", Summary: "Run diagnostics", Executable: filepath.Join(dir, "tool.exe"),
			Params: map[string]CapabilityParamSpec{"arg": {Type: "string"}},
			Argv:   []CapabilityArgSpec{{Lit: strPtr("--check")}, {Param: "arg"}},
		}},
	})
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name, from, to, wantError string
		timeout                   int
	}{
		{"omitted timeout", "", "", "", 20},
		{"explicit minimum", `"params":`, `"max_timeout_seconds":1,"require_approval":false,"params":`, "", 1},
		{"zero timeout", `"params":`, `"max_timeout_seconds":0,"params":`, "max_timeout_seconds", 0},
		{"null timeout", `"params":`, `"max_timeout_seconds":null,"params":`, "max_timeout_seconds", 0},
		{"null approval", `"params":`, `"require_approval":null,"params":`, "require_approval", 0},
		{"null environment value", `"params":`, `"env":{"MODE":null},"params":`, "MODE", 0},
		{"null required", `"type":`, `"required":null,"type":`, "required", 0},
		{"null length", `"type":`, `"max_length":null,"type":`, "max_length", 0},
		{"null flag", `"param":`, `"flag":null,"param":`, "flag", 0},
		{"required with default", `"type":`, `"required":true,"default":"private_value","type":`, "default", 0},
		{"empty literal", `"--check"`, `""`, "lit", 0},
		{"invalid regexp", `"type":`, `"pattern":"[private_value","type":`, "pattern", 0},
		{"duplicate enum", `"type":`, `"enum":["private_value","private_value"],"type":`, "enum", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := strings.Replace(string(raw), tc.from, tc.to, 1)
			testutil.NoError(t, os.WriteFile(path, []byte(data), 0600))
			cfg, err := LoadAgentForManaged(path)
			if tc.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantError) || strings.Contains(err.Error(), "private_value") {
					t.Fatalf("expected sanitized %s error, got %v", tc.wantError, err)
				}
				return
			}
			testutil.NoError(t, err)
			if got := cfg.Capabilities[0].EffectiveMaxTimeoutSeconds(); got != tc.timeout {
				t.Fatalf("timeout = %d, want %d", got, tc.timeout)
			}
		})
	}
}

func TestProtectedPathsRejectParentComponents(t *testing.T) {
	for _, tc := range []struct {
		path           string
		windows, valid bool
	}{
		{"/opt/link/../policy", false, false},
		{"/opt/link/..", false, false},
		{`/opt/logs\..\policy`, false, true},
		{"/opt/logs..archive/policy", false, true},
		{`C:\ops\link\..\policy`, true, false},
		{`C:\ops\link/../policy`, true, false},
		{`C:\ops\logs..archive\policy`, true, true},
	} {
		executable := "/opt/diag"
		if tc.windows {
			executable = `C:\ops\diag.exe`
		}
		cap := CapabilityConfig{
			Name: "diag", Summary: "Run diagnostics", Executable: executable, ProtectedPaths: []string{tc.path},
			Argv: []CapabilityArgSpec{{Lit: strPtr(tc.path)}},
		}
		err := ValidateCapabilities([]CapabilityConfig{cap}, "AGENT_TOKEN", tc.windows)
		if (err == nil) != tc.valid || err != nil && !strings.Contains(err.Error(), "protected_paths") {
			t.Errorf("protected path %q: %v, want valid=%t", tc.path, err, tc.valid)
		}
	}
}

func TestValidateCapabilitiesAndArgvExpansion(t *testing.T) {
	caps := []CapabilityConfig{{
		Name:              "k3s_logs",
		Summary:           "Read recent logs from a K3s pod",
		Description:       "Read-only kubectl logs wrapper.",
		Executable:        "/usr/local/bin/kubectl",
		ProtectedPaths:    []string{"/etc/rmcp/kube-readonly.yaml"},
		Cwd:               "/tmp",
		Env:               map[string]string{"KUBECONFIG": "/etc/rmcp/kube-readonly.yaml"},
		MaxTimeoutSeconds: intPtr(30),
		Params: map[string]CapabilityParamSpec{
			"namespace": {Type: "string", Required: true, Pattern: `^[a-z0-9-]+$`, MaxLength: intPtr(63)},
			"pod":       {Type: "string", Required: true, Pattern: `^[a-z0-9.-]+$`, MaxLength: intPtr(128)},
			"tail":      {Type: "integer", Min: int64Ptr(1), Max: int64Ptr(500), Default: json.RawMessage(`100`)},
			"previous":  {Type: "boolean", Default: json.RawMessage(`false`)},
		},
		Argv: []CapabilityArgSpec{
			{Lit: strPtr("logs")},
			{Flag: "-n", Param: "namespace"},
			{Param: "pod"},
			{Flag: "--tail", Param: "tail", Join: "="},
			{Flag: "--previous", Param: "previous"},
		},
	}}
	if err := ValidateCapabilities(caps, "REMOTE_MCP_TOKEN", false); err != nil {
		t.Fatalf("valid capability rejected: %v", err)
	}
	if got := CapabilityParamsSummary(caps[0]); !slices.Equal(got, []string{"namespace", "pod", "tail?", "previous?"}) {
		t.Fatalf("CapabilityParamsSummary = %v", got)
	}

	schemaRaw, err := BuildCapabilityInputSchema(caps[0])
	if err != nil {
		t.Fatalf("BuildCapabilityInputSchema: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaRaw, &schema); err != nil {
		t.Fatalf("schema JSON: %v", err)
	}
	if schema["additionalProperties"] != false {
		t.Fatalf("schema additionalProperties = %v, want false", schema["additionalProperties"])
	}

	argv, err := ValidateAndExpandCapabilityArgs(caps[0], map[string]json.RawMessage{
		"namespace": json.RawMessage(`"prod"`),
		"pod":       json.RawMessage(`"api-0"`),
		"previous":  json.RawMessage(`true`),
	}, false)
	if err != nil {
		t.Fatalf("ValidateAndExpandCapabilityArgs: %v", err)
	}
	wantArgv := []string{"logs", "-n", "prod", "api-0", "--tail=100", "--previous"}
	if !slices.Equal(argv, wantArgv) {
		t.Fatalf("argv = %v, want %v", argv, wantArgv)
	}

	// Leading dash is rejected unless allow_leading_dash is true.
	leadingDashCap := caps[0]
	leadingDashCap.Params = map[string]CapabilityParamSpec{
		"pod": {Type: "string", Required: true},
	}
	leadingDashCap.Argv = []CapabilityArgSpec{{Param: "pod"}}
	if _, err := ValidateAndExpandCapabilityArgs(leadingDashCap, map[string]json.RawMessage{
		"pod": json.RawMessage(`"-evil"`),
	}, false); err == nil {
		t.Fatal("leading dash accepted without allow_leading_dash")
	}
	leadingDashCap.Params["pod"] = CapabilityParamSpec{Type: "string", Required: true, AllowLeadingDash: true}
	if got, err := ValidateAndExpandCapabilityArgs(leadingDashCap, map[string]json.RawMessage{
		"pod": json.RawMessage(`"-ok"`),
	}, false); err != nil || !slices.Equal(got, []string{"-ok"}) {
		t.Fatalf("allow_leading_dash failed: %v, %v", got, err)
	}
}

func TestValidateCapabilitiesWindowsRulesAndRejections(t *testing.T) {
	base := func() CapabilityConfig {
		return CapabilityConfig{
			Name:       "win_task",
			Summary:    "Run fixed Windows helper",
			Executable: `C:\Program Files\Helper\helper.exe`,
			Params: map[string]CapabilityParamSpec{
				"arg": {Type: "string", Required: true},
			},
			Argv: []CapabilityArgSpec{{Param: "arg"}},
		}
	}
	if err := ValidateCapabilities([]CapabilityConfig{base()}, "REMOTE_MCP_TOKEN", true); err != nil {
		t.Fatalf("valid windows .exe rejected: %v", err)
	}
	for _, badExec := range []string{
		`C:\Tools\script.bat`,
		`C:\Tools\script.cmd`,
		`C:\Tools\script.ps1`,
		`C:\Tools\script`,
		`C:\Windows\System32\cmd.exe`,
		`C:\Windows\System32\conhost.exe`,
		`C:\Windows\System32\wscript.exe`,
		`C:\Windows\System32\cscript.exe`,
		`helper.exe`,
	} {
		cfg := base()
		cfg.Executable = badExec
		if err := ValidateCapabilities([]CapabilityConfig{cfg}, "REMOTE_MCP_TOKEN", true); err == nil {
			t.Errorf("windows executable %q unexpectedly accepted", badExec)
		}
	}
	// PowerShell requires -NoProfile and -File pointing at a protected script.
	pwshBad := base()
	pwshBad.Executable = `C:\Program Files\PowerShell\7\pwsh.exe`
	pwshBad.Argv = []CapabilityArgSpec{{Lit: strPtr("-NoProfile")}, {Lit: strPtr("-Command")}, {Param: "arg"}}
	if err := ValidateCapabilities([]CapabilityConfig{pwshBad}, "REMOTE_MCP_TOKEN", true); err == nil {
		t.Fatal("pwsh.exe with -Command unexpectedly accepted")
	}
	pwshGood := base()
	pwshGood.Executable = `C:\Program Files\PowerShell\7\pwsh.exe`
	pwshGood.ProtectedPaths = []string{`C:\ProgramData\rmcp\scripts\task.ps1`}
	pwshGood.Argv = []CapabilityArgSpec{
		{Lit: strPtr("-NoLogo")},
		{Lit: strPtr("-NoProfile")},
		{Lit: strPtr("-NonInteractive")},
		{Lit: strPtr("-File")},
		{Lit: strPtr(`C:\ProgramData\rmcp\scripts\task.ps1`)},
		{Param: "arg"},
	}
	if err := ValidateCapabilities([]CapabilityConfig{pwshGood}, "REMOTE_MCP_TOKEN", true); err != nil {
		t.Fatalf("pwsh.exe with protected -File rejected: %v", err)
	}

	// Path separator and case normalization between -File target and protected_paths.
	pwshSlash := base()
	pwshSlash.Executable = `C:\Program Files\PowerShell\7\pwsh.exe`
	pwshSlash.ProtectedPaths = []string{`C:\ops\restart.ps1`}
	pwshSlash.Argv = []CapabilityArgSpec{
		{Lit: strPtr("-NoLogo")},
		{Lit: strPtr("-nOpRoFiLe")},
		{Lit: strPtr("-ExecutionPolicy")},
		{Lit: strPtr("RemoteSigned")},
		{Lit: strPtr("-Sta")},
		{Lit: strPtr("-File")},
		{Lit: strPtr(`C:/ops/restart.ps1`)},
		{Param: "arg"},
	}
	if err := ValidateCapabilities([]CapabilityConfig{pwshSlash}, "REMOTE_MCP_TOKEN", true); err != nil {
		t.Fatalf("pwsh.exe with normalized forward-slash -File rejected: %v", err)
	}

	// Whitelist rejects all command/encoded/slash/abbreviated switches, dynamic pre--File items, and duplicate -File.
	script := `C:\ProgramData\rmcp\scripts\task.ps1`
	for _, argv := range [][]CapabilityArgSpec{
		{{Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		{{Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Lit: strPtr("-NoProfile")}, {Param: "arg"}},
	} {
		cfg := pwshGood
		cfg.Argv = argv
		if err := ValidateCapabilities([]CapabilityConfig{cfg}, "REMOTE_MCP_TOKEN", true); err == nil || !strings.Contains(err.Error(), "-NoProfile") {
			t.Fatalf("PowerShell missing -NoProfile before -File: %v", err)
		}
		cfg.Executable = `C:\Tools\runner.exe`
		if err := ValidateCapabilityResolvedExecutable(pwshGood.Executable, cfg, true); err == nil || !strings.Contains(err.Error(), "-NoProfile") {
			t.Fatalf("PowerShell alias missing -NoProfile before -File: %v", err)
		}
	}
	badPowerShellArgvs := map[string][]CapabilityArgSpec{
		"script parent component":        {{Lit: strPtr("-File")}, {Lit: strPtr(`C:\ProgramData\rmcp\scripts\other\..\task.ps1`)}, {Param: "arg"}},
		"prefix -co":                     {{Lit: strPtr("-co")}, {Lit: strPtr("whoami")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"prefix -com":                    {{Lit: strPtr("-com")}, {Lit: strPtr("whoami")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"prefix -en":                     {{Lit: strPtr("-en")}, {Lit: strPtr("AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"prefix -enco":                   {{Lit: strPtr("-enco")}, {Lit: strPtr("AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"prefix -encoded":                {{Lit: strPtr("-encoded")}, {Lit: strPtr("AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"colon -c:whoami":                {{Lit: strPtr("-c:whoami")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"colon -e:AAAA":                  {{Lit: strPtr("-e:AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"colon -ec:AAAA":                 {{Lit: strPtr("-ec:AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /e":                       {{Lit: strPtr("/e")}, {Lit: strPtr("AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /ec":                      {{Lit: strPtr("/ec")}, {Lit: strPtr("AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /co":                      {{Lit: strPtr("/co")}, {Lit: strPtr("whoami")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /c:whoami":                {{Lit: strPtr("/c:whoami")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /encodedcommand":          {{Lit: strPtr("/encodedcommand")}, {Lit: strPtr("AAAA")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"abbreviated -f":                 {{Lit: strPtr("-NoLogo")}, {Lit: strPtr("-f")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"abbreviated -fi":                {{Lit: strPtr("-NoLogo")}, {Lit: strPtr("-fi")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /f":                       {{Lit: strPtr("-NoLogo")}, {Lit: strPtr("/f")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"slash /file":                    {{Lit: strPtr("-NoLogo")}, {Lit: strPtr("/file")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"colon -file:path":               {{Lit: strPtr("-NoLogo")}, {Lit: strPtr("-file:" + script)}, {Param: "arg"}},
		"param before -File":             {{Param: "arg"}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}},
		"flag before -File":              {{Flag: "-NoLogo", Param: "arg"}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}},
		"duplicate literal -File":        {{Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"duplicate flag -File":           {{Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Flag: "-File", Param: "arg"}},
		"execution policy missing val":   {{Lit: strPtr("-ExecutionPolicy")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"execution policy invalid val":   {{Lit: strPtr("-ExecutionPolicy")}, {Lit: strPtr("Restricted")}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}, {Param: "arg"}},
		"execution policy dynamic param": {{Lit: strPtr("-ExecutionPolicy")}, {Param: "arg"}, {Lit: strPtr("-File")}, {Lit: strPtr(script)}},
	}
	for name, argv := range badPowerShellArgvs {
		t.Run("pwsh/"+name, func(t *testing.T) {
			cfg := base()
			cfg.Executable = `C:\Program Files\PowerShell\7\pwsh.exe`
			cfg.ProtectedPaths = []string{script}
			cfg.Argv = append([]CapabilityArgSpec{{Lit: strPtr("-NoProfile")}}, argv...)
			if err := ValidateCapabilities([]CapabilityConfig{cfg}, "REMOTE_MCP_TOKEN", true); err == nil {
				t.Fatalf("pwsh.exe case %q unexpectedly accepted", name)
			}
			// A non-pwsh alias resolving to pwsh.exe must enforce the same rules.
			alias := cfg
			alias.Executable = `C:\Tools\runner.exe`
			if err := ValidateCapabilityResolvedExecutable(`C:\Program Files\PowerShell\7\pwsh.exe`, alias, true); err == nil {
				t.Fatalf("resolved pwsh.exe alias case %q unexpectedly accepted", name)
			}
		})
	}

	// Non-pwsh alias resolving to disallowed Windows interpreters or non-.exe must fail.
	for _, resolvedBad := range []string{
		`C:\Windows\System32\cmd.exe`,
		`C:\Windows\System32\conhost.exe`,
		`C:\Windows\System32\wscript.exe`,
		`C:\Windows\System32\cscript.exe`,
		`C:\Tools\script.bat`,
	} {
		cfg := base()
		cfg.Executable = `C:\Tools\runner.exe`
		if err := ValidateCapabilityResolvedExecutable(resolvedBad, cfg, true); err == nil {
			t.Errorf("resolved executable %q unexpectedly accepted", resolvedBad)
		}
	}
	// Non-pwsh alias resolving to pwsh.exe passes when argv obeys the strict -File whitelist.
	aliasGood := pwshSlash
	aliasGood.Executable = `C:\Tools\runner.exe`
	if err := ValidateCapabilities([]CapabilityConfig{aliasGood}, "REMOTE_MCP_TOKEN", true); err != nil {
		t.Fatalf("alias capability config rejected: %v", err)
	}
	if err := ValidateCapabilityResolvedExecutable(`C:\Program Files\PowerShell\7\pwsh.exe`, aliasGood, true); err != nil {
		t.Fatalf("valid alias resolving to pwsh.exe rejected: %v", err)
	}
	// Windows leading slash without pattern/enum/allow_leading_dash is rejected.
	if _, err := ValidateAndExpandCapabilityArgs(base(), map[string]json.RawMessage{
		"arg": json.RawMessage(`"/flag"`),
	}, true); err == nil {
		t.Fatal("windows leading slash accepted without pattern/enum")
	}

	// Token env override/reference, unreferenced param, unknown param, boolean join, control char summary.
	for name, mutate := range map[string]func(*CapabilityConfig){
		"token env override": func(c *CapabilityConfig) { c.Env = map[string]string{"REMOTE_MCP_TOKEN": "x"} },
		"token env ref":      func(c *CapabilityConfig) { c.Env = map[string]string{"FOO": "${env:REMOTE_MCP_TOKEN}"} },
		"unreferenced param": func(c *CapabilityConfig) {
			c.Params["unused"] = CapabilityParamSpec{Type: "boolean"}
		},
		"unknown argv param": func(c *CapabilityConfig) {
			c.Argv = append(c.Argv, CapabilityArgSpec{Param: "missing"})
		},
		"boolean with join": func(c *CapabilityConfig) {
			c.Params["flag"] = CapabilityParamSpec{Type: "boolean"}
			c.Argv = append(c.Argv, CapabilityArgSpec{Flag: "--flag", Param: "flag", Join: "="})
		},
		"multiline summary": func(c *CapabilityConfig) { c.Summary = "line1\nline2" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			mutate(&cfg)
			if err := ValidateCapabilities([]CapabilityConfig{cfg}, "REMOTE_MCP_TOKEN", true); err == nil {
				t.Fatalf("case %q unexpectedly accepted", name)
			}
		})
	}
}

func TestAgentConfigRejectsCapabilityInsideWorkspaceOrAllowedRoots(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "ws")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	insideExec := filepath.Join(workspace, "tool.sh")
	outsideExec := filepath.Join(root, "bin", "tool.sh")
	insideProtected := filepath.Join(workspace, "config.yaml")

	makeCfg := func(execPath string, protected []string) *AgentConfig {
		return &AgentConfig{
			HubWSURL: "wss://hub.example.test/agent/connect",
			DeviceID: "pc-1",
			TokenEnv: "REMOTE_MCP_TOKEN",
			ManagedConfig: ManagedConfig{
				Workspace: workspace,
			},
			Capabilities: []CapabilityConfig{{
				Name:           "diag",
				Summary:        "Run diag",
				Executable:     execPath,
				ProtectedPaths: protected,
				Argv:           []CapabilityArgSpec{{Lit: strPtr("--check")}},
			}},
		}
	}
	if err := makeCfg(insideExec, nil).Validate(); err == nil || !strings.Contains(err.Error(), "isolated") {
		t.Fatalf("executable inside workspace error = %v", err)
	}
	if err := makeCfg(outsideExec, []string{insideProtected}).Validate(); err == nil || !strings.Contains(err.Error(), "isolated") {
		t.Fatalf("protected_path inside workspace error = %v", err)
	}
}
