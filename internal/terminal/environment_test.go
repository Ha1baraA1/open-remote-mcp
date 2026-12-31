package terminal

import (
	"slices"
	"testing"
)

func TestValidateTerminalEnvironment(t *testing.T) {
	for _, test := range []struct {
		name       string
		extra      map[string]string
		posixError bool
		winError   bool
	}{
		{name: "Go settings may be set explicitly", extra: map[string]string{"GOMEMLIMIT": "64MiB", "GOGC": "100", "GOMAXPROCS": "2"}},
		{name: "invalid name", extra: map[string]string{"A-B": ""}, posixError: true, winError: true},
		{name: "NUL in value", extra: map[string]string{"OK": "a\x00b"}, posixError: true, winError: true},
		{name: "token", extra: map[string]string{"AgentToken": "x"}, posixError: true, winError: true},
		{name: "folded token", extra: map[string]string{"AGENTTOKEN": "x"}, winError: true},
		{name: "private deploy variable", extra: map[string]string{"remote_mcp_SETTING": ""}, posixError: true, winError: true},
		{name: "private signer variable", extra: map[string]string{"agent_release_signing_TEST": ""}, posixError: true, winError: true},
		{name: "alternative case", extra: map[string]string{"A": "first", "a": "second"}, winError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if (validateExtraEnv(test.extra, "AgentToken", false) != nil) != test.posixError {
				t.Error("POSIX environment validation did not match contract")
			}
			if (validateExtraEnv(test.extra, "AgentToken", true) != nil) != test.winError {
				t.Error("Windows environment validation did not match contract")
			}
		})
	}
}

func TestTerminalEnvironmentFiltering(t *testing.T) {
	env := []string{"PATH=/bin", "AgentToken=value", "remote_MCP_SERVICE=private",
		"Agent_RELEASE_signing_key=private", "GOMEMLIMIT=128MiB", "GOGC=90", "GOMAXPROCS=4"}
	for _, insensitive := range []bool{false, true} {
		prepared := Prepared{env: baseEnvironment(env[1:], "AgentToken", insensitive)}
		if got := prepared.Environment(); got == nil || len(got) != 0 {
			t.Errorf("expected an explicitly empty filtered environment, got %#v", got)
		}
		if got := baseEnvironment(env, "AgentToken", insensitive); !slices.Equal(got, []string{"PATH=/bin"}) {
			t.Errorf("base environment = %#v", got)
		}
		if got := filterTerminalEnvironment(env, "AgentToken", insensitive); !slices.Equal(got,
			[]string{"PATH=/bin", "GOMEMLIMIT=128MiB", "GOGC=90", "GOMAXPROCS=4"}) {
			t.Errorf("login environment = %#v", got)
		}
	}
}
