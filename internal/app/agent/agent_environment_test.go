//go:build linux || windows || darwin

package agent

import (
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func testFileExecutor(t *testing.T, cfg executor.Config) *executor.Executor {
	t.Helper()
	files, err := executor.New(cfg, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = files.Close() })
	return files
}

func checkFileAccess(t *testing.T, files *executor.Executor, path string, wantDenied bool) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"path": path})
	testutil.NoError(t, err)
	got := files.Execute(t.Context(), device.ExecRequest{Name: "read_file", Args: raw})
	testutil.Requiref(t, got.IsError == wantDenied, "read %q: got %+v, want denied = %t", path, got, wantDenied)
}

func TestAgentRestartArgsPreserveManagedMode(t *testing.T) {
	const configPath = "/path with spaces/agent.json"
	for _, ignore := range []bool{false, true} {
		flags := flag.NewFlagSet("agent", flag.ContinueOnError)
		path := flags.String("config", "", "")
		gotIgnore := flags.Bool("ignore-managed", false, "")
		testutil.NoError(t, flags.Parse(agentRestartArgs(configPath, ignore)[1:]))
		if *path != configPath || *gotIgnore != ignore || flags.NArg() != 0 {
			t.Fatalf("restart arguments lost configuration or managed mode: path=%q ignore=%v remaining=%v", *path, *gotIgnore, flags.Args())
		}
	}
}

func TestAgentEnvironmentRejectsHubSecretsAndKeepsCustomToken(t *testing.T) {
	secrets := []string{
		"REMOTE_MCP_OAUTH_KEY", "REMOTE_MCP_OAUTH_KEY_PREVIOUS", "REMOTE_MCP_TEST_POSTGRES", "REMOTE_MCP_SECRET_ENCRYPTION_KEY_PREVIOUS",
		"REMOTE_MCP_TOKEN", "REMOTE_MCP_CUSTOM_OTHER", "remote_mcp_lowercase", "AGENT_RELEASE_SIGNING_KEYS", "agent_release_signing_custom",
	}
	const tokenName = "REMOTE_MCP_CUSTOM_AGENT_TOKEN"
	for _, name := range secrets {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "secret")
			if err := validateAgentEnvironment(tokenName); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("environment check = %v, want a redacted error identifying %s", err, name)
			}
		})
	}
	t.Run("dynamic OIDC secret", func(t *testing.T) {
		const credential = "test-value-to-redact"
		t.Setenv("REMOTE_MCP_OIDC_SECRET_PROVIDER_TEST", credential)
		if err := validateAgentEnvironment(tokenName); err == nil || strings.Contains(err.Error(), credential) {
			t.Fatal("expected a redacted error for an inherited provider credential")
		}
	})

	token := strings.Repeat("x", 32)
	t.Setenv(tokenName, token)
	if err := validateAgentEnvironment(tokenName); err != nil {
		t.Fatalf("custom token rejected: %v", err)
	}
	got, err := takeAgentToken(tokenName)
	testutil.Requiref(t, err == nil && got == token && os.Getenv(tokenName) == "", "custom token was not consumed and removed from the environment: %v", err)
}

func TestTerminalEnvCannotReferenceControlVariables(t *testing.T) {
	const name = "AGENT_TOKEN"
	for _, blocked := range []string{name, "remote_mcp_custom", "agent_release_signing_custom"} {
		t.Setenv(blocked, "must-not-reach-terminal")
		if _, ok := envLookup(name, false)(blocked); ok {
			t.Errorf("terminal environment exposed %s", blocked)
		}
	}
}
