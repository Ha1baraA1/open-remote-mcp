package integration

import (
	"encoding/json"
	"flag"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

var legacyBinaries = flag.String("legacy-binaries", "", "directory containing pre-conditional-write hub and agent binaries")

func TestMixedVersionFileWrites(t *testing.T) {
	if *legacyBinaries == "" {
		t.Skip("pass -legacy-binaries with a previous Hub and Agent build")
	}
	for _, legacy := range []string{"agent", "hub"} {
		t.Run("old_"+legacy, func(t *testing.T) {
			// These sequential scenarios replace only one binary in the disposable harness.
			hub, agent := hubBinary, agentBinary
			t.Cleanup(func() { hubBinary, agentBinary = hub, agent })
			previous := func(*testing.T) string { return filepath.Join(*legacyBinaries, legacy) }
			if legacy == "agent" {
				agentBinary = previous
			} else {
				hubBinary = previous
			}
			dir, workspace := t.TempDir(), t.TempDir()
			path := filepath.Join(workspace, "x.txt")
			testutil.NoError(t, os.WriteFile(path, []byte("x=1"), 0600))
			cfg := newHubConfig(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader)
			h := prepareHub(t, cfg, dir)
			h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
			h.bootstrapProxyAdmin(t, true)
			f := productJobFixture{hub: h.start(t), base: cfg.PublicURL, consoleBase: cfg.ConsoleOrigin, client: newBrowser(t)}
			token := createConsoleDevice(t, f.client, f.consoleBase, "agent1", "Mixed versions")
			f.agent = startTestAgent(t, dir, workspace, "agent1", cfg.AgentWSURL, token)
			var issued issuedConsoleSecret
			expectConsoleJSON(t, f.client, http.MethodPost, f.consoleBase, "/api/tokens",
				patInput{Name: "test", ExpiresInDays: 1, DeviceScope: device.AllDevicesScope()},
				proxyConsoleHeaders(true), http.StatusCreated, &issued)
			f.access = claimPAT(t, f.client, f.consoleBase, issued, proxyConsoleHeaders(false)).Token
			waitFor(t, f.agent, func() bool { return deviceOnline(f.client, f.base, f.access, "agent1", true) })
			read, err := callTool(t.Context(), f.client, f.base, f.access, 1, "read_file", map[string]any{"device": "agent1", "path": "x.txt"})
			testutil.NoError(t, err)
			var page struct {
				Content  string
				Revision string `json:"file_revision"`
			}
			testutil.NoError(t, json.Unmarshal(read.Structured, &page))
			if read.IsError || page.Content != "x=1" || (page.Revision == "") != (legacy == "agent") {
				t.Fatalf("mixed-version read: %s", read.Structured)
			}
			for _, tool := range []string{"edit_file", "write_file"} {
				args := map[string]any{"path": "x.txt"}
				if tool == "edit_file" {
					args["old_text"], args["new_text"] = "x=1", "x=2"
				} else {
					args["content"] = "stale"
				}
				if legacy == "agent" {
					args["if_revision"] = "r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
				}
				failure := expectToolFailure(t, f.client, f.base, f.access, 2, tool, args, "")
				testutil.Requiref(t, strings.Contains(failure.Error, "if_revision"), "unexpected %s rejection: %v", tool, failure)
				job := callJob(t, f.client, f.base, f.access, 3, "submit_job", map[string]any{
					"device": "agent1", "tool": tool, "arguments": args,
				})
				receipt := f.waitStatus(t, job.Job.ID, store.JobFailed).Job
				testutil.Requiref(t, strings.Contains(string(receipt.ResultJSON), "if_revision"), "unexpected %s job rejection: %s", tool, receipt.ResultJSON)
				disk, err := os.ReadFile(path)
				testutil.NoError(t, err)
				testutil.Requiref(t, string(disk) == "x=1", "mixed-version write reached disk: %q", disk)
			}
		})
	}
}
