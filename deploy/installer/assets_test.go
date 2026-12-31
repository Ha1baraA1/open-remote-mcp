package installer

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestRawInstallerReleaseDefaults(t *testing.T) {
	for _, tc := range []struct{ platform, script, schema, protocol string }{
		{"linux", linuxInstaller, "readonly release_schema=", "readonly tunnel_proto="},
		{"darwin", darwinInstaller, "readonly release_schema=", "readonly tunnel_proto="},
		{"windows", windowsInstaller, "$releaseSchema = ", "$tunnelProto = "},
	} {
		t.Run(tc.platform, func(t *testing.T) {
			lines := strings.Split(strings.ReplaceAll(tc.script, "\r\n", "\n"), "\n")
			for _, want := range []string{
				fmt.Sprintf("%s%d # RMCP_INSTALL_RELEASE_SCHEMA", tc.schema, agentrelease.SchemaVersion),
				fmt.Sprintf("%s%d # RMCP_INSTALL_PROTO", tc.protocol, proto.Version),
			} {
				if !slices.Contains(lines, want) {
					t.Errorf("raw installer should declare %q", want)
				}
			}
		})
	}
}

func TestDarwinInstallerRenderAndZshSyntax(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key := "ed25519:" + base64.RawURLEncoding.EncodeToString(pub)
	verifier, err := agentrelease.NewVerifier([]string{key})
	if err != nil {
		t.Fatal(err)
	}
	source, err := agentrelease.NewSource("https://releases.example.test/agent", agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version,
		Verifier:            verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	name, rendered, err := Render("darwin", source)
	if err != nil || name != "install.sh" {
		t.Fatalf("Render(darwin) = (%q, err=%v), want install.sh", name, err)
	}
	if !strings.HasPrefix(rendered, "#!/bin/zsh\n") ||
		!strings.Contains(rendered, "readonly service_unit='com.ha1bara.remote-mcp.agent' # RMCP_INSTALL_SERVICE_UNIT") ||
		!strings.Contains(rendered, "readonly default_verify_keys='"+key+"' # RMCP_INSTALL_KEYS") {
		t.Fatalf("rendered darwin installer missing expected headers or markers")
	}

	zshPath, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh is not installed on this host")
	}
	if out, err := exec.Command(zshPath, "-n", filepath.Join("darwin", "install.sh")).CombinedOutput(); err != nil {
		t.Fatalf("zsh -n darwin/install.sh failed: %v\n%s", err, out)
	}
	if out, err := exec.Command(zshPath, "-n", filepath.Join("..", "..", "scripts", "ci", "verify-macos-cloud.sh")).CombinedOutput(); err != nil {
		t.Fatalf("zsh -n scripts/ci/verify-macos-cloud.sh failed: %v\n%s", err, out)
	}
	cmd := exec.Command(zshPath, "-n")
	cmd.Stdin = strings.NewReader(rendered)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("zsh -n rendered darwin installer failed: %v\n%s", err, out)
	}

	// Guard against GNU-only flags and shell-function/stat regressions on macOS BSD userland.
	if loc := regexp.MustCompile(`(?m)\bchmod\s+[0-7]+\s+--\b`).FindString(rendered); loc != "" {
		t.Errorf("darwin installer uses GNU-only chmod '--' after mode: %q", loc)
	}
	if strings.Contains(rendered, "env -i run_with_timeout") {
		t.Error("darwin installer invokes zsh function run_with_timeout through external env -i")
	}
	if strings.Contains(rendered, "%Lp") {
		t.Error("darwin installer uses stat %%Lp which strips sticky/setid bits (07000)")
	}
	// In zsh, assigning to `path` mutates the tied `PATH` environment variable.
	if loc := regexp.MustCompile(`(?m)^[ \t]*(?:local[ \t]+[^\n#]*\bpath\b|for[ \t]+path[ \t]+in\b|path=)`).FindString(rendered); loc != "" {
		t.Errorf("darwin zsh installer assigns to special tied variable 'path' (clobbers PATH): %q", loc)
	}
}
