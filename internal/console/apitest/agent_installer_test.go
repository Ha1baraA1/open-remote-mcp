package apitest

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"mime"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestAgentInstallerDownloadUsesAuthenticatedReleaseTrust(t *testing.T) {
	const prefix = "/api/agent/installers/"
	keys := make([]string, 2)
	for i := range keys {
		public, _, err := ed25519.GenerateKey(nil)
		testutil.NoError(t, err)
		keys[i] = "ed25519:" + base64.RawURLEncoding.EncodeToString(public)
	}
	verifier, err := agentrelease.NewVerifier(keys)
	testutil.NoError(t, err)
	source, err := agentrelease.NewSource("https://REGISTRY.example.test:443/repos/stable/", agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version, Verifier: verifier,
	})
	testutil.NoError(t, err)
	f := newFixture(t, func(cfg *console.Config) { cfg.AgentReleases = source })
	anonymous := f.request(http.MethodGet, prefix+"linux", nil, func(r *http.Request) {
		r.Header.Del("Remote-User")
	})
	requireStatus(t, anonymous, http.StatusForbidden)
	testutil.Require(t, anonymous.Header().Get("Content-Disposition") == "", "anonymous request received an attachment")
	requireStatus(t, f.request(http.MethodGet, prefix+"other", nil), http.StatusNotFound)
	checkInstallerAvailability(t, f, true)

	unit, err := os.ReadFile("../../../deploy/installer/linux/ha1bara-remote-mcp-agent.service")
	testutil.NoError(t, err)

	assertDownload := func(platform, filename, expectedURL string) {
		t.Helper()
		w := f.request(http.MethodGet, prefix+platform, nil, asBob)
		requireStatus(t, w, http.StatusOK)
		disposition, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
		if err != nil || disposition != "attachment" || params["filename"] != filename ||
			w.Header().Get("Content-Type") != "application/octet-stream" ||
			w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("invalid attachment headers: %v", w.Header())
		}
		checks := map[string]string{
			"RMCP_INSTALL_SOURCE": "'" + base64.StdEncoding.EncodeToString([]byte(expectedURL)) + "'",
			"RMCP_INSTALL_PROTO":  fmt.Sprintf("%d", proto.Version),
		}
		switch platform {
		case "linux":
			checks["RMCP_INSTALL_SERVICE_UNIT"] = "'" + base64.StdEncoding.EncodeToString(unit) + "'"
		case "darwin":
			checks["RMCP_INSTALL_SERVICE_UNIT"] = "'com.ha1bara.remote-mcp.agent'"
		}
		var keysLine string
		for _, line := range strings.Split(w.Body.String(), "\n") {
			assignment, marker, ok := strings.Cut(line, " # RMCP_INSTALL_")
			if !ok {
				continue
			}
			switch marker {
			case "KEYS":
				_, value, found := strings.Cut(assignment, "'")
				testutil.Requiref(t, found && strings.HasSuffix(value, "'"), "invalid key assignment: %q", assignment)
				keysLine = strings.TrimSuffix(value, "'")
			default:
				key := "RMCP_INSTALL_" + marker
				if value, exists := checks[key]; exists {
					testutil.Requiref(t, strings.HasSuffix(assignment, value), "installer default %s = %q, want %q", key, assignment, value)
					delete(checks, key)
				}
			}
		}
		if len(checks) != 0 || !slices.Equal(slices.Sorted(strings.SplitSeq(keysLine, ",")), slices.Sorted(slices.Values(keys))) {
			t.Fatalf("missing trusted installation settings: %v; keys %q", checks, keysLine)
		}
		head := f.request(http.MethodHead, prefix+platform, nil)
		requireStatus(t, head, http.StatusOK)
		if head.Body.Len() != 0 || head.Header().Get("Content-Length") != fmt.Sprint(w.Body.Len()) {
			t.Fatalf("HEAD does not describe the installer: %v", head.Header())
		}
	}
	assertDownload("linux", "install.sh", "https://registry.example.test/repos/stable")
	assertDownload("darwin", "install.sh", "https://registry.example.test/repos/stable")
	assertDownload("windows", "Install-AgentTask.ps1", "https://registry.example.test/repos/stable")

	const override = "https://registry.example.test/repos/canary"
	requireStatus(t, f.json(http.MethodPatch, "/api/admin/settings", map[string]string{"agentReleaseUrl": override}, confirmReauth), http.StatusOK)
	assertDownload("darwin", "install.sh", override)
	assertDownload("windows", "Install-AgentTask.ps1", override)
}

func TestAgentInstallerRequiresConfiguredReleaseTrust(t *testing.T) {
	source, err := agentrelease.NewSource("https://registry.example.test", agentrelease.SourceOptions{
		ExpectedTunnelProto: proto.Version,
	})
	testutil.NoError(t, err)
	for name, configured := range map[string]*agentrelease.Source{"no_source": nil, "no_verification_keys": source} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, func(cfg *console.Config) { cfg.AgentReleases = configured })
			checkInstallerAvailability(t, f, false)
			w := f.request(http.MethodGet, "/api/agent/installers/linux", nil)
			requireStatus(t, w, http.StatusServiceUnavailable)
			testutil.Require(t, w.Header().Get("Content-Disposition") == "", "installer returned without release trust")
		})
	}
}

func checkInstallerAvailability(t *testing.T, f *fixture, want bool) {
	t.Helper()
	w := f.request(http.MethodGet, "/api/devices", nil)
	data := decodeJSON[struct {
		Available bool `json:"installerDownloadAvailable"`
	}](t, w, http.StatusOK)
	if data.Available != want {
		t.Fatalf("unexpected installer availability: %s", w.Body.String())
	}
}
