//go:build linux && !android

package integration

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

const (
	updateCurrent   = "v0.3.0"
	updateTarget    = "v0.3.1"
	updateUntrusted = "v0.3.2-rc.1"
)

func TestAgentSelfUpdate(t *testing.T) {
	dir := t.TempDir()
	candidate := filepath.Join(dir, "candidate")
	buildUpdateAgent(t, candidate, updateTarget, false)
	binary, err := os.ReadFile(candidate)
	testutil.NoError(t, err)
	trustedKey, trustedSigner := updateSigningKey(t)
	otherKey, otherSigner := updateSigningKey(t)
	files := fstest.MapFS{}
	publishedAt := time.Now().UTC()
	index := agentrelease.Index{Schema: agentrelease.SchemaVersion, GeneratedAt: publishedAt}
	asset := agentrelease.Asset{
		OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: agentrelease.DefaultVariant,
		Path:   agentrelease.AssetRelPath(runtime.GOOS, runtime.GOARCH, agentrelease.DefaultVariant),
		SHA256: fmt.Sprintf("%x", sha256.Sum256(binary)), Size: int64(len(binary)),
	}
	for _, release := range []struct {
		version    string
		prerelease bool
		signer     *agentrelease.Signer
	}{
		{updateTarget, false, trustedSigner},
		{updateUntrusted, true, otherSigner},
	} {
		signed := asset
		signed.Signatures, err = release.signer.SignAsset(release.version, proto.Version, signed)
		testutil.NoError(t, err)
		manifest, err := json.Marshal(agentrelease.Manifest{
			Schema: agentrelease.SchemaVersion, Version: release.version, Commit: strings.Repeat("a", 40),
			PublishedAt: publishedAt, TunnelProto: proto.Version, Assets: []agentrelease.Asset{signed},
		})
		testutil.NoError(t, err)
		manifestPath := release.version + "/release.json"
		files[manifestPath] = &fstest.MapFile{Data: manifest}
		files[release.version+"/"+signed.Path] = &fstest.MapFile{Data: binary}
		index.Releases = append(index.Releases, agentrelease.IndexEntry{
			Version: release.version, PublishedAt: publishedAt, Prerelease: release.prerelease, TunnelProto: proto.Version,
			ManifestPath: manifestPath, ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(manifest)), ManifestSize: int64(len(manifest)),
			Targets: []string{signed.TargetKey()},
		})
	}
	indexBytes, err := json.Marshal(index)
	testutil.NoError(t, err)
	files["index.json"] = &fstest.MapFile{Data: indexBytes}

	static := http.StripPrefix("/releases", http.FileServerFS(files))
	var exposedCredential, fetchedUntrustedAsset atomic.Bool
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Device-Id") != "" {
			exposedCredential.Store(true)
			http.Error(w, "unexpected device credential", http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/releases/"+updateUntrusted+"/"+asset.Path {
			fetchedUntrustedAsset.Store(true)
		}
		static.ServeHTTP(w, r)
	}))
	t.Cleanup(source.Close)
	certPath := filepath.Join(dir, "source-ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: source.Certificate().Raw})
	testutil.NoError(t, os.WriteFile(certPath, cert, 0600))

	for _, scenario := range []struct {
		name     string
		mismatch bool
	}{{"online", false}, {"protocol_mismatch", true}} {
		t.Run(scenario.name, func(t *testing.T) {
			exerciseAgentReplacement(t, source.URL, certPath, trustedKey, otherKey, binary, scenario.mismatch)
		})
	}
	if exposedCredential.Load() {
		t.Error("release source received a device credential")
	}
	if fetchedUntrustedAsset.Load() {
		t.Error("the Agent downloaded an asset signed by an untrusted key")
	}
}

func exerciseAgentReplacement(t *testing.T, sourceURL, certPath, trustedKey, otherKey string, binary []byte, mismatch bool) {
	const id = "upgrade-agent"
	const tokenEnv = "REMOTE_MCP_UPDATE_TEST_TOKEN"
	dir := t.TempDir()
	installDir := filepath.Join(dir, "installed")
	workspace := filepath.Join(dir, "workspace")
	for _, path := range []string{installDir, workspace} {
		testutil.NoError(t, os.Mkdir(path, 0700))
	}
	installed := filepath.Join(installDir, "agent")
	buildUpdateAgent(t, installed, updateCurrent, mismatch)
	testutil.NoError(t, os.Chmod(installed, 0755))
	oldFile, err := os.Stat(installed)
	testutil.NoError(t, err)

	cfg := newHubConfig(t, config.MCPAuthModePATOnly, config.ConsoleAuthModeProxyHeader)
	cfg.AgentReleaseBaseURL = sourceURL + "/releases"
	cfg.AgentReleaseVerifyKeys = []string{trustedKey, otherKey}
	h := prepareHub(t, cfg, dir)
	h.env["REMOTE_MCP_SECRET_ENCRYPTION_KEY"] = testSecret(t)
	h.env["SSL_CERT_FILE"] = certPath
	h.bootstrapProxyAdmin(t, true)
	hub := h.start(t)
	client := &http.Client{Timeout: 5 * time.Second}
	token := createConsoleDevice(t, client, cfg.ConsoleOrigin, id, "Self-update integration agent")

	// Hold the replacement's handshake so it cannot confirm the installation early.
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: cfg.Listen.Agent})
	var connections atomic.Int32
	reconnecting := make(chan struct{})
	allowReconnect := make(chan struct{})
	openReconnect := sync.OnceFunc(func() { close(allowReconnect) })
	defer openReconnect()
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := connections.Add(1)
		if count == 2 {
			close(reconnecting)
		}
		if count > 1 {
			select {
			case <-allowReconnect:
			case <-r.Context().Done():
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(ws.Close)

	agentConfig := writeJSON(t, filepath.Join(dir, "agent.json"), config.AgentConfig{
		DeviceID: id, HubWSURL: "ws" + strings.TrimPrefix(ws.URL, "http") + proto.ConnectPath, TokenEnv: tokenEnv,
		ManagedConfig:     config.ManagedConfig{Workspace: workspace, Terminal: config.TerminalConfig{LoginEnv: new(false)}},
		ReleaseVerifyKeys: []string{trustedKey}, AllowedReleaseOrigins: []string{sourceURL},
	})
	agentEnv := isolatedEnv(map[string]string{
		tokenEnv: token, "SSL_CERT_FILE": certPath, "XDG_STATE_HOME": filepath.Join(dir, "agent-state"),
	})
	agent := startProcess(t, agentEnv, installed, "-config", agentConfig)

	readAgent := func() consoleDevice {
		t.Helper()
		var view consoleInventory
		readConsoleJSON(t, client, cfg.ConsoleOrigin, "/api/devices", &view)
		testutil.Require(t, view.UpdatesConfigured, "Console did not advertise the configured release source")
		return view.device(t, id)
	}

	if mismatch {
		waitFor(t, agent, func() bool { return strings.Contains(agent.logs.String(), "proto_mismatch") })
		waitFor(t, agent, func() bool {
			status := readUpdateAgentStatus(t, installed, agentConfig, agentEnv)
			return status.State == agentconfig.StatusProtoMismatch && status.LastError == "proto_mismatch" && status.ConnID == 0
		})
		d := readAgent()
		testutil.Requiref(t, !d.Online && d.Agent == nil && d.TargetVersion == "", "protocol mismatch acquired a session or update target: %+v", d)
		current, err := os.Stat(installed)
		testutil.Requiref(t, err == nil && os.SameFile(current, oldFile), "incompatible Agent was replaced: %v", err)
		return
	}

	waitFor(t, agent, func() bool {
		d := readAgent()
		return d.Online && d.Agent != nil && d.Agent.Version == updateCurrent && d.Agent.OS == runtime.GOOS &&
			d.Agent.Arch == runtime.GOARCH && d.Agent.Variant == agentrelease.DefaultVariant && d.Agent.CanUpdate
	})
	var catalog struct {
		Versions []struct {
			Version     string                   `json:"version"`
			SelectionID agentrelease.SelectionID `json:"selectionId"`
		} `json:"versions"`
	}
	devicePath := "/api/devices/" + id
	headers := proxyDeviceHeaders(readAgent().Generation)
	readConsoleJSON(t, client, cfg.ConsoleOrigin, devicePath+"/releases", &catalog)
	setTarget := func(version string) {
		t.Helper()
		for _, release := range catalog.Versions {
			if release.Version == version {
				expectConsoleJSON(t, client, http.MethodPut, cfg.ConsoleOrigin, devicePath+"/update-target",
					release, headers, http.StatusOK, nil)
				return
			}
		}
		t.Fatalf("Console did not list version %s", version)
	}
	setTarget(updateUntrusted)
	waitFor(t, agent, func() bool {
		d := readAgent()
		return d.Online && d.Agent != nil && d.Agent.Version == updateCurrent && d.UpdateStatus != nil &&
			d.UpdateStatus.LastAbort != nil && d.UpdateStatus.LastAbort.Version == updateUntrusted &&
			d.UpdateStatus.LastAbort.Stage == "prepare" && d.UpdateStatus.LastAbort.Reason == "signature_invalid"
	})
	if current, err := os.Stat(installed); err != nil || !os.SameFile(current, oldFile) {
		t.Fatalf("agent changed after rejecting an untrusted release: %v", err)
	}
	setTarget(updateTarget)

	waitFor(t, agent, func() bool {
		select {
		case <-reconnecting:
			return true
		default:
			return false
		}
	})
	d := readAgent()
	if d.Agent == nil || d.Agent.Version != updateCurrent || d.TargetVersion != updateTarget {
		t.Fatalf("pre-registration device state = %+v", d)
	}
	if data, err := os.ReadFile(installed); err != nil || !bytes.Equal(data, binary) {
		t.Fatalf("installed Agent does not match the signed release: %v", err)
	}
	testutil.Require(t, hasBinaryLink(t, installDir, oldFile), "previous Agent was removed before the replacement registered")
	openReconnect()
	waitFor(t, agent, func() bool {
		d := readAgent()
		return d.Online && d.Agent != nil && d.Agent.Version == updateTarget &&
			d.TargetVersion == updateTarget && !hasBinaryLink(t, installDir, oldFile)
	})
	if status := readUpdateAgentStatus(t, installed, agentConfig, agentEnv); status.State != agentconfig.StatusConnected ||
		status.ConnID == 0 {
		t.Fatal("successful registration did not persist the confirmation receipt")
	}
	select {
	case <-agent.done:
		t.Fatalf("replacement ended the supervised process: %v", agent.err)
	default:
	}
	agent.stop()
	waitFor(t, hub, func() bool {
		d := readAgent()
		return !d.Online && d.Agent != nil && d.Agent.Version == updateTarget && d.TargetVersion == updateTarget
	})
}

func updateSigningKey(t *testing.T) (string, *agentrelease.Signer) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoError(t, err)
	encode := func(key []byte) string { return "ed25519:" + base64.RawURLEncoding.EncodeToString(key) }
	signer, err := agentrelease.NewSigner([]string{encode(private)})
	testutil.NoError(t, err)
	return encode(pub), signer
}

func buildUpdateAgent(t *testing.T, output, releaseVersion string, mismatch bool) {
	t.Helper()
	const buildinfo = "github.com/Ha1baraA1/open-remote-mcp/internal/buildinfo."
	args := []string{"build", "-race", "-trimpath", "-buildvcs=false", "-ldflags",
		"-s -w -X " + buildinfo + "Version=" + releaseVersion + " -X " + buildinfo + "Commit=" + strings.Repeat("a", 40),
		"-o", output}
	if mismatch {
		// Build a peer with a different protocol generation while keeping the
		// frozen registration envelope and all runtime code intact.
		original, err := filepath.Abs("../internal/tunnel/proto/envelope.go")
		testutil.NoError(t, err)
		source, err := os.ReadFile(original)
		testutil.NoError(t, err)
		current := fmt.Appendf(nil, "const Version = %d\n", proto.Version)
		other := fmt.Appendf(nil, "const Version = %d\n", proto.Version+1)
		testutil.Require(t, bytes.Contains(source, current), "cannot locate the tunnel protocol declaration for the test peer")
		overlayDir := t.TempDir()
		replacement := filepath.Join(overlayDir, "envelope.go")
		testutil.NoError(t, os.WriteFile(replacement, bytes.Replace(source, current, other, 1), 0600))
		overlay := writeJSON(t, filepath.Join(overlayDir, "overlay.json"), struct{ Replace map[string]string }{
			Replace: map[string]string{original: replacement},
		})
		args = append(args, "-overlay", overlay)
	}
	cmd := exec.CommandContext(t.Context(), "go", append(args, "./cmd/agent")...)
	cmd.Dir = ".."
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Agent %s: %v\n%s", releaseVersion, err, output)
	}
}

func readUpdateAgentStatus(t *testing.T, binary, configPath string, env []string) *agentconfig.AgentLocalStatus {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), binary, "status", "-config", configPath, "-json")
	cmd.Env = env
	output, err := cmd.Output()
	testutil.Requiref(t, err == nil, "read replacement Agent status: %v", err)
	var result struct {
		Running bool
		Status  *agentconfig.AgentLocalStatus
	}
	if err := json.Unmarshal(output, &result); err != nil || !result.Running || result.Status == nil {
		t.Fatalf("the replacement Agent has no running status receipt: %v", err)
	}
	return result.Status
}

func hasBinaryLink(t *testing.T, dir string, binary os.FileInfo) bool {
	t.Helper()
	found := false
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if !entry.IsDir() {
			info, err := entry.Info()
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			found = found || os.SameFile(binary, info)
		}
		return nil
	})
	testutil.NoError(t, err)
	return found
}
