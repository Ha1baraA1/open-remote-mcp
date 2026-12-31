package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestReleaseVerifyAuthenticatesTheSelectedClaim(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(nil)
	testutil.NoError(t, err)
	encodeKey := func(key []byte) string { return "ed25519:" + base64.RawURLEncoding.EncodeToString(key) }
	signer, err := agentrelease.NewSigner([]string{encodeKey(private)})
	testutil.NoError(t, err)
	const version = "v1.2.3"
	asset := agentrelease.Asset{
		OS: runtime.GOOS, Arch: "amd64", Variant: agentrelease.DefaultVariant,
		Path:   agentrelease.AssetRelPath(runtime.GOOS, "amd64", agentrelease.DefaultVariant),
		SHA256: strings.Repeat("a", 64), Size: 147,
	}
	asset.Signatures, err = signer.SignAsset(version, proto.Version, asset)
	testutil.NoError(t, err)
	manifest := agentrelease.Manifest{
		Schema: agentrelease.SchemaVersion, Version: version, Commit: strings.Repeat("b", 40),
		PublishedAt: time.Now().UTC(), TunnelProto: proto.Version, Assets: []agentrelease.Asset{asset},
	}
	path := filepath.Join(t.TempDir(), "release.json")
	write := func() {
		t.Helper()
		data, err := json.Marshal(manifest)
		testutil.NoError(t, err)
		testutil.NoError(t, os.WriteFile(path, data, 0600))
	}
	args := []string{"release", "verify", "-version", version, "-manifest", path, "-arch", "amd64", "-verify-key", encodeKey(pub)}
	var stderr bytes.Buffer
	write()
	if code := run(t.Context(), args, io.Discard, &stderr); code != 0 {
		t.Fatalf("signed release verify = %d, stderr %s", code, &stderr)
	}
	manifest.Assets[0].Size++
	write()
	if code := run(t.Context(), args, io.Discard, &stderr); code != 1 || !strings.Contains(stderr.String(), "signature is invalid") {
		t.Fatalf("tampered release verify = %d, stderr %s", code, &stderr)
	}
}
