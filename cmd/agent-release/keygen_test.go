package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestKeygenProducesUsableEd25519Pair(t *testing.T) {
	var stdout bytes.Buffer
	if code := run(t.Context(), []string{"keygen"}, &stdout, io.Discard); code != 0 {
		t.Fatalf("keygen exit %d", code)
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(strings.TrimSpace(stdout.String()), "\n") {
		name, value, ok := strings.Cut(line, ":")
		testutil.Require(t, ok && values[name] == "", "malformed keygen output")
		values[name] = strings.TrimSpace(value)
	}
	testutil.Require(t, len(values) == 3 && strings.HasPrefix(values["verify_key"], "ed25519:"), "keygen output must contain kid, verify_key, and signing_key")
	public, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(values["verify_key"], "ed25519:"))
	if err != nil || len(public) != ed25519.PublicKeySize || agentrelease.KeyID(public) != values["kid"] {
		t.Fatal("keygen kid does not match an Ed25519 public key")
	}
	signer, err := agentrelease.NewSigner([]string{values["signing_key"]})
	testutil.NoError(t, err)
	verifier, err := loadVerifyKeys(values["verify_key"])
	testutil.NoError(t, err)
	asset := agentrelease.Asset{OS: "linux", Arch: "amd64", Variant: "standard", Size: 1, SHA256: strings.Repeat("a", 64)}
	asset.Signatures, err = signer.SignAsset("v1.2.3", 1, asset)
	testutil.NoError(t, err)
	testutil.NoError(t, verifier.VerifyAsset("v1.2.3", 1, asset))
}
