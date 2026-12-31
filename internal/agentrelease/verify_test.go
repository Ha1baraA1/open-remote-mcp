package agentrelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func signingPair(t *testing.T) (public, private string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoError(t, err)
	digest := sha256.Sum256(pub)
	if got, want := KeyID(pub), base64.RawURLEncoding.EncodeToString(digest[:6]); got != want {
		t.Fatalf("key ID = %q, want %q", got, want)
	}
	return "ed25519:" + base64.RawURLEncoding.EncodeToString(pub), "ed25519:" + base64.RawURLEncoding.EncodeToString(priv)
}

func TestReleaseClaimFormat(t *testing.T) {
	asset := sampleAsset(sampleAgent)
	assetClaim, err := AssetClaim("v1.2.0", 3, asset)
	wantAsset := "ha1bara-remote-mcp-asset-v1\nversion=v1.2.0\ntunnel_proto=3\nos=linux\narch=amd64\nvariant=standard\nsize=100\nsha256=" + asset.SHA256 + "\n"
	testutil.Requiref(t, err == nil && string(assetClaim) == wantAsset, "asset claim = %q, error = %v", assetClaim, err)
	installer := sampleInstaller()
	installerClaim, err := InstallerClaim("v1.2.0", installer)
	wantInstaller := "ha1bara-remote-mcp-installer-v1\nversion=v1.2.0\nos=windows\narch=arm64\nvariant=standard\nformat=zip\nsize=200\nsha256=" + installer.SHA256 + "\n"
	testutil.Requiref(t, err == nil && string(installerClaim) == wantInstaller, "installer claim = %q, error = %v", installerClaim, err)
}

func TestReleaseSigningAndRotation(t *testing.T) {
	const version = "v1.2.0"
	oldPub, oldPriv := signingPair(t)
	newPub, newPriv := signingPair(t)
	unrelated, _ := signingPair(t)
	signer, err := NewSigner([]string{oldPriv, newPriv})
	testutil.NoError(t, err)
	asset := sampleAsset(sampleAgent)
	asset.Signatures, err = signer.SignAsset(version, 3, asset)
	if err != nil || len(asset.Signatures) != 2 {
		t.Fatalf("signatures = %v, error = %v", asset.Signatures, err)
	}
	installer := sampleInstaller()
	installer.Signatures, err = signer.SignInstaller(version, installer)
	if err != nil || len(installer.Signatures) != 2 {
		t.Fatalf("installer signatures = %v, error = %v", installer.Signatures, err)
	}
	for _, pub := range []string{oldPub, newPub} {
		verifier, err := NewVerifier([]string{pub})
		testutil.NoError(t, err)
		if err := verifier.VerifyAsset(version, 3, asset); err != nil {
			t.Fatalf("dual-signed binary with one supported key: %v", err)
		}
		if err := verifier.VerifyInstaller(version, installer); err != nil {
			t.Fatalf("dual-signed installer with one supported key: %v", err)
		}
	}
	verifier, err := NewVerifier([]string{unrelated})
	testutil.NoError(t, err)
	if err := verifier.VerifyAsset(version, 3, asset); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("unknown key = %v", err)
	}
	verifier, err = NewVerifier([]string{oldPub, newPub})
	testutil.NoError(t, err)
	offer := Offer{
		Version: version, TunnelProto: 3, OS: asset.OS, Arch: asset.Arch, Variant: asset.Variant,
		SHA256: asset.SHA256, Size: asset.Size, Signatures: asset.Signatures,
		URL: "https://mirror.example/v1.2.0/linux/amd64/agent",
	}
	if err := verifier.VerifyOffer(offer); err != nil {
		t.Fatalf("verified claim did not survive the mirror URL change: %v", err)
	}
	for name, change := range map[string]func(*Offer){
		"version":  func(o *Offer) { o.Version = "v1.2.1" },
		"protocol": func(o *Offer) { o.TunnelProto++ },
		"os":       func(o *Offer) { o.OS = "android" },
		"arch":     func(o *Offer) { o.Arch = "arm64" },
		"variant":  func(o *Offer) { o.Variant = "noimage" },
		"size":     func(o *Offer) { o.Size++ },
		"sha256":   func(o *Offer) { o.SHA256 = strings.Repeat("b", 64) },
		"unsigned": func(o *Offer) { o.Signatures = nil },
		"too many": func(o *Offer) { o.Signatures = slices.Repeat(o.Signatures, 3) },
		"corrupt": func(o *Offer) {
			o.Signatures = slices.Clone(o.Signatures)
			for i := range o.Signatures {
				o.Signatures[i].Sig = strings.Repeat("A", 86)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := offer
			change(&got)
			if err := verifier.VerifyOffer(got); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("tampered offer: %v", err)
			}
		})
	}
	installer.Signatures = asset.Signatures
	if err := verifier.VerifyInstaller(version, installer); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("binary signature accepted for installer: %v", err)
	}
}

func TestReleaseVerificationKeys(t *testing.T) {
	old := defaultVerifyKeys
	t.Cleanup(func() { defaultVerifyKeys = old })
	defaultVerifyKeys = ""
	if v, err := NewVerifier(nil); v != nil || err != nil {
		t.Fatalf("unconfigured verifier = %v, error = %v", v, err)
	}
	pub, priv := signingPair(t)
	defaultVerifyKeys = pub
	if v, err := NewVerifier(nil); v == nil || err != nil {
		t.Fatalf("embedded verifier = %v, error = %v", v, err)
	}
	defaultVerifyKeys = ","
	if v, err := NewVerifier(nil); v != nil || err == nil {
		t.Fatalf("invalid embedded verifier = %v, error = %v", v, err)
	}
	if v, err := NewVerifier([]string{pub}); v == nil || err != nil {
		t.Fatalf("configured override = %v, error = %v", v, err)
	}
	for _, keys := range [][]string{{""}, {priv}, {pub, pub}, {pub, pub, pub, pub, pub}} {
		if v, err := NewVerifier(keys); v != nil || err == nil {
			t.Error("accepted invalid verification keys")
		}
	}
	for _, keys := range [][]string{nil, {pub}, {priv, priv}, {priv, priv, priv, priv, priv}} {
		if s, err := NewSigner(keys); s != nil || err == nil {
			t.Error("accepted invalid signing keys")
		}
	}
}
