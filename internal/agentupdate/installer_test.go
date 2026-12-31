//go:build linux || windows || darwin

package agentupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const testNonce = "0123456789abcdef0123456789abcdef"

func testInstaller(t *testing.T) *Installer {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bin")
	testutil.NoError(t, os.Mkdir(dir, 0700))
	return testInstallerAt(t, dir)
}

func testState(t *testing.T) (*lockedState, *Installer) {
	t.Helper()
	inst := testInstaller(t)
	state, err := inst.openLockedState(true)
	testutil.NoError(t, err)
	t.Cleanup(state.close)
	return state, inst
}

func testReplacement(t *testing.T) (*lockedState, *Installer, updateRecord) {
	t.Helper()
	state, inst := testState(t)
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	record.Old = testWrite(t, state.candidateExecPath(record.previous()), "old")
	record.New = testWrite(t, inst.path, "new")
	testutil.NoError(t, state.writeRecord(record))
	return state, inst, record
}

func assertRecord(t *testing.T, state *lockedState, want *updateRecord) {
	t.Helper()
	if got, err := state.readRecord(); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("update record = %+v, %v; want %+v", got, err, want)
	}
}

func TestRestoreUsesOnlyRecordedBackup(t *testing.T) {
	state, inst := testState(t)
	if competing, err := inst.openLockedState(true); err == nil {
		competing.close()
		t.Fatal("opened a second update transaction")
	}
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	record.Old = testWrite(t, inst.path, "installed version")
	candidate := state.candidateExecPath(record.candidate())
	record.New = testWrite(t, candidate, "replacement")
	other := updateRecord{Nonce: "another-installation"}
	unrelated := state.candidateExecPath(other.previous())
	testWrite(t, unrelated, "untouched")
	testutil.NoError(t, state.writeRecord(record))
	retain := os.Link
	if runtime.GOOS == "windows" {
		retain = os.Rename
	}
	testutil.NoError(t, retain(inst.path, state.candidateExecPath(record.previous())))
	testutil.NoError(t, os.Rename(candidate, inst.path))
	testutil.NoError(t, state.rollback(record))
	if data, err := os.ReadFile(inst.path); err != nil || string(data) != "installed version" {
		t.Fatalf("restored executable = %q, %v", data, err)
	}
	assertRecord(t, state, nil)
	if data, err := os.ReadFile(unrelated); err != nil || string(data) != "untouched" {
		t.Fatalf("unrelated file changed = %q, %v", data, err)
	}
}

func TestPrepareChecksSignatureAndOriginBeforeIO(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	testutil.NoError(t, err)
	formatKey := func(key []byte) string { return "ed25519:" + base64.RawURLEncoding.EncodeToString(key) }
	verifier, err := agentrelease.NewVerifier([]string{formatKey(pub)})
	testutil.NoError(t, err)
	signer, err := agentrelease.NewSigner([]string{formatKey(priv)})
	testutil.NoError(t, err)
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)
	origins, err := agentrelease.ParseAllowedOrigins([]string{"https://allowed.example"})
	testutil.NoError(t, err)
	asset := agentrelease.Asset{
		OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: agentrelease.DefaultVariant,
		Size: 1, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte{0})),
	}
	const version = "v2.0.0"
	const tunnelProto = 2
	signatures, err := signer.SignAsset(version, tunnelProto, asset)
	testutil.NoError(t, err)
	assetPath := agentrelease.AssetRelPath(asset.OS, asset.Arch, asset.Variant)
	signed := agentrelease.Offer{
		Version: version, TunnelProto: tunnelProto, OS: asset.OS, Arch: asset.Arch, Variant: asset.Variant,
		URL: server.URL + "/" + version + "/" + assetPath, Size: asset.Size, SHA256: asset.SHA256, Signatures: signatures,
	}
	unsigned := signed
	unsigned.Signatures = nil
	wrongProtocol := signed
	wrongProtocol.TunnelProto++
	for _, tt := range []struct {
		name  string
		offer agentrelease.Offer
		want  Reason
	}{
		{"unsigned", unsigned, ReasonSignatureInvalid},
		{"signature covers tunnel protocol", wrongProtocol, ReasonSignatureInvalid},
		{"wrong origin", signed, ReasonInvalidOffer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			base := t.TempDir()
			i := &Installer{
				path: filepath.Join(base, "agent"), statePath: filepath.Join(base, ".agent.update"),
				version: "v1.0.0", variant: agentrelease.DefaultVariant,
				verifier: verifier, origins: origins, client: server.Client(),
			}
			activate, discard, err := i.Prepare(t.Context(), tt.offer)
			if discard != nil {
				discard()
			}
			var failure *Error
			if activate != nil || discard != nil || !errors.As(err, &failure) || failure.Reason != tt.want {
				t.Fatalf("Prepare = %v, want %q with no preparation", err, tt.want)
			}
			if _, err := os.Stat(i.statePath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("invalid offer touched update state: %v", err)
			}
		})
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
}
