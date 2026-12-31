package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/macho"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestBuildStagesSignedReleaseMatrix(t *testing.T) {
	spec := buildTestSpec(t)
	oldPub, oldKey := buildTestKeys(1)
	newPub, newKey := buildTestKeys(2)
	signer, err := agentrelease.NewSigner([]string{oldKey, newKey})
	testutil.NoError(t, err)
	oldVerifier := buildTestVerifier(t, oldPub)
	newVerifier := buildTestVerifier(t, newPub)
	compile := func(_ context.Context, target buildTarget, program, path string) error {
		build := target.os + "/" + target.arch
		if program == recoveryProgram {
			build = "recovery/" + build
		}
		return os.WriteFile(path, []byte(build), 0o755)
	}
	testutil.NoError(t, buildRelease(t.Context(), spec, signer, newVerifier, compile))
	raw := mustReadBuildTestFile(t, filepath.Join(spec.out, "release.json"))
	m, err := agentrelease.ParseManifest(raw, spec.version)
	testutil.NoError(t, err)
	if m.Commit != spec.commit || !m.PublishedAt.Equal(spec.releasedAt) || m.TunnelProto != proto.Version {
		t.Fatalf("release header = %#v", m)
	}
	paths := make([]string, 0, len(m.Assets))
	for _, asset := range m.Assets {
		paths = append(paths, asset.Path)
		binary := mustReadBuildTestFile(t, filepath.Join(spec.out, filepath.FromSlash(asset.Path)))
		if string(binary) != asset.OS+"/"+asset.Arch || fmt.Sprintf("%x", sha256.Sum256(binary)) != asset.SHA256 || int64(len(binary)) != asset.Size {
			t.Fatalf("asset declaration disagrees with %s bytes", asset.Path)
		}
		for _, v := range []*agentrelease.Verifier{oldVerifier, newVerifier} {
			if err := v.VerifyAsset(m.Version, m.TunnelProto, asset); err != nil {
				t.Errorf("verify %s: %v", asset.Path, err)
			}
		}
	}
	want := []string{
		"linux/amd64/agent", "linux/arm64/agent",
		"darwin/amd64/agent", "darwin/arm64/agent",
		"windows/amd64/agent.exe", "windows/arm64/agent.exe",
		"android/arm64/agent",
	}
	testutil.Requiref(t, slices.Equal(paths, want), "asset paths = %v, want %v", paths, want)
	if len(m.Installers) != 2 || m.Installers[0].Path != "windows/amd64/agent.zip" || m.Installers[1].Path != "windows/arm64/agent.zip" {
		t.Fatalf("Windows installers = %#v", m.Installers)
	}
	for _, installer := range m.Installers {
		for _, v := range []*agentrelease.Verifier{oldVerifier, newVerifier} {
			if err := v.VerifyInstaller(m.Version, installer); err != nil {
				t.Errorf("verify %s: %v", installer.Path, err)
			}
		}
		archivePath := filepath.Join(spec.out, filepath.FromSlash(installer.Path))
		archive := mustReadBuildTestFile(t, archivePath)
		if fmt.Sprintf("%x", sha256.Sum256(archive)) != installer.SHA256 || int64(len(archive)) != installer.Size {
			t.Fatalf("installer declaration disagrees with %s bytes", installer.Path)
		}
		checkWindowsBuildArchive(t, archivePath, installer.Arch)
	}
	testutil.NoError(t, buildRelease(t.Context(), spec, signer, newVerifier, compile))
	if after := mustReadBuildTestFile(t, filepath.Join(spec.out, "release.json")); !bytes.Equal(after, raw) {
		t.Fatal("repeating a build with the same inputs changed the manifest")
	}
}

func TestBuildRejectsUnverifiedReplacement(t *testing.T) {
	spec := buildTestSpec(t)
	public, private := buildTestKeys(1)
	untrusted, _ := buildTestKeys(2)
	trustedVerifier := buildTestVerifier(t, public)
	untrustedVerifier := buildTestVerifier(t, untrusted)
	signer, err := agentrelease.NewSigner([]string{private})
	testutil.NoError(t, err)
	compile := func(_ context.Context, _ buildTarget, _, path string) error {
		return os.WriteFile(path, []byte(spec.version), 0o755)
	}
	testutil.NoError(t, buildRelease(t.Context(), spec, signer, trustedVerifier, compile))
	want := spec.version
	spec.version = "v2.0.0"
	if err := buildRelease(t.Context(), spec, signer, untrustedVerifier, compile); !errors.Is(err, agentrelease.ErrSignatureInvalid) {
		t.Fatalf("build with unrelated verification key = %v", err)
	}
	raw := mustReadBuildTestFile(t, filepath.Join(spec.out, "release.json"))
	m, err := agentrelease.ParseManifest(raw, want)
	testutil.NoError(t, err)
	if err := verifyReleaseFiles(spec.out, m, trustedVerifier); err != nil {
		t.Fatalf("previous build became invalid: %v", err)
	}
}

func TestBuildArgumentsAndSecrets(t *testing.T) {
	t.Setenv("AGENT_RELEASE_VERIFY_KEYS", "")
	t.Setenv("AGENT_RELEASE_SIGNING_KEYS", "")
	for _, tc := range []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"build"}, 2, "--version"},
		{[]string{"build", "--version", "v1.2.3", "--out", ""}, 2, "--out"},
		{[]string{"build", "--version", "v1.2.3"}, 1, "AGENT_RELEASE_VERIFY_KEYS"},
		{[]string{"build", "--version", "v1.2.3", "--verify-keys", "malformed"}, 1, "invalid agent release verification key"},
	} {
		var stderr bytes.Buffer
		if code := run(t.Context(), tc.args, io.Discard, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.msg) {
			t.Errorf("run %v: code=%d stderr=%q", tc.args, code, &stderr)
		}
	}
	got := buildEnvironment([]string{
		"GoProxy=https://example.test", "AGENT_RELEASE_SIGNING_KEYS=secret", "agent_release_signing_OTHER=secret",
		"AGENT_RELEASE_PUBLISH_TOKEN=secret", "AGENT_RELEASE_VERIFY_KEYS=public", "PATH=/bin",
	})
	if !slices.Equal(got, []string{"GoProxy=https://example.test", "AGENT_RELEASE_VERIFY_KEYS=public", "PATH=/bin"}) {
		t.Fatal("build subprocess environment did not retain only public release configuration")
	}
}

func buildTestSpec(t *testing.T) buildSpec {
	t.Helper()
	parent := t.TempDir()
	scripts := filepath.Join(parent, "windows")
	testutil.NoError(t, os.Mkdir(scripts, 0o755))
	for _, name := range []string{"Install-AgentTask.ps1", "Start-Agent.ps1", "SupervisorJob.cs"} {
		body := name
		if name == "Install-AgentTask.ps1" {
			body = fmt.Sprintf("$defaultReleaseBase64 = 'local-default' # RMCP_INSTALL_SOURCE\n"+
				"$defaultVerifyKeys = 'local-default' # RMCP_INSTALL_KEYS\n"+
				"$releaseSchema = %d # RMCP_INSTALL_RELEASE_SCHEMA\n"+
				"$tunnelProto = %d # RMCP_INSTALL_PROTO\n", agentrelease.SchemaVersion+1, proto.Version+1)
		}
		testutil.NoError(t, os.WriteFile(filepath.Join(scripts, name), []byte(body), 0o644))
	}
	return buildSpec{version: "v1.2.3-rc.10", commit: strings.Repeat("ab", 20), releasedAt: time.Unix(1, 0).UTC(),
		out: filepath.Join(parent, "release"), windowsDir: scripts}
}

func buildTestKeys(seed byte) (string, string) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return "ed25519:" + base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)),
		"ed25519:" + base64.RawURLEncoding.EncodeToString(private)
}

func buildTestVerifier(t *testing.T, public string) *agentrelease.Verifier {
	t.Helper()
	v, err := loadVerifyKeys(public)
	testutil.NoError(t, err)
	return v
}

func mustReadBuildTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	testutil.NoError(t, err)
	return data
}

func checkWindowsBuildArchive(t *testing.T, path, arch string) {
	t.Helper()
	archive, err := zip.OpenReader(path)
	testutil.NoError(t, err)
	defer archive.Close()
	want := map[string]string{
		"ha1bara-remote-mcp-agent.exe":          "windows/" + arch,
		"ha1bara-remote-mcp-agent-recovery.exe": "recovery/windows/" + arch,
		"Install-AgentTask.ps1": "$defaultReleaseBase64 = '' # RMCP_INSTALL_SOURCE\n" +
			"$defaultVerifyKeys = '' # RMCP_INSTALL_KEYS\n" +
			fmt.Sprintf("$releaseSchema = %d # RMCP_INSTALL_RELEASE_SCHEMA\n"+
				"$tunnelProto = %d # RMCP_INSTALL_PROTO\n", agentrelease.SchemaVersion, proto.Version),
		"Start-Agent.ps1":  "Start-Agent.ps1",
		"SupervisorJob.cs": "SupervisorJob.cs",
	}
	for _, file := range archive.File {
		expected, ok := want[file.Name]
		if !ok {
			t.Fatalf("unexpected archive entry %s", file.Name)
		}
		delete(want, file.Name)
		r, err := file.Open()
		testutil.NoError(t, err)
		data, err := io.ReadAll(r)
		if err := errors.Join(err, r.Close()); err != nil || string(data) != expected {
			t.Fatalf("malformed archive entry %s: %v", file.Name, err)
		}
	}
	testutil.Requiref(t, len(want) == 0, "missing archive entries: %v", want)
}

func TestBuildDarwinMachOAndAdHocCodeSignature(t *testing.T) {
	const lcCodeSignature uint32 = 0x1d
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	testutil.NoError(t, err)
	pub, _ := buildTestKeys(7)
	spec := buildSpec{
		version:    "v1.2.3",
		commit:     strings.Repeat("cd", 20),
		releasedAt: time.Unix(1, 0).UTC(),
		out:        t.TempDir(),
	}
	wd, err := os.Getwd()
	testutil.NoError(t, err)
	testutil.NoError(t, os.Chdir(repoRoot))
	t.Cleanup(func() { _ = os.Chdir(wd) })

	for _, tc := range []struct {
		arch            string
		wantCPU         macho.Cpu
		requireCodeSign bool
	}{
		{"arm64", macho.CpuArm64, true},
		{"amd64", macho.CpuAmd64, false},
	} {
		t.Run(tc.arch, func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "agent-darwin-"+tc.arch)
			err := buildProgram(t.Context(), spec, pub, buildTarget{os: "darwin", arch: tc.arch}, agentProgram, out, io.Discard, os.Stderr)
			testutil.NoError(t, err)
			f, err := macho.Open(out)
			testutil.NoError(t, err)
			defer f.Close()
			if f.Cpu != tc.wantCPU || f.Type != macho.TypeExec {
				t.Fatalf("darwin/%s Mach-O cpu=%v type=%v, want cpu=%v TypeExec", tc.arch, f.Cpu, f.Type, tc.wantCPU)
			}
			hasCodeSign := false
			for _, load := range f.Loads {
				raw := load.Raw()
				if len(raw) >= 4 && binary.LittleEndian.Uint32(raw[:4]) == lcCodeSignature {
					hasCodeSign = true
					break
				}
			}
			if tc.requireCodeSign && !hasCodeSign {
				t.Fatalf("darwin/%s Mach-O missing LC_CODE_SIGNATURE (0x1d); Apple Silicon requires ad-hoc code signature", tc.arch)
			}
		})
	}
}
