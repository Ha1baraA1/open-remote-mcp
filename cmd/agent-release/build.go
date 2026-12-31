package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

const (
	modulePath      = "github.com/Ha1baraA1/open-remote-mcp"
	agentProgram    = "./cmd/agent"
	recoveryProgram = "./cmd/agent-recovery"
)

type buildTarget struct {
	os   string
	arch string
}

var releaseTargets = [...]buildTarget{
	{"linux", "amd64"},
	{"linux", "arm64"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
	{"windows", "amd64"},
	{"windows", "arm64"},
	{"android", "arm64"},
}

type buildSpec struct {
	version    string
	commit     string
	releasedAt time.Time
	out        string
	windowsDir string
}

func runBuild(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := releaseFlags("build", stderr)
	version := flags.String("version", "", "release version (v-prefixed SemVer, required)")
	out := flags.String("out", "release", "staging directory")
	verifyKeys := flags.String("verify-keys", os.Getenv("AGENT_RELEASE_VERIFY_KEYS"), "comma-separated Ed25519 public keys to embed")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if !agentrelease.ValidVersion(*version) || *out == "" {
		return fmt.Errorf("%w: --version must be valid v-prefixed SemVer and --out must name a directory", errUsage)
	}
	verifier, err := loadVerifyKeys(*verifyKeys)
	if err != nil {
		return err
	}
	signingKeys := os.Getenv("AGENT_RELEASE_SIGNING_KEYS")
	if signingKeys == "" {
		return errors.New("configure AGENT_RELEASE_SIGNING_KEYS to sign the release")
	}
	signer, err := agentrelease.NewSigner(strings.Split(signingKeys, ","))
	if err != nil {
		return err
	}
	commit, releasedAt, err := releaseRevision(ctx)
	if err != nil {
		return err
	}
	spec := buildSpec{
		version: *version, commit: commit, releasedAt: releasedAt, out: *out,
		windowsDir: filepath.Join("deploy", "installer", "windows"),
	}
	compile := func(ctx context.Context, target buildTarget, program, binary string) error {
		fmt.Fprintf(stdout, "Building %s for %s/%s\n", filepath.Base(program), target.os, target.arch)
		return buildProgram(ctx, spec, *verifyKeys, target, program, binary, stdout, stderr)
	}
	if err := buildRelease(ctx, spec, signer, verifier, compile); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Built %s\n", filepath.Join(*out, manifestName))
	return nil
}

func releaseRevision(ctx context.Context) (string, time.Time, error) {
	cmd := exec.CommandContext(ctx, "git", "show", "--no-show-signature", "-s", "--format=%H%n%cI", "HEAD")
	cmd.Env = buildEnvironment(os.Environ())
	raw, err := cmd.Output()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("read source revision: %w", err)
	}
	commit, timestamp, _ := strings.Cut(strings.TrimSpace(string(raw)), "\n")
	decoded, hashErr := hex.DecodeString(commit)
	if hashErr != nil || len(decoded) != 20 || hex.EncodeToString(decoded) != commit {
		return "", time.Time{}, errors.New("source revision must be a 40-digit lowercase Git commit ID")
	}
	// Use the source timestamp so re-building a release can reproduce its manifest.
	releasedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(timestamp))
	if err != nil || releasedAt.IsZero() {
		return "", time.Time{}, errors.New("source commit timestamp is invalid")
	}
	return commit, releasedAt.UTC(), nil
}

func buildProgram(ctx context.Context, spec buildSpec, verifyKeys string, target buildTarget, program, binary string, stdout, stderr io.Writer) error {
	ldflags := "-s -w"
	if program == agentProgram {
		ldflags += " -X " + modulePath + "/internal/buildinfo.Version=" + spec.version +
			" -X " + modulePath + "/internal/buildinfo.Commit=" + spec.commit +
			" -X " + modulePath + "/internal/buildinfo.Variant=" + agentrelease.DefaultVariant +
			" -X " + modulePath + "/internal/agentrelease.defaultVerifyKeys=" + verifyKeys
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags="+ldflags, "-o", binary, program)
	cmd.Env = append(buildEnvironment(os.Environ()), "CGO_ENABLED=0", "GOOS="+target.os, "GOARCH="+target.arch)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	return cmd.Run()
}

func buildEnvironment(environ []string) []string {
	filtered := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(key)
		if !strings.HasPrefix(upper, "AGENT_RELEASE_SIGNING_") && upper != "AGENT_RELEASE_PUBLISH_TOKEN" {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func buildRelease(ctx context.Context, spec buildSpec, signer *agentrelease.Signer, verifier *agentrelease.Verifier,
	compile func(context.Context, buildTarget, string, string) error) error {
	out, err := filepath.Abs(spec.out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(out, ".agent-release-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	root, err := os.OpenRoot(stage)
	if err != nil {
		return err
	}
	defer root.Close()

	manifest := agentrelease.Manifest{
		Schema: agentrelease.SchemaVersion, Version: spec.version, Commit: spec.commit,
		PublishedAt: spec.releasedAt, TunnelProto: proto.Version,
	}
	for _, target := range releaseTargets {
		rel := agentrelease.AssetRelPath(target.os, target.arch, agentrelease.DefaultVariant)
		binary := filepath.Join(stage, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
			return err
		}
		if err := compile(ctx, target, agentProgram, binary); err != nil {
			return fmt.Errorf("build %s/%s: %w", target.os, target.arch, err)
		}
		asset := agentrelease.Asset{OS: target.os, Arch: target.arch, Variant: agentrelease.DefaultVariant, Path: rel}
		asset.Size, asset.SHA256, err = buildFileDigest(root, rel)
		if err != nil {
			return err
		}
		asset.Signatures, err = signer.SignAsset(spec.version, proto.Version, asset)
		if err != nil {
			return err
		}
		manifest.Assets = append(manifest.Assets, asset)
		if target.os == "windows" {
			recovery := filepath.Join(filepath.Dir(binary), agentrelease.WindowsRecoveryExecutable)
			if err := compile(ctx, target, recoveryProgram, recovery); err != nil {
				return fmt.Errorf("build recovery %s/%s: %w", target.os, target.arch, err)
			}
			installer, err := buildInstaller(root, spec, asset, signer, recovery)
			if err != nil {
				return fmt.Errorf("package %s/%s: %w", target.os, target.arch, err)
			}
			manifest.Installers = append(manifest.Installers, installer)
		}
	}
	if err := writeBuildManifest(root, manifest); err != nil {
		return err
	}
	validated, raw, err := readManifest(root, manifestName, spec.version)
	if err != nil {
		return err
	}
	if err := verifyReleaseFiles(stage, validated, verifier); err != nil {
		return fmt.Errorf("verify built release: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return installBuild(ctx, out, stage, raw, validated)
}

func buildInstaller(root *os.Root, spec buildSpec, asset agentrelease.Asset, signer *agentrelease.Signer, recovery string) (agentrelease.InstallerAsset, error) {
	installer := agentrelease.InstallerAsset{OS: asset.OS, Arch: asset.Arch, Variant: asset.Variant, Format: "zip"}
	installer.Path = agentrelease.InstallerRelPath(installer.OS, installer.Arch, installer.Variant, installer.Format)
	binary := filepath.Join(root.Name(), filepath.FromSlash(asset.Path))
	archive := filepath.Join(root.Name(), filepath.FromSlash(installer.Path))
	if err := writeWindowsPackage(binary, recovery, spec.windowsDir, archive); err != nil {
		return agentrelease.InstallerAsset{}, err
	}
	var err error
	installer.Size, installer.SHA256, err = buildFileDigest(root, installer.Path)
	if err != nil {
		return agentrelease.InstallerAsset{}, err
	}
	installer.Signatures, err = signer.SignInstaller(spec.version, installer)
	return installer, err
}

func buildFileDigest(root *os.Root, name string) (int64, string, error) {
	file, err := openRegular(root, name)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	return digestCopy(io.Discard, file, agentrelease.MaxAssetSize)
}

func writeBuildManifest(root *os.Root, manifest agentrelease.Manifest) error {
	file, err := root.OpenFile(manifestName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(manifest)
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func installBuild(ctx context.Context, out, stage string, raw []byte, manifest agentrelease.Manifest) error {
	root, err := os.OpenRoot(out)
	if err != nil {
		return err
	}
	defer root.Close()
	lock, err := lockReleaseDirectory(ctx, root)
	if err != nil {
		return fmt.Errorf("lock build output: %w", err)
	}
	defer lock.Close()

	names := make([]string, 0, len(manifest.Assets)+len(manifest.Installers)+1)
	for _, asset := range manifest.Assets {
		names = append(names, filepath.FromSlash(asset.Path))
	}
	for _, installer := range manifest.Installers {
		names = append(names, filepath.FromSlash(installer.Path))
	}
	names = append(names, manifestName)
	for _, name := range names {
		if err := root.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			return err
		}
		info, err := root.Lstat(name)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if info != nil && !info.Mode().IsRegular() {
			return fmt.Errorf("build output %q must be a regular file", name)
		}
	}
	// A partial replacement must not leave a manifest pointing at mixed builds.
	if err := root.Remove(manifestName); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, name := range names {
		if err := root.Rename(filepath.Join(filepath.Base(stage), name), name); err != nil {
			return err
		}
	}
	f, err := openRegular(root, manifestName)
	if err != nil {
		return err
	}
	defer f.Close()
	written, err := readBounded(f, int64(len(raw)))
	if err != nil {
		return err
	}
	if !bytes.Equal(written, raw) {
		return errors.New("release manifest changed after installation")
	}
	return nil
}
