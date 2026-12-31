package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

var errNoReleaseKeys = errors.New("Agent has no release verification keys")

func verifyRelease(args []string, stderr io.Writer) int {
	flags := flag.NewFlagSet("agent release verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	kind := flags.String("kind", "asset", "claim kind: asset or installer")
	version := flags.String("version", "", "expected release version")
	path := flags.String("manifest", "", fmt.Sprintf("path to the schema %d release.json", agentrelease.SchemaVersion))
	arch := flags.String("arch", runtime.GOARCH, "target architecture")
	variant := flags.String("variant", agentrelease.DefaultVariant, "target build variant")
	var keys []string
	flags.Func("verify-key", "trusted ed25519:<base64url> public key (repeatable, defaults to embedded keys)", func(key string) error {
		keys = append(keys, key)
		return nil
	})
	if code, done := parseFlags(flags, args, nil); done {
		return code
	}
	if !agentrelease.ValidVersion(*version) || *path == "" {
		return fail(stderr, 2, "-version must be a release version and -manifest is required")
	}
	if *kind != "asset" && *kind != "installer" {
		return fail(stderr, 2, "-kind must be asset or installer")
	}
	if agentrelease.AssetRelPath(runtime.GOOS, *arch, *variant) == "" {
		return fail(stderr, 2, "invalid release target architecture or variant")
	}
	data, err := readManifestFile(*path)
	if err != nil {
		return fail(stderr, 1, "read release manifest: "+err.Error())
	}
	manifest, err := agentrelease.ParseManifest(data, *version)
	if err != nil {
		return fail(stderr, 1, err.Error())
	}
	verifier, err := agentrelease.NewVerifier(keys)
	if err != nil {
		return fail(stderr, 1, err.Error())
	}
	err = verifyManifestTarget(manifest, verifier, *kind, runtime.GOOS, *arch, *variant)
	if errors.Is(err, errNoReleaseKeys) {
		return fail(stderr, 4, err.Error())
	}
	return outputResult(stderr, err)
}

func readManifestFile(path string) ([]byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, err := hostfs.OpenDirResolved(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f, _, _, err := dir.OpenFileReadNoFollow(filepath.Base(abs))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, (64<<10)+1))
}

func verifyManifestTarget(m agentrelease.Manifest, verifier *agentrelease.Verifier, kind, goos, arch, variant string) error {
	if kind == "installer" {
		for _, item := range m.Installers {
			if item.OS == goos && item.Arch == arch && item.Variant == variant {
				if verifier == nil {
					return errNoReleaseKeys
				}
				return verifier.VerifyInstaller(m.Version, item)
			}
		}
	} else {
		for _, item := range m.Assets {
			if item.OS == goos && item.Arch == arch && item.Variant == variant {
				if verifier == nil {
					return errNoReleaseKeys
				}
				return verifier.VerifyAsset(m.Version, m.TunnelProto, item)
			}
		}
	}
	return fmt.Errorf("release manifest has no %s for %s/%s/%s", kind, goos, arch, variant)
}
