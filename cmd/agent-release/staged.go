package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

const manifestName = "release.json"

var errObjectTooLarge = errors.New("release object exceeds its size limit")

type releaseObject struct {
	key    string
	size   int64
	sha256 string
	source func() (io.ReadCloser, error)
}

func bytesObject(key string, data []byte) releaseObject {
	sum := sha256.Sum256(data)
	return releaseObject{
		key: key, size: int64(len(data)), sha256: hex.EncodeToString(sum[:]),
		source: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
	}
}

func openRegular(root *os.Root, path string) (*os.File, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("%s changed while opening", path)
	}
	return f, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errObjectTooLarge
	}
	return data, err
}

func digestCopy(dst io.Writer, r io.Reader, limit int64) (int64, string, error) {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(r, limit+1))
	if err == nil && n > limit {
		err = errObjectTooLarge
	}
	return n, hex.EncodeToString(h.Sum(nil)), err
}

func readManifest(root *os.Root, path, version string) (agentrelease.Manifest, []byte, error) {
	f, err := openRegular(root, path)
	if err != nil {
		return agentrelease.Manifest{}, nil, err
	}
	defer f.Close()
	raw, err := readBounded(f, agentrelease.MaxManifestBytes)
	if err != nil {
		return agentrelease.Manifest{}, nil, err
	}
	m, err := agentrelease.ParseManifest(raw, version)
	return m, raw, err
}

type stagedRelease struct {
	manifest agentrelease.Manifest
	objects  []releaseObject
	tempDir  string
}

func (s *stagedRelease) close() { _ = os.RemoveAll(s.tempDir) }

func loadStagedRelease(ctx context.Context, dir, version string, verifier *agentrelease.Verifier) (*stagedRelease, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	m, raw, err := readManifest(root, manifestName, version)
	if err != nil {
		return nil, fmt.Errorf("read staged %s: %w", manifestName, err)
	}
	temp, err := os.MkdirTemp("", "agent-release-publish-")
	if err != nil {
		return nil, err
	}
	s := &stagedRelease{manifest: m, tempDir: temp}
	err = verifyLocalRelease(ctx, m, verifier, func(rel string, size int64, want string) error {
		// This private copy is what gets uploaded. Input files can change after
		// validation without replacing bytes already signed for publication.
		copyPath := filepath.Join(temp, fmt.Sprint(len(s.objects)))
		f, err := os.OpenFile(copyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = errors.Join(verifyLocalObject(root, rel, size, want, f), f.Close())
		if err != nil {
			return err
		}
		s.objects = append(s.objects, releaseObject{
			key: version + "/" + rel, size: size, sha256: want,
			source: func() (io.ReadCloser, error) { return os.Open(copyPath) },
		})
		return nil
	})
	if err != nil {
		s.close()
		return nil, err
	}
	s.objects = append(s.objects, bytesObject(version+"/"+manifestName, raw))
	return s, nil
}

func verifyReleaseFiles(dir string, m agentrelease.Manifest, verifier *agentrelease.Verifier) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return verifyLocalRelease(context.Background(), m, verifier, func(rel string, size int64, want string) error {
		return verifyLocalObject(root, rel, size, want, io.Discard)
	})
}

func verifyLocalRelease(ctx context.Context, m agentrelease.Manifest, verifier *agentrelease.Verifier,
	check func(string, int64, string) error) error {
	for _, asset := range m.Assets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifier.VerifyAsset(m.Version, m.TunnelProto, asset); err != nil {
			return fmt.Errorf("verify %s: %w", asset.Path, err)
		}
		if err := check(asset.Path, asset.Size, asset.SHA256); err != nil {
			return fmt.Errorf("verify %s: %w", asset.Path, err)
		}
	}
	for _, installer := range m.Installers {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifier.VerifyInstaller(m.Version, installer); err != nil {
			return fmt.Errorf("verify %s: %w", installer.Path, err)
		}
		if err := check(installer.Path, installer.Size, installer.SHA256); err != nil {
			return fmt.Errorf("verify %s: %w", installer.Path, err)
		}
	}
	return nil
}

func verifyLocalObject(root *os.Root, rel string, size int64, want string, dst io.Writer) error {
	f, err := openRegular(root, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	n, actual, err := digestCopy(dst, f, size)
	if err != nil {
		return err
	}
	if n != size || actual != want {
		return errors.New("file size or SHA-256 differs from the manifest")
	}
	return nil
}
