//go:build linux || darwin

package search

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

func checkSearchFileCurrent(e *Engine, path fspolicy.Path, file *os.File) error {
	meta, err := hostfs.StatFile(file)
	if err != nil {
		return err
	}
	return e.policy.CheckLiveProtected(path, meta)
}

var errUntrustedRG = errors.New("rg executable path is not trusted")

const maxRGLinkDepth = 40

func resolveTrustedRG(ctx context.Context, path string, allowedUID uint32) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		return "", errUntrustedRG
	}
	canonical := string(os.PathSeparator)
	info, err := os.Lstat(canonical)
	if err != nil || !info.IsDir() || !trustedRGInfo(info, allowedUID) {
		return "", errUntrustedRG
	}
	parts := strings.Split(path, canonical)
	linkCount := 0
	for len(parts) != 0 {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			canonical = filepath.Dir(canonical)
			continue
		}
		path := filepath.Join(canonical, part)
		info, err := os.Lstat(path)
		if err != nil || !trustedRGInfo(info, allowedUID) {
			return "", errUntrustedRG
		}
		if info.Mode()&os.ModeSymlink != 0 {
			linkCount++
			if linkCount > maxRGLinkDepth {
				return "", errUntrustedRG
			}
			target, err := os.Readlink(path)
			if err != nil {
				return "", errUntrustedRG
			}
			if filepath.IsAbs(target) {
				canonical = string(os.PathSeparator)
			}
			// Validate every hop, including intermediate directories in a
			// relative link target which disappear from the canonical path.
			parts = append(strings.Split(target, string(os.PathSeparator)), parts...)
			continue
		}
		if len(parts) == 0 {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
				return "", errUntrustedRG
			}
			return path, nil
		}
		if !info.IsDir() {
			return "", errUntrustedRG
		}
		canonical = path
	}
	return "", errUntrustedRG
}

func trustedRGInfo(info os.FileInfo, allowedUID uint32) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (st.Uid != 0 && st.Uid != allowedUID) {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	perm := info.Mode().Perm()
	if perm&0002 != 0 {
		return false
	}
	if perm&0020 != 0 {
		// Homebrew and macOS system prefixes (/opt/homebrew, /usr/local, /Applications)
		// use 0775 under wheel (0) or admin (80). Reject unprivileged group write.
		return runtime.GOOS == "darwin" && (st.Gid == 0 || st.Gid == 80)
	}
	return true
}

func rgCandidatePaths(environment, systemLocations []string, android bool) []string {
	var paths []string
	if android {
		for _, entry := range environment {
			if prefix, ok := strings.CutPrefix(entry, "PREFIX="); ok && filepath.IsAbs(prefix) {
				paths = append(paths, filepath.Join(prefix, "bin", "rg"))
			}
		}
	}
	paths = append(paths, systemLocations...)
	for _, entry := range environment {
		value, ok := strings.CutPrefix(entry, "PATH=")
		if !ok {
			continue
		}
		for _, directory := range filepath.SplitList(value) {
			if filepath.IsAbs(directory) {
				paths = append(paths, filepath.Join(directory, "rg"))
			}
		}
	}
	return paths
}

func trustedRGWithOwner(ctx context.Context, environment, systemLocations []string, permit func(string) bool, allowedUID uint32, android bool) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	for _, path := range rgCandidatePaths(environment, systemLocations, android) {
		resolved, err := resolveTrustedRG(ctx, path, allowedUID)
		if err == nil && (permit == nil || permit(resolved)) {
			return resolved, nil
		}
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	return "", errors.New("rg executable not found in system locations or the host PATH")
}
