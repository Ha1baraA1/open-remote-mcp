//go:build darwin

package search

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

func rgGlobFlag() string { return "--iglob" }

func globCaseInsensitive() bool { return true }

func cleanProbeEnv(env []string) []string {
	for _, entry := range env {
		if strings.HasPrefix(entry, "LANG=") {
			return []string{entry}
		}
	}
	return []string{"LC_CTYPE=UTF-8"}
}

func verifyDarwinSearchDir(path string, opened *hostfs.Dir, expected hostfs.FileMeta) error {
	if opened == nil || !expected.ID.Valid() {
		return &rgPathError{reason: "missing directory identity"}
	}
	cur, err := opened.CurrentPath()
	if err != nil || !hostfs.SamePath(cur, path) {
		return &rgPathError{reason: "directory handle moved"}
	}
	dir, err := hostfs.OpenDirNoFollow(path)
	if err != nil {
		return &rgPathError{reason: err.Error()}
	}
	meta, statErr := dir.Stat()
	_ = dir.Close()
	if statErr != nil || meta.IsReparse || !meta.IsDir || meta.ID != expected.ID {
		return &rgPathError{reason: "path no longer identifies the checked directory"}
	}
	return nil
}

func verifyDarwinSearchFile(path string, checked *os.File, expected hostfs.FileMeta) error {
	if checked == nil || !expected.ID.Valid() {
		return &rgPathError{reason: "missing file identity"}
	}
	openMeta, err := hostfs.StatFile(checked)
	if err != nil || openMeta.ID != expected.ID {
		return &rgPathError{reason: "open file identity changed"}
	}
	parent, err := hostfs.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return &rgPathError{reason: err.Error()}
	}
	entry, liveMeta, _, openErr := parent.OpenEntryNoFollow(filepath.Base(path))
	if entry != nil {
		_ = entry.Close()
	}
	_ = parent.Close()
	if openErr != nil || liveMeta.IsReparse || !liveMeta.IsRegular || liveMeta.Nlink != 1 || liveMeta.ID != expected.ID {
		return &rgPathError{reason: "path no longer identifies the checked file"}
	}
	return nil
}

func runRGCommand(ctx context.Context, executable string, root searchRoot, args []string, run func(*exec.Cmd) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	abs := root.path.Abs()
	if root.dir == nil {
		if err := verifyDarwinSearchFile(abs, root.file, root.meta); err != nil {
			return err
		}
		cmd := exec.Command(executable, append(args, filepath.Base(abs))...)
		cmd.Dir = filepath.Dir(abs)
		return run(cmd)
	}
	if err := verifyDarwinSearchDir(abs, root.dir, root.meta); err != nil {
		return err
	}
	cmd := exec.Command(executable, append(args, ".")...)
	cmd.Dir = abs
	return run(cmd)
}

func searchResultPath(root fspolicy.Path, isDir bool, raw string) (string, string, error) {
	if !utf8.ValidString(raw) || !filepath.IsLocal(raw) || hostfs.ValidateRawPath(raw) != nil {
		return "", "", errors.New("unexpected rg file path")
	}
	rel := filepath.Clean(raw)
	if !isDir {
		if !hostfs.SamePath(rel, filepath.Base(root.Abs())) {
			return "", "", errors.New("unexpected rg file path")
		}
		return root.Display, filepath.Base(root.GlobRel), nil
	}
	return filepath.Join(root.Display, rel), rel, nil
}

func checkedRGExecutable(ctx context.Context, path string, _ bool) (string, func(), error) {
	resolved, err := resolveTrustedRG(ctx, path, uint32(os.Geteuid()))
	return resolved, nil, err
}

func trustedRG(ctx context.Context, environment []string, permit func(string) bool) (string, error) {
	locations := []string{"/opt/homebrew/bin/rg", "/usr/local/bin/rg", "/opt/local/bin/rg", "/usr/bin/rg"}
	return trustedRGWithOwner(ctx, environment, locations, permit, uint32(os.Geteuid()), false)
}
