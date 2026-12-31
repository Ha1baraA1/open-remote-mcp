//go:build windows

package search

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
)

func rgGlobFlag() string { return "--iglob" }

func globCaseInsensitive() bool { return true }

func cleanProbeEnv(env []string) []string {
	out := make([]string, 0, 2)
	for _, name := range []string{"SystemRoot", "WINDIR"} {
		if val := envValueFold(env, name); val != "" {
			out = append(out, name+"="+val)
		}
	}
	return out
}

func checkSearchFileCurrent(e *Engine, path fspolicy.Path, f *os.File) error {
	if f == nil {
		return os.ErrInvalid
	}
	meta, err := hostfs.StatFile(f)
	if err != nil {
		return err
	}
	final, err := winsec.FinalPathByFile(f)
	if err != nil {
		return err
	}
	return e.policy.CheckOpened(path, meta, final, false)
}

// pinRGPath prevents rename or replacement while rg uses a pathname for the
// object already opened by the policy. Workspaces can have writable ACLs.
func pinRGPath(ctx context.Context, path string, checked *os.File, meta hostfs.FileMeta) (func(), error) {
	pins, release, err := winsec.PinPath(ctx, path, nil, winsec.PinOpts{
		IsDir:    meta.IsDir,
		Checked:  checked,
		MaxUTF16: true,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &rgPathError{reason: err.Error()}
	}
	// PinPath checks the identity directly when given the open file. A
	// hostfs.Dir keeps its descriptor private, so compare the pinned leaf to
	// the metadata from the original directory handle.
	if checked == nil {
		leaf, err := hostfs.StatFile(pins[len(pins)-1])
		if err != nil || !meta.ID.Valid() || leaf.ID != meta.ID {
			release()
			return nil, &rgPathError{reason: "path no longer identifies the checked object"}
		}
	}
	return release, nil
}

func runRGCommand(ctx context.Context, executable string, root searchRoot, args []string, run func(*exec.Cmd) error) error {
	dir := root.path.Abs()
	release, err := pinRGPath(ctx, dir, root.file, root.meta)
	if err != nil {
		return err
	}
	defer release()

	target := "."
	if !root.meta.IsDir {
		dir, target = filepath.Dir(dir), filepath.Base(dir)
	}
	cmd := exec.Command(executable, append(args, target)...)
	cmd.Dir = dir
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

func envValueFold(environment []string, name string) string {
	for _, entry := range environment {
		key, value, found := strings.Cut(entry, "=")
		if found && strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}

func checkedRGExecutable(ctx context.Context, path string, keepPinned bool) (string, func(), error) {
	if !strings.EqualFold(filepath.Base(path), "rg.exe") {
		return "", nil, errors.New("expected an rg.exe executable path")
	}
	user, err := winsec.CurrentUserSID()
	if err != nil {
		return "", nil, err
	}
	resolved, release, err := winsec.VerifyExecutablePath(ctx, path, user, keepPinned)
	if err != nil {
		return "", nil, err
	}
	if !strings.EqualFold(filepath.Base(resolved), "rg.exe") {
		if release != nil {
			release()
		}
		return "", nil, errors.New("resolved executable is not named rg.exe")
	}
	return resolved, release, nil
}

func trustedRG(ctx context.Context, environment []string, permit func(string) bool) (string, error) {
	var candidates []string
	for _, name := range []string{"ProgramW6432", "ProgramFiles"} {
		if base := envValueFold(environment, name); base != "" {
			candidates = append(candidates, filepath.Join(base, "ripgrep", "rg.exe"))
		}
	}
	for _, directory := range filepath.SplitList(envValueFold(environment, "PATH")) {
		if device.IsWindowsHostPath(directory) {
			candidates = append(candidates, filepath.Join(directory, "rg.exe"))
		}
	}
	if base := envValueFold(environment, "LOCALAPPDATA"); base != "" {
		candidates = append(candidates, filepath.Join(base, "Microsoft", "WinGet", "Links", "rg.exe"))
	}

	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		resolved, _, err := checkedRGExecutable(ctx, candidate, false)
		if err == nil && permit(resolved) {
			return resolved, nil
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return "", errors.New("rg.exe executable not found in system locations or the host PATH")
}
