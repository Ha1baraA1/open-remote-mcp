//go:build linux

package search

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/executor/fspolicy"
)

func rgGlobFlag() string { return "--glob" }

func globCaseInsensitive() bool { return false }

func cleanProbeEnv(env []string) []string {
	for _, entry := range env {
		if strings.HasPrefix(entry, "LANG=") {
			return []string{entry}
		}
	}
	return []string{"LANG=C.UTF-8"}
}

const rgFileArgument = "/proc/self/fd/3"

func runRGCommand(ctx context.Context, executable string, root searchRoot, args []string, run func(*exec.Cmd) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if root.dir == nil {
		cmd := exec.Command(executable, append(args, rgFileArgument)...)
		cmd.ExtraFiles = []*os.File{root.file}
		return run(cmd)
	}
	return root.dir.WithFD(func(fd int) error {
		cmd := exec.Command(executable, append(args, ".")...)
		// The child changes directory before remapping or closing inherited FDs.
		cmd.Dir = fmt.Sprintf("/proc/self/fd/%d", fd)
		return run(cmd)
	})
}

func searchResultPath(root fspolicy.Path, isDir bool, raw string) (string, string, error) {
	if !isDir {
		if raw != rgFileArgument {
			return "", "", errors.New("unexpected rg file path")
		}
		return root.Display, filepath.Base(root.GlobRel), nil
	}
	if filepath.IsAbs(raw) || !utf8.ValidString(raw) {
		return "", "", errors.New("unexpected rg file path")
	}
	rel := filepath.Clean(raw)
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", "", errors.New("unexpected rg file path")
	}
	return filepath.Join(root.Display, rel), rel, nil
}

func trustedRGUser(android bool) uint32 {
	if android {
		return uint32(os.Geteuid())
	}
	return 0
}

func checkedRGExecutable(ctx context.Context, path string, _ bool) (string, func(), error) {
	resolved, err := resolveTrustedRG(ctx, path, trustedRGUser(runtime.GOOS == "android"))
	return resolved, nil, err
}

func trustedRG(ctx context.Context, environment []string, permit func(string) bool) (string, error) {
	return trustedRGFromLocations(ctx, environment, []string{"/usr/bin/rg", "/bin/rg", "/usr/local/bin/rg"},
		permit, runtime.GOOS == "android")
}

func trustedRGFromLocations(ctx context.Context, environment, systemLocations []string, permit func(string) bool, android bool) (string, error) {
	return trustedRGWithOwner(ctx, environment, systemLocations, permit, trustedRGUser(android), android)
}
