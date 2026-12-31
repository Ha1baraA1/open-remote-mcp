//go:build linux || windows || darwin

package terminal

import (
	"errors"
	"path/filepath"
	"runtime"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

var errShellDenied = errors.New("shell is not allowed by local_restrictions.shells")

type shellCandidate struct{ path, source string }

func shellKey(path string) string {
	if device.CaseFoldPlatform(runtime.GOOS) {
		return device.FoldKey(path)
	}
	return path
}

// Auto marks the first supported shell allowed by the local restrictions.
func discoverShells(allow func(string) bool) []device.Shell {
	var shells []device.Shell
	seen := make(map[string]bool)
	autoSet := false
	for _, c := range shellCandidates() {
		if len(shells) == device.MaxShells {
			break
		}
		path := filepath.Clean(c.path)
		key := shellKey(path)
		if seen[key] || !isShellExecutable(c.path) {
			continue
		}
		seen[key] = true
		family, supported := classifyShell(path)
		shell := device.Shell{Path: path, Family: family, Source: c.source, Supported: supported}
		if supported && !autoSet && (allow == nil || allow(path)) {
			shell.Auto, autoSet = true, true
		}
		shells = append(shells, shell)
	}
	return shells
}

func selectShell(cfg Config) (string, error) {
	if cfg.Shell == "" {
		for _, shell := range discoverShells(cfg.AllowShell) {
			if shell.Auto {
				return shell.Path, nil
			}
		}
		return "", errNoShell
	}
	path := filepath.Clean(cfg.Shell)
	if !isShellExecutable(path) {
		return "", errShellPath
	}
	if cfg.AllowShell != nil && !cfg.AllowShell(path) {
		return "", errShellDenied
	}
	if !cfg.Listed {
		return path, nil
	}
	key := shellKey(path)
	for _, shell := range discoverShells(cfg.AllowShell) {
		if shell.Supported && shellKey(shell.Path) == key {
			return path, nil
		}
	}
	return "", errShellUnsupported
}

// ShellUsable reports whether an explicit managed shell is available.
func ShellUsable(path string, allow func(string) bool) bool {
	if path == "" {
		return false
	}
	_, err := selectShell(Config{Shell: path, AllowShell: allow, Listed: true})
	return err == nil
}
