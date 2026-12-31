//go:build linux || darwin

package terminal

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func isShellExecutable(path string) bool { return executableFile(path) }

func etcShellCandidates() []shellCandidate {
	file, err := os.Open("/etc/shells")
	if err != nil {
		return nil
	}
	defer file.Close()
	var candidates []shellCandidate
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if line := strings.TrimSpace(scanner.Text()); line != "" && !strings.HasPrefix(line, "#") {
			candidates = append(candidates, shellCandidate{line, "etc_shells"})
		}
	}
	return candidates
}

// classifyShell maps a shell executable to its family and whether the Agent's
// command (-lc) and session (-l -i) invocations work with it.
func classifyShell(path string) (family string, supported bool) {
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), ".exe")
	switch base {
	case "bash", "zsh", "sh", "dash", "ksh", "ash", "mksh":
		return "posix", true
	case "fish":
		return "fish", false
	case "nu", "nushell":
		return "nu", false
	case "csh", "tcsh":
		return "csh", false
	case "pwsh":
		return "powershell", false
	}
	return "other", false
}

var (
	errShellPath        = errors.New("shell must be an absolute executable file path")
	errShellUnsupported = errors.New("shell is not a supported shell discovered on this host")
	errNoShell          = errors.New("no supported executable login shell is available")
)
