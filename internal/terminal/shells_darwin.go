//go:build darwin

package terminal

import (
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

func shellCandidates() []shellCandidate {
	var candidates []shellCandidate
	if account, err := hostfs.LookupUID(os.Geteuid()); err == nil && account.Shell != "" {
		candidates = append(candidates, shellCandidate{account.Shell, "login"})
	}
	candidates = append(candidates, shellCandidate{os.Getenv("SHELL"), "env"})
	candidates = append(candidates, etcShellCandidates()...)
	for _, path := range []string{
		"/opt/homebrew/bin/zsh",
		"/opt/homebrew/bin/bash",
		"/usr/local/bin/zsh",
		"/usr/local/bin/bash",
	} {
		candidates = append(candidates, shellCandidate{path, "homebrew"})
	}
	for _, path := range []string{"/bin/zsh", "/bin/bash", "/bin/sh"} {
		candidates = append(candidates, shellCandidate{path, "fallback"})
	}
	return candidates
}
