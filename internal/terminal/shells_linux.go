//go:build linux

package terminal

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func shellCandidates() []shellCandidate {
	var candidates []shellCandidate
	if passwd, err := os.ReadFile("/etc/passwd"); err == nil {
		uid := strconv.Itoa(os.Getuid())
		for _, line := range strings.Split(string(passwd), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) == 7 && fields[2] == uid {
				candidates = append(candidates, shellCandidate{fields[6], "login"})
				break
			}
		}
	}
	candidates = append(candidates, shellCandidate{os.Getenv("SHELL"), "env"})
	candidates = append(candidates, etcShellCandidates()...)
	fallbacks, _ := shellEnvironmentPaths(runtime.GOOS, os.Getenv("PREFIX"))
	for _, path := range fallbacks {
		candidates = append(candidates, shellCandidate{path, "fallback"})
	}
	if runtime.GOOS == "android" && filepath.IsAbs(os.Getenv("PREFIX")) {
		for _, name := range []string{"zsh", "dash", "ksh", "fish", "nu"} {
			candidates = append(candidates, shellCandidate{filepath.Join(os.Getenv("PREFIX"), "bin", name), "prefix_bin"})
		}
	}
	return candidates
}
