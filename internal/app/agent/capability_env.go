//go:build linux || windows || darwin

package agent

import (
	"runtime"
	"strings"
)

// Only the startup locale or Windows system directory and local overrides
// belong to the capability contract. Never inherit terminal or login settings.
func capabilityEnvironment(overrides map[string]string, tokenEnv string, windows bool) map[string]string {
	env := make(map[string]string, len(overrides)+4)
	lookup := envLookup(tokenEnv, windows)
	if windows {
		// os/exec would otherwise add the current SYSTEMROOT when the process starts.
		root, _ := lookup("SYSTEMROOT")
		env["SYSTEMROOT"] = root
		if root != "" {
			env["WINDIR"] = root
			env["PATH"] = root + `\System32`
		}
	} else {
		env["PATH"] = "/usr/bin:/bin"
		if runtime.GOOS == "android" {
			env["PATH"] = "/system/bin"
		}
		for _, name := range []string{"LANG", "LC_ALL", "LC_CTYPE"} {
			if value, ok := lookup(name); ok {
				env[name] = value
			}
		}
	}
	for name, value := range overrides {
		if windows {
			name = strings.ToUpper(name)
		}
		env[name] = value
	}
	return env
}
