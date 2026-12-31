package terminal

import (
	"errors"
	"fmt"
	"maps"
	"runtime"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const (
	caseInsensitiveEnv = runtime.GOOS == "windows"
	maxEnvVariables    = 32
	maxEnvValueBytes   = 4 << 10
	maxEnvBytes        = 16 << 10
)

// A JSON null must not turn into an empty string, which is a valid override.
type envInput map[string]*string

func (raw envInput) decode(tokenEnv string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxEnvVariables {
		return nil, fmt.Errorf("env allows at most %d variables", maxEnvVariables)
	}
	env := make(map[string]string, len(raw))
	total := 0
	for name, value := range raw {
		if value == nil {
			return nil, errors.New("env values must be strings")
		}
		if len(name) > device.MaxEnvNameBytes || len(*value) > maxEnvValueBytes {
			return nil, fmt.Errorf("env names and values must be at most %d and %d bytes respectively", device.MaxEnvNameBytes, maxEnvValueBytes)
		}
		total += len(name) + len(*value)
		env[name] = *value
	}
	if total > maxEnvBytes {
		return nil, fmt.Errorf("env names and values must total at most %d KiB", maxEnvBytes>>10)
	}
	if err := ValidateExtraEnv(env, tokenEnv); err != nil {
		return nil, err
	}
	return env, nil
}

// ValidateExtraEnv checks explicit terminal environment overrides on this platform.
func ValidateExtraEnv(extra map[string]string, tokenEnv string) error {
	return validateExtraEnv(extra, tokenEnv, caseInsensitiveEnv)
}

func validateExtraEnv(extra map[string]string, tokenEnv string, insensitive bool) error {
	if tokenEnv != "" && !device.ValidEnvName(tokenEnv) {
		return errors.New("invalid Agent token environment name")
	}
	seen := make(map[string]bool)
	for name, value := range extra {
		if !device.ValidEnvName(name) || strings.ContainsRune(value, 0) || device.IsReservedEnvName(name, tokenEnv, insensitive) {
			return errors.New("terminal.env requires valid environment names and values without NUL or Agent secrets")
		}
		if insensitive && len(extra) > 1 {
			key := strings.ToUpper(name)
			if seen[key] {
				return errors.New("terminal.env requires unique environment names on Windows")
			}
			seen[key] = true
		}
	}
	return nil
}

func filterTerminalEnvironment(env []string, tokenEnv string, insensitive bool) []string {
	filtered := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, ok := strings.Cut(entry, "=")
		if ok && name != "" && !device.IsReservedEnvName(name, tokenEnv, insensitive) {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func baseEnvironment(env []string, tokenEnv string, insensitive bool) []string {
	filtered := filterTerminalEnvironment(env, tokenEnv, insensitive)
	return slices.DeleteFunc(filtered, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		if insensitive {
			name = strings.ToUpper(name)
		}
		return name == "GOMEMLIMIT" || name == "GOGC" || name == "GOMAXPROCS"
	})
}

// A nil Cmd.Env inherits the entire process environment, even for a capability.
func environmentList(values map[string]string) []string {
	env := make([]string, 0, len(values))
	for _, name := range slices.Sorted(maps.Keys(values)) {
		env = append(env, name+"="+values[name])
	}
	return env
}
