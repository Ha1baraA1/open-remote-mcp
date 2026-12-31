package device

import (
	"regexp"
	"strings"
)

const (
	ReservedEnvPrefixRemoteMCP           = "REMOTE_MCP_"
	ReservedEnvPrefixAgentReleaseSigning = "AGENT_RELEASE_SIGNING_"
	MaxEnvNameBytes                      = 128
	EnvNamePattern                       = `[A-Za-z_][A-Za-z0-9_]{0,127}`
	EnvNameRegex                         = "^" + EnvNamePattern + "$"
)

var validEnvName = regexp.MustCompile(EnvNameRegex).MatchString

// ValidEnvName checks whether name is a portable POSIX/Windows env identifier.
func ValidEnvName(name string) bool {
	return validEnvName(name)
}

// HasEnvPrefix reports whether name starts with prefix case-insensitively.
func HasEnvPrefix(name, prefix string) bool {
	return strings.HasPrefix(strings.ToUpper(name), prefix)
}

// MatchesEnvName compares two environment variable names with optional case folding.
func MatchesEnvName(name, target string, caseInsensitive bool) bool {
	return name == target || caseInsensitive && strings.EqualFold(name, target)
}

// IsReservedEnvPrefix reports whether name falls in a Hub/Agent reserved namespace.
func IsReservedEnvPrefix(name string) bool {
	return HasEnvPrefix(name, ReservedEnvPrefixRemoteMCP) || HasEnvPrefix(name, ReservedEnvPrefixAgentReleaseSigning)
}

// IsReservedEnvName reports whether name collides with tokenEnv or any reserved prefix.
func IsReservedEnvName(name, tokenEnv string, caseInsensitive bool) bool {
	return MatchesEnvName(name, tokenEnv, caseInsensitive) || IsReservedEnvPrefix(name)
}
