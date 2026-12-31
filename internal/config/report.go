package config

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

var pureEnvRef = regexp.MustCompile("^" + envRefPattern + "$")
var validReportedEnvHash = regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString

// PureEnvRef reports whether a value is exactly one ${env:NAME} reference,
// which carries no secret and may be shown verbatim.
func PureEnvRef(value string) bool { return pureEnvRef.MatchString(value) }

// EnvHash identifies an environment value without revealing it.
func EnvHash(name, value string) string {
	sum := sha256.Sum256([]byte(name + "\x00" + value))
	return hex.EncodeToString(sum[:])
}

// ReportedEnv is the only form in which an environment value leaves its host
// or the Hub's write path: a pure reference, or a hash of the value.
type ReportedEnv struct {
	Ref  string `json:"ref,omitempty"`
	Hash string `json:"hash,omitempty"`
}

type ReportedTerminal struct {
	Shell    string                 `json:"shell"`
	LoginEnv bool                   `json:"login_env"`
	Env      map[string]ReportedEnv `json:"env"`
}

// ReportedConfig is a managed configuration with credentials removed.
type ReportedConfig struct {
	Workspace string           `json:"workspace"`
	Files     FilesConfig      `json:"files"`
	Search    SearchConfig     `json:"search"`
	Terminal  ReportedTerminal `json:"terminal"`
}

// Report returns the normalized configuration with environment values redacted.
func (m ManagedConfig) Report() ReportedConfig {
	n := m.Normalize()
	env := make(map[string]ReportedEnv, len(n.Terminal.Env))
	for name, value := range n.Terminal.Env {
		if PureEnvRef(value) {
			env[name] = ReportedEnv{Ref: value}
		} else {
			env[name] = ReportedEnv{Hash: EnvHash(name, value)}
		}
	}
	return ReportedConfig{
		Workspace: n.Workspace, Files: n.Files, Search: n.Search,
		Terminal: ReportedTerminal{Shell: n.Terminal.Shell, LoginEnv: n.Terminal.LoginEnvEnabled(), Env: env},
	}
}

// SecretEnvNames lists environment variables whose values cannot be recovered
// from a report and must be entered again to adopt it.
func (r ReportedConfig) SecretEnvNames() []string {
	var names []string
	for name, env := range r.Terminal.Env {
		if env.Ref == "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// Managed rebuilds a configuration, taking each hashed value from secrets.
// It returns the names still missing a value.
func (r ReportedConfig) Managed(secrets map[string]string) (ManagedConfig, []string) {
	m := ManagedConfig{
		Workspace: r.Workspace, Files: r.Files, Search: r.Search,
		Terminal: TerminalConfig{Shell: r.Terminal.Shell, LoginEnv: &r.Terminal.LoginEnv, Env: map[string]string{}},
	}
	var missing []string
	for name, env := range r.Terminal.Env {
		if env.Ref != "" {
			m.Terminal.Env[name] = env.Ref
		} else if value, ok := secrets[name]; ok {
			m.Terminal.Env[name] = value
		} else {
			missing = append(missing, name)
		}
	}
	slices.Sort(missing)
	return m.Normalize(), missing
}

// Equal compares two reports after normalization.
func (r ReportedConfig) Equal(other ReportedConfig) bool {
	return len(Diff(r, other)) == 0
}

func (r ReportedConfig) normalized() ReportedConfig {
	m := ManagedConfig{Workspace: r.Workspace, Files: r.Files, Search: r.Search, Terminal: TerminalConfig{Shell: r.Terminal.Shell}}.Normalize()
	r.Workspace, r.Files, r.Search = m.Workspace, m.Files, m.Search
	r.Terminal.Shell = m.Terminal.Shell
	return r
}

// Valid bounds an untrusted report: names, lengths and the paths' platform.
func (r ReportedConfig) Valid() bool {
	m := ManagedConfig{Workspace: r.Workspace, Files: r.Files, Search: r.Search}
	if m.Validate() != nil || len(r.Terminal.Env) > MaxManagedEnv {
		return false
	}
	windows := m.windows()
	if r.Terminal.Shell != "" && !validPathForPlatform(r.Terminal.Shell, windows) {
		return false
	}
	seen := make(map[string]bool, len(r.Terminal.Env))
	for name, env := range r.Terminal.Env {
		if !device.ValidEnvName(name) || device.IsReservedEnvPrefix(name) || (env.Ref == "") == (env.Hash == "") ||
			env.Ref != "" && (!PureEnvRef(env.Ref) || !scanEnvRefs(env.Ref, nil)) ||
			env.Hash != "" && !validReportedEnvHash(env.Hash) {
			return false
		}
		key := name
		if windows {
			key = strings.ToUpper(name)
		}
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
