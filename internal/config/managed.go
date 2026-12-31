package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	// ManagedSchema is the managed configuration format an Agent supports.
	ManagedSchema    = 1
	MaxManagedBytes  = 64 << 10
	MaxManagedList   = 256
	MaxManagedEnv    = 128
	MaxEnvValueBytes = 8 << 10

	ApplyHot        = "hot"
	ApplyNewSession = "new_session"

	CodeRequired        = "required"
	CodeInvalid         = "invalid"
	CodeDuplicate       = "duplicate"
	CodeTooMany         = "too_many"
	CodeTooLarge        = "too_large"
	CodePlatform        = "platform_mismatch"
	CodeNotDirectory    = "not_directory"
	CodeOutsideBoundary = "outside_boundary"
	CodeShellDenied     = "shell_not_allowed"
	CodeShellMissing    = "shell_unavailable"
	CodeIsolatedPath    = "isolated_path"
	CodeReservedEnv     = "reserved_env"
	CodeUnsupported     = "unsupported_field"
)

type FilesConfig struct {
	AllowedRoots  []string `json:"allowed_roots"`
	DenyNames     []string `json:"deny_names"`
	DenyPaths     []string `json:"deny_paths"`
	ReadonlyPaths []string `json:"readonly_paths"`
}

type TerminalConfig struct {
	Shell    string            `json:"shell"`
	LoginEnv *bool             `json:"login_env"`
	Env      map[string]string `json:"env"`
}

// LoginEnvEnabled reports the effective login environment setting; omitted means true.
func (t TerminalConfig) LoginEnvEnabled() bool { return t.LoginEnv == nil || *t.LoginEnv }

// ManagedConfig is the complete runtime configuration a Hub can manage for one
// Agent. Omitted fields take their defaults and never fall back to startup values.
type ManagedConfig struct {
	Workspace string         `json:"workspace"`
	Files     FilesConfig    `json:"files"`
	Search    SearchConfig   `json:"search"`
	Terminal  TerminalConfig `json:"terminal"`
}

// FieldError identifies one invalid field with a stable machine-readable code.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

func (e FieldError) Error() string {
	if e.Message != "" {
		return e.Field + ": " + e.Message
	}
	return e.Field + ": " + e.Code
}

// ValidationError collects every field-level problem found by one validation.
type ValidationError []FieldError

func (e ValidationError) Error() string {
	parts := make([]string, len(e))
	for i, f := range e {
		parts[i] = f.Error()
	}
	return strings.Join(parts, "; ")
}

func (e *ValidationError) add(field, code, message string) {
	*e = append(*e, FieldError{Field: field, Code: code, Message: message})
}

func (e ValidationError) orNil() error {
	if len(e) == 0 {
		return nil
	}
	return e
}

// ManagedFields lists the fields this build can manage and how each applies.
func ManagedFields() []ManagedField {
	return []ManagedField{
		{Name: "workspace", Apply: ApplyHot},
		{Name: "files.allowed_roots", Apply: ApplyHot},
		{Name: "files.deny_names", Apply: ApplyHot},
		{Name: "files.deny_paths", Apply: ApplyHot},
		{Name: "files.readonly_paths", Apply: ApplyHot},
		{Name: "search", Apply: ApplyHot},
		{Name: "terminal.shell", Apply: ApplyNewSession},
		{Name: "terminal.login_env", Apply: ApplyNewSession},
		{Name: "terminal.env", Apply: ApplyNewSession},
	}
}

// ManagedField describes how a managed setting is applied.
type ManagedField struct {
	Name  string `json:"name"`
	Apply string `json:"apply"`
}

func (m ManagedConfig) windows() bool { return device.IsWindowsHostPath(m.Workspace) }

func (m ManagedConfig) Clone() ManagedConfig {
	m.Files = FilesConfig{
		AllowedRoots: slices.Clone(m.Files.AllowedRoots), DenyNames: slices.Clone(m.Files.DenyNames),
		DenyPaths: slices.Clone(m.Files.DenyPaths), ReadonlyPaths: slices.Clone(m.Files.ReadonlyPaths),
	}
	m.Search = m.Search.Clone()
	if m.Terminal.LoginEnv != nil {
		m.Terminal.LoginEnv = new(*m.Terminal.LoginEnv)
	}
	m.Terminal.Env = maps.Clone(m.Terminal.Env)
	return m
}

func normalizeList(items []string, windows bool, clean func(string) string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if clean != nil {
			item = clean(item)
		}
		out = append(out, item)
	}
	slices.Sort(out)
	if !windows {
		return slices.Compact(out)
	}
	// EqualFold entries need not be adjacent in byte-sorted order. A shared
	// representative for each SimpleFold cycle provides an equivalent map key.
	seen := make(map[string]bool, len(out))
	return slices.DeleteFunc(out, func(item string) bool {
		key := device.FoldKey(item)
		duplicate := seen[key]
		seen[key] = true
		return duplicate
	})
}

// Normalize applies defaults and a stable order so equal configurations have
// equal canonical bytes. Search rule order is meaningful and is preserved.
func (m ManagedConfig) Normalize() ManagedConfig {
	windows := m.windows()
	if m.Workspace != "" {
		m.Workspace = device.CleanHostPath(m.Workspace)
	}
	pathList := func(items []string) []string { return normalizeList(items, windows, device.CleanHostPath) }
	m.Files.AllowedRoots = pathList(m.Files.AllowedRoots)
	m.Files.DenyPaths = pathList(m.Files.DenyPaths)
	m.Files.ReadonlyPaths = pathList(m.Files.ReadonlyPaths)
	m.Files.DenyNames = normalizeList(m.Files.DenyNames, windows, nil)
	m.Search = m.Search.Clone()
	if m.Search.Engine == "" {
		m.Search.Engine = SearchEngineAuto
	}
	if m.Terminal.Shell != "" {
		m.Terminal.Shell = device.CleanHostPath(m.Terminal.Shell)
	}
	m.Terminal.LoginEnv = new(m.Terminal.LoginEnvEnabled())
	m.Terminal.Env = maps.Collect(maps.All(m.Terminal.Env))
	return m
}

func (m ManagedConfig) Canonical() ([]byte, error) { return json.Marshal(m.Normalize()) }

// Hash identifies the canonical content for de-duplication and report matching.
func (m ManagedConfig) Hash() string {
	canonical, err := m.Canonical()
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func (m ManagedConfig) Equal(other ManagedConfig) bool {
	hash := m.Hash()
	return hash != "" && hash == other.Hash()
}

func validName(name string, windows bool) bool {
	if name == "" || len(name) > 255 || name == "." || name == ".." || !utf8.ValidString(name) || strings.ContainsAny(name, "/\x00") {
		return false
	}
	return !windows || !strings.ContainsAny(name, "\\:")
}

func validPathForPlatform(path string, windows bool) bool {
	return device.ValidHostPath(path) && device.IsWindowsHostPath(path) == windows
}

// Validate performs the host-independent checks the Hub and the Agent share.
// Filesystem and local-restriction checks happen separately.
func (m ManagedConfig) Validate() error {
	var errs ValidationError
	windows := m.windows()
	if m.Workspace == "" {
		errs.add("workspace", CodeRequired, "workspace is required")
	} else if !device.ValidHostPath(m.Workspace) {
		errs.add("workspace", CodeInvalid, "workspace must be an absolute path")
	}
	n := m.Normalize()
	checkPaths := func(field string, items, normalized []string, limit int) {
		if len(items) > limit {
			errs.add(field, CodeTooMany, fmt.Sprintf("at most %d entries", limit))
		}
		for i, p := range items {
			switch {
			case !device.ValidHostPath(p):
				errs.add(fmt.Sprintf("%s[%d]", field, i), CodeInvalid, "must be an absolute path")
			case device.IsWindowsHostPath(p) != windows:
				errs.add(fmt.Sprintf("%s[%d]", field, i), CodePlatform, "path style differs from workspace")
			}
		}
		if len(normalized) != len(items) {
			errs.add(field, CodeDuplicate, "entries must be unique")
		}
	}
	checkPaths("files.allowed_roots", m.Files.AllowedRoots, n.Files.AllowedRoots, device.MaxAllowedRoots)
	checkPaths("files.deny_paths", m.Files.DenyPaths, n.Files.DenyPaths, MaxManagedList)
	checkPaths("files.readonly_paths", m.Files.ReadonlyPaths, n.Files.ReadonlyPaths, MaxManagedList)
	errs.checkDenyNames("files.deny_names", m.Files.DenyNames, windows)
	if len(n.Files.DenyNames) != len(m.Files.DenyNames) {
		errs.add("files.deny_names", CodeDuplicate, "entries must be unique")
	}
	if err := m.Search.Validate(); err != nil {
		errs.add("search", CodeInvalid, err.Error())
	}
	if m.Terminal.Shell != "" && !validPathForPlatform(m.Terminal.Shell, windows) {
		errs.add("terminal.shell", CodeInvalid, "shell must be an absolute executable path")
	}
	errs = append(errs, validateEnv(m.Terminal.Env, windows)...)
	if len(errs) == 0 {
		if canonical, err := json.Marshal(n); err != nil || len(canonical) > MaxManagedBytes {
			errs.add("", CodeTooLarge, fmt.Sprintf("configuration exceeds %d KiB", MaxManagedBytes>>10))
		}
	}
	return errs.orNil()
}

// ValidateManagedForPlatform runs host-independent validation and enforces
// platform path-style and case-folded uniqueness rules when platform is known,
// while leaving Normalize() and Hash() platform-agnostic.
func ValidateManagedForPlatform(m ManagedConfig, platform string) error {
	if err := m.Validate(); err != nil {
		return err
	}
	var errs ValidationError
	if platform != "" && device.IsWindowsHostPath(m.Workspace) != (platform == "windows") {
		errs.add("workspace", CodePlatform, "path style does not match the device")
		return errs
	}
	if !device.CaseFoldPlatform(platform) || m.windows() {
		return nil
	}
	hasFoldDup := func(items []string, clean func(string) string) bool {
		seen := make(map[string]bool, len(items))
		for _, item := range items {
			if clean != nil {
				item = clean(item)
			}
			key := device.FoldKey(item)
			if seen[key] {
				return true
			}
			seen[key] = true
		}
		return false
	}
	for _, list := range []struct {
		field string
		items []string
		clean func(string) string
	}{
		{"files.allowed_roots", m.Files.AllowedRoots, device.CleanHostPath},
		{"files.deny_paths", m.Files.DenyPaths, device.CleanHostPath},
		{"files.readonly_paths", m.Files.ReadonlyPaths, device.CleanHostPath},
		{"files.deny_names", m.Files.DenyNames, nil},
	} {
		if hasFoldDup(list.items, list.clean) {
			errs.add(list.field, CodeDuplicate, "entries must be unique")
		}
	}
	return errs.orNil()
}

func (e *ValidationError) checkDenyNames(field string, names []string, windows bool) {
	if len(names) > MaxManagedList {
		e.add(field, CodeTooMany, fmt.Sprintf("at most %d entries", MaxManagedList))
	}
	for i, name := range names {
		if !validName(name, windows) {
			e.add(fmt.Sprintf("%s[%d]", field, i), CodeInvalid, "must be a single file or directory name")
		}
	}
}

const envRefPattern = `\$\{env:` + device.EnvNamePattern + `\}`

var envRefTextPattern = regexp.MustCompile(envRefPattern)

func validateEnv(env map[string]string, windows bool) ValidationError {
	var errs ValidationError
	if len(env) > MaxManagedEnv {
		errs.add("terminal.env", CodeTooMany, fmt.Sprintf("at most %d variables", MaxManagedEnv))
		return errs
	}
	seen := make(map[string]bool, len(env))
	for _, name := range slices.Sorted(maps.Keys(env)) {
		field := "terminal.env." + name
		key := name
		if windows {
			key = strings.ToUpper(name)
		}
		switch {
		case !device.ValidEnvName(name):
			errs.add(field, CodeInvalid, "invalid environment variable name")
		case device.IsReservedEnvPrefix(name):
			errs.add(field, CodeReservedEnv, "REMOTE_MCP_* and AGENT_RELEASE_SIGNING_* variables are reserved")
		case seen[key]:
			errs.add(field, CodeDuplicate, "duplicate environment variable name")
		}
		seen[key] = true
		value := env[name]
		if len(value) > MaxEnvValueBytes || !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
			errs.add(field, CodeInvalid, "value must be valid text without NUL and at most 8 KiB")
		} else if !scanEnvRefs(value, nil) {
			errs.add(field, CodeInvalid, "invalid ${env:NAME} reference")
		}
	}
	return errs
}

// scanEnvRefs validates every ${env:NAME} reference and reports each name.
func scanEnvRefs(value string, visit func(name string)) bool {
	for {
		_, ref, found := strings.Cut(value, "${env:")
		if !found {
			return true
		}
		name, rest, closed := strings.Cut(ref, "}")
		if !closed || !device.ValidEnvName(name) || device.IsReservedEnvPrefix(name) {
			return false
		}
		if visit != nil {
			visit(name)
		}
		value = rest
	}
}

// ExpandEnvRefs replaces each ${env:NAME} with lookup's value, or an empty string
// when the variable is unset. The caller blocks the Agent's own credential name.
func ExpandEnvRefs(value string, lookup func(string) (string, bool)) (string, error) {
	if !scanEnvRefs(value, nil) {
		return "", errors.New("invalid ${env:NAME} reference")
	}
	return envRefTextPattern.ReplaceAllStringFunc(value, func(ref string) string {
		resolved, _ := lookup(ref[len("${env:") : len(ref)-1])
		return resolved
	}), nil
}

// EnvRefNames lists every Agent environment variable the configuration reads.
func (m ManagedConfig) EnvRefNames() []string {
	var names []string
	for _, value := range m.Terminal.Env {
		scanEnvRefs(value, func(name string) { names = append(names, name) })
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// DecodeManaged strictly decodes one JSON object, rejecting unknown fields.
func DecodeManaged(raw []byte) (ManagedConfig, error) {
	var m ManagedConfig
	if err := strictjson.DecodeBytes(raw, &m, strictjson.Options{}); err != nil {
		return ManagedConfig{}, fmt.Errorf("decode managed configuration: %w", err)
	}
	return m, nil
}

// PresentFields lists the managed fields explicitly present in stored content.
func PresentFields(raw []byte) []string {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil {
		return nil
	}
	var present []string
	for _, name := range []string{"workspace", "search"} {
		if _, ok := top[name]; ok {
			present = append(present, name)
		}
	}
	for group, names := range map[string][]string{
		"files":    {"allowed_roots", "deny_names", "deny_paths", "readonly_paths"},
		"terminal": {"shell", "login_env", "env"},
	} {
		var nested map[string]json.RawMessage
		if json.Unmarshal(top[group], &nested) != nil {
			continue
		}
		for _, name := range names {
			if _, ok := nested[name]; ok {
				present = append(present, group+"."+name)
			}
		}
	}
	slices.Sort(present)
	return present
}

// UsedFields lists fields whose normalized value differs from the default.
func (m ManagedConfig) UsedFields() []string {
	n := m.Normalize()
	used := []string{"workspace"}
	add := func(name string, nonDefault bool) {
		if nonDefault {
			used = append(used, name)
		}
	}
	add("files.allowed_roots", len(n.Files.AllowedRoots) > 0)
	add("files.deny_names", len(n.Files.DenyNames) > 0)
	add("files.deny_paths", len(n.Files.DenyPaths) > 0)
	add("files.readonly_paths", len(n.Files.ReadonlyPaths) > 0)
	add("search", n.Search.Engine != SearchEngineAuto || len(n.Search.IgnoreFiles) > 0 || len(n.Search.IgnoreRules) > 0)
	add("terminal.shell", n.Terminal.Shell != "")
	add("terminal.login_env", !n.Terminal.LoginEnvEnabled())
	add("terminal.env", len(n.Terminal.Env) > 0)
	slices.Sort(used)
	return used
}

// WithoutFields resets the named fields to their defaults.
func (m ManagedConfig) WithoutFields(names []string) ManagedConfig {
	for _, name := range names {
		switch name {
		case "files.allowed_roots":
			m.Files.AllowedRoots = nil
		case "files.deny_names":
			m.Files.DenyNames = nil
		case "files.deny_paths":
			m.Files.DenyPaths = nil
		case "files.readonly_paths":
			m.Files.ReadonlyPaths = nil
		case "search":
			m.Search = SearchConfig{}
		case "terminal.shell":
			m.Terminal.Shell = ""
		case "terminal.login_env":
			m.Terminal.LoginEnv = nil
		case "terminal.env":
			m.Terminal.Env = nil
		}
	}
	return m.Normalize()
}
