package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	defaultCapabilityTimeoutSeconds = 20
	defaultCapabilityMinLength      = 1
	defaultCapabilityMaxLength      = 256
	maxCapabilityPatternBytes       = 256
	maxCapabilityEnumItemBytes      = 256
)

// CapabilityConfig defines one host-pinned, non-shell capability declared only
// in the Agent's local startup configuration (never in ManagedConfig).
type CapabilityConfig struct {
	Name              string                         `json:"name"`
	Summary           string                         `json:"summary"`
	Description       string                         `json:"description,omitempty"`
	Executable        string                         `json:"executable"`
	ProtectedPaths    []string                       `json:"protected_paths,omitempty"`
	Cwd               string                         `json:"cwd,omitempty"`
	Env               map[string]string              `json:"env,omitempty"`
	MaxTimeoutSeconds *int                           `json:"max_timeout_seconds,omitempty"`
	RequireApproval   bool                           `json:"require_approval,omitempty"`
	Params            map[string]CapabilityParamSpec `json:"params,omitempty"`
	Argv              []CapabilityArgSpec            `json:"argv"`
}

// CapabilityParamSpec defines one scalar capability parameter ("string", "integer", or "boolean").
type CapabilityParamSpec struct {
	Type             string          `json:"type"`
	Required         bool            `json:"required,omitempty"`
	Description      string          `json:"description,omitempty"`
	Default          json.RawMessage `json:"default,omitempty"`
	Enum             []string        `json:"enum,omitempty"`
	Pattern          string          `json:"pattern,omitempty"`
	MinLength        *int            `json:"min_length,omitempty"`
	MaxLength        *int            `json:"max_length,omitempty"`
	AllowLeadingDash bool            `json:"allow_leading_dash,omitempty"`
	Min              *int64          `json:"min,omitempty"`
	Max              *int64          `json:"max,omitempty"`
}

// CapabilityArgSpec describes one argv element in exactly one of three mutually exclusive forms:
//   - Fixed literal: {lit}
//   - Positional scalar parameter: {param} (string or integer)
//   - Flag-bound parameter: {flag, param, join?} (join is "" or "="; boolean requires join == "")
type CapabilityArgSpec struct {
	Lit   *string `json:"lit,omitempty"`
	Param string  `json:"param,omitempty"`
	Flag  string  `json:"flag,omitempty"`
	Join  string  `json:"join,omitempty"`
}

func (c CapabilityConfig) EffectiveMaxTimeoutSeconds() int {
	if c.MaxTimeoutSeconds == nil {
		return defaultCapabilityTimeoutSeconds
	}
	return *c.MaxTimeoutSeconds
}

func (p CapabilityParamSpec) EffectiveStringLengths() (minLen, maxLen int) {
	minLen, maxLen = defaultCapabilityMinLength, defaultCapabilityMaxLength
	if p.MinLength != nil {
		minLen = *p.MinLength
	}
	if p.MaxLength != nil {
		maxLen = *p.MaxLength
	}
	return minLen, maxLen
}

// ValidateCapabilityExecutablePath enforces platform path rules and the Windows .exe hard whitelist.
func ValidateCapabilityExecutablePath(path string, windows bool) error {
	if !validPathForPlatform(path, windows) {
		return errors.New("executable must be a valid absolute path for this platform")
	}
	if !windows {
		return nil
	}
	return device.ValidateWindowsCapabilityExecutable(path)
}

func validCapabilityProtectedPath(path string, windows bool) bool {
	if !validPathForPlatform(path, windows) {
		return false
	}
	// A child opening a literal path can follow a symlink before "..", while lexical cleaning removes both.
	if windows {
		path = strings.ReplaceAll(path, "\\", "/")
	}
	for part := range strings.SplitSeq(path, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// ValidateCapabilityResolvedExecutable checks the resolved executable of a validated
// capability. Only aliases can introduce PowerShell after argv validation.
func ValidateCapabilityResolvedExecutable(canonicalExec string, cap CapabilityConfig, windows bool) error {
	if err := ValidateCapabilityExecutablePath(canonicalExec, windows); err != nil {
		return err
	}
	if windows && device.IsWindowsPowerShellExecutable(canonicalExec) && !device.IsWindowsPowerShellExecutable(cap.Executable) {
		return validateWindowsPowerShellArgv(cap)
	}
	return nil
}

// WindowsPowerShellScriptIndex locates the script of an already validated PowerShell capability.
func WindowsPowerShellScriptIndex(cap CapabilityConfig) int {
	for i, item := range cap.Argv {
		if item.Lit != nil && equalASCIIFold(*item.Lit, "-File") {
			return i + 1
		}
	}
	panic("validated PowerShell capability missing -File")
}

// CapabilityConfigPaths returns all configured host paths (executables and protected_paths)
// that must remain isolated from workspace and files.allowed_roots.
func CapabilityConfigPaths(caps []CapabilityConfig) []string {
	var paths []string
	for _, cap := range caps {
		if cap.Executable != "" {
			paths = append(paths, cap.Executable)
		}
		for _, p := range cap.ProtectedPaths {
			if p != "" {
				paths = append(paths, p)
			}
		}
	}
	return paths
}

// ValidateCapabilities validates all declarative capability configs in AgentConfig.
func ValidateCapabilities(caps []CapabilityConfig, tokenEnv string, windows bool) error {
	if len(caps) == 0 {
		return nil
	}
	if len(caps) > limits.MaxCapabilitiesPerDevice {
		return fmt.Errorf("capabilities: at most %d capabilities are supported", limits.MaxCapabilitiesPerDevice)
	}
	seenNames := make(map[string]struct{}, len(caps))
	for i, cap := range caps {
		prefix := fmt.Sprintf("capabilities[%d]", i)
		if !device.ValidCapabilityName(cap.Name) {
			return fmt.Errorf("%s.name: invalid capability name %q", prefix, cap.Name)
		}
		if _, dup := seenNames[cap.Name]; dup {
			return fmt.Errorf("%s.name: duplicate capability %q", prefix, cap.Name)
		}
		seenNames[cap.Name] = struct{}{}

		if cap.Summary == "" || len(cap.Summary) > limits.MaxCapabilitySummaryBytes ||
			!utf8.ValidString(cap.Summary) || strings.TrimSpace(cap.Summary) != cap.Summary ||
			strings.IndexFunc(cap.Summary, unicode.IsControl) >= 0 {
			return fmt.Errorf("%s.summary: must be a single-line non-empty string up to %d bytes", prefix, limits.MaxCapabilitySummaryBytes)
		}
		if len(cap.Description) > limits.MaxCapabilityDescriptionBytes || !utf8.ValidString(cap.Description) ||
			strings.IndexFunc(cap.Description, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) >= 0 {
			return fmt.Errorf("%s.description: exceeds %d bytes or contains invalid control characters", prefix, limits.MaxCapabilityDescriptionBytes)
		}
		if err := ValidateCapabilityExecutablePath(cap.Executable, windows); err != nil {
			return fmt.Errorf("%s.executable: %w", prefix, err)
		}
		if len(cap.ProtectedPaths) > limits.MaxCapabilityProtectedPaths {
			return fmt.Errorf("%s.protected_paths: at most %d paths are supported", prefix, limits.MaxCapabilityProtectedPaths)
		}
		for j, p := range cap.ProtectedPaths {
			if !validCapabilityProtectedPath(p, windows) {
				return fmt.Errorf("%s.protected_paths[%d]: must be an absolute path without '..' components", prefix, j)
			}
		}
		if cap.Cwd != "" && !validPathForPlatform(cap.Cwd, windows) {
			return fmt.Errorf("%s.cwd: must be an absolute path for this platform", prefix)
		}
		if err := validateCapabilityEnv(cap.Env, tokenEnv, windows); err != nil {
			return fmt.Errorf("%s.env: %w", prefix, err)
		}
		if seconds := cap.EffectiveMaxTimeoutSeconds(); seconds < 1 || seconds > limits.JobMaxTimeoutSeconds {
			return fmt.Errorf("%s.max_timeout_seconds: must be between 1 and %d", prefix, limits.JobMaxTimeoutSeconds)
		}
		if err := validateCapabilityParamsAndArgv(cap, windows); err != nil {
			return fmt.Errorf("%s (%s): %w", prefix, cap.Name, err)
		}
	}
	return nil
}

func validateCapabilityEnv(env map[string]string, tokenEnv string, windows bool) error {
	if len(env) == 0 {
		return nil
	}
	if errs := validateEnv(env, windows); len(errs) > 0 {
		return errs
	}
	for name, raw := range env {
		if tokenEnv != "" && device.MatchesEnvName(name, tokenEnv, windows) {
			return fmt.Errorf("variable %q must not override token_env", name)
		}
		var refErr error
		scanEnvRefs(raw, func(ref string) {
			if tokenEnv != "" && device.MatchesEnvName(ref, tokenEnv, windows) {
				refErr = fmt.Errorf("variable %q must not reference token_env", name)
			}
		})
		if refErr != nil {
			return refErr
		}
	}
	return nil
}

func validateCapabilityParamsAndArgv(cap CapabilityConfig, windows bool) error {
	if len(cap.Params) > limits.MaxCapabilityParams {
		return fmt.Errorf("params: at most %d parameters are supported", limits.MaxCapabilityParams)
	}
	for _, name := range slices.Sorted(maps.Keys(cap.Params)) {
		if !device.ValidCapabilityParamName(name) {
			return fmt.Errorf("params.%s: invalid parameter name", name)
		}
		spec := cap.Params[name]
		if spec.Required && len(spec.Default) > 0 {
			return fmt.Errorf("params.%s.default: a required parameter cannot have a default", name)
		}
		if len(spec.Description) > limits.MaxCapabilityDescriptionBytes || !utf8.ValidString(spec.Description) ||
			strings.IndexFunc(spec.Description, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) >= 0 {
			return fmt.Errorf("params.%s.description: invalid description", name)
		}
		switch spec.Type {
		case "string":
			if spec.Min != nil || spec.Max != nil {
				return fmt.Errorf("params.%s: min/max are only valid for integer parameters", name)
			}
			minLen, maxLen := spec.EffectiveStringLengths()
			if minLen < 0 || maxLen < 1 || minLen > maxLen || maxLen > limits.MaxCapabilityStringBytes {
				return fmt.Errorf("params.%s: invalid min_length/max_length (%d..%d)", name, minLen, maxLen)
			}
			if spec.Pattern != "" {
				if len(spec.Pattern) > maxCapabilityPatternBytes || !utf8.ValidString(spec.Pattern) {
					return fmt.Errorf("params.%s.pattern: exceeds %d bytes", name, maxCapabilityPatternBytes)
				}
				if _, err := regexp.Compile(spec.Pattern); err != nil {
					return fmt.Errorf("params.%s.pattern: invalid RE2 expression", name)
				}
			}
			if spec.Enum != nil {
				if len(spec.Enum) == 0 || len(spec.Enum) > limits.MaxCapabilityEnumItems {
					return fmt.Errorf("params.%s.enum: must contain 1..%d items", name, limits.MaxCapabilityEnumItems)
				}
				seenEnum := make(map[string]struct{}, len(spec.Enum))
				for _, item := range spec.Enum {
					if item == "" || len(item) > maxCapabilityEnumItemBytes {
						return fmt.Errorf("params.%s.enum: items must be non-empty and at most %d bytes", name, maxCapabilityEnumItemBytes)
					}
					if _, dup := seenEnum[item]; dup {
						return fmt.Errorf("params.%s.enum: duplicate item", name)
					}
					seenEnum[item] = struct{}{}
					if err := validateCapabilityStringValue(name, spec, item, windows); err != nil {
						return fmt.Errorf("params.%s.enum: %w", name, err)
					}
				}
			}
		case "integer":
			if spec.Enum != nil || spec.Pattern != "" || spec.MinLength != nil || spec.MaxLength != nil || spec.AllowLeadingDash {
				return fmt.Errorf("params.%s: string constraints are invalid for integer parameters", name)
			}
			if spec.Min == nil || spec.Max == nil || *spec.Min > *spec.Max {
				return fmt.Errorf("params.%s: integer parameters require min <= max", name)
			}
		case "boolean":
			if spec.Enum != nil || spec.Pattern != "" || spec.MinLength != nil || spec.MaxLength != nil || spec.AllowLeadingDash || spec.Min != nil || spec.Max != nil {
				return fmt.Errorf("params.%s: range/string constraints are invalid for boolean parameters", name)
			}
		default:
			return fmt.Errorf("params.%s.type: must be string, integer, or boolean", name)
		}
		if len(bytes.TrimSpace(spec.Default)) > 0 {
			if _, err := decodeCapabilityScalar(name, spec, spec.Default, windows); err != nil {
				return fmt.Errorf("params.%s.default: %w", name, err)
			}
		}
	}

	if len(cap.Argv) == 0 || len(cap.Argv) > limits.MaxCapabilityArgvItems {
		return fmt.Errorf("argv: must contain 1..%d items", limits.MaxCapabilityArgvItems)
	}
	referenced := make(map[string]bool, len(cap.Params))
	for i, item := range cap.Argv {
		switch {
		case item.Lit != nil:
			if item.Param != "" || item.Flag != "" || item.Join != "" {
				return fmt.Errorf("argv[%d]: lit cannot be combined with param, flag, or join", i)
			}
			if *item.Lit == "" || !utf8.ValidString(*item.Lit) || strings.ContainsRune(*item.Lit, 0) {
				return fmt.Errorf("argv[%d]: lit must be non-empty valid UTF-8 without NUL", i)
			}
		case item.Flag == "" && item.Param != "":
			if item.Join != "" {
				return fmt.Errorf("argv[%d]: join requires flag", i)
			}
			spec, ok := cap.Params[item.Param]
			if !ok {
				return fmt.Errorf("argv[%d]: unknown param %q", i, item.Param)
			}
			if spec.Type == "boolean" {
				return fmt.Errorf("argv[%d]: boolean param %q requires flag", i, item.Param)
			}
			referenced[item.Param] = true
		case item.Flag != "" && item.Param != "":
			if !strings.HasPrefix(item.Flag, "-") || len(item.Flag) > 128 ||
				strings.IndexFunc(item.Flag, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
				return fmt.Errorf("argv[%d]: invalid flag %q", i, item.Flag)
			}
			spec, ok := cap.Params[item.Param]
			if !ok {
				return fmt.Errorf("argv[%d]: unknown param %q", i, item.Param)
			}
			if item.Join != "" && item.Join != "=" {
				return fmt.Errorf("argv[%d]: join must be empty or \"=\"", i)
			}
			if spec.Type == "boolean" && item.Join != "" {
				return fmt.Errorf("argv[%d]: boolean param %q does not support join", i, item.Param)
			}
			referenced[item.Param] = true
		default:
			return fmt.Errorf("argv[%d]: must specify lit, param, or flag+param", i)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(cap.Params)) {
		if !referenced[name] {
			return fmt.Errorf("params.%s: declared parameter is never referenced in argv", name)
		}
	}
	if windows && device.IsWindowsPowerShellExecutable(cap.Executable) {
		return validateWindowsPowerShellArgv(cap)
	}
	return nil
}

func validateWindowsPowerShellArgv(cap CapabilityConfig) error {
	fileIdx := -1
	for i, item := range cap.Argv {
		if item.Lit != nil && equalASCIIFold(*item.Lit, "-File") {
			if fileIdx >= 0 {
				return fmt.Errorf("argv[%d]: PowerShell capability must not specify -File more than once", i)
			}
			fileIdx = i
		} else if equalASCIIFold(item.Flag, "-File") {
			return fmt.Errorf("argv[%d]: PowerShell capability must not pass -File as a dynamic flag", i)
		}
	}
	if fileIdx < 0 {
		return errors.New("argv: PowerShell capability must specify -File with a literal path listed in protected_paths")
	}
	noProfile := false
	for i := 0; i < fileIdx; i++ {
		item := cap.Argv[i]
		if item.Lit == nil {
			return fmt.Errorf("argv[%d]: PowerShell capability only allows literal engine switches before -File", i)
		}
		lit := *item.Lit
		switch {
		case equalASCIIFold(lit, "-NoProfile"):
			noProfile = true
		case equalASCIIFold(lit, "-NoLogo"),
			equalASCIIFold(lit, "-NonInteractive"),
			equalASCIIFold(lit, "-Sta"),
			equalASCIIFold(lit, "-Mta"):
		case equalASCIIFold(lit, "-ExecutionPolicy"):
			if i+1 >= fileIdx || cap.Argv[i+1].Lit == nil {
				return fmt.Errorf("argv[%d]: PowerShell -ExecutionPolicy must be followed by a literal policy value before -File", i)
			}
			policy := *cap.Argv[i+1].Lit
			if !isAllowedPowerShellExecutionPolicy(policy) {
				return fmt.Errorf("argv[%d]: PowerShell execution policy is not allowed", i+1)
			}
			i++
		default:
			return fmt.Errorf("argv[%d]: PowerShell switch is not allowed before -File", i)
		}
	}
	if !noProfile {
		return errors.New("argv: PowerShell capability must specify -NoProfile before -File")
	}
	if fileIdx+1 >= len(cap.Argv) || cap.Argv[fileIdx+1].Lit == nil {
		return fmt.Errorf("argv[%d]: PowerShell -File must be followed by a literal protected script path", fileIdx)
	}
	scriptPath := *cap.Argv[fileIdx+1].Lit
	if !validCapabilityProtectedPath(scriptPath, true) {
		return fmt.Errorf("argv[%d]: PowerShell -File target must be an absolute Windows path without '..' components", fileIdx+1)
	}
	cleanScript := device.CleanHostPath(scriptPath)
	if !slices.ContainsFunc(cap.ProtectedPaths, func(p string) bool {
		return strings.EqualFold(device.CleanHostPath(p), cleanScript)
	}) {
		return fmt.Errorf("argv[%d]: PowerShell -File target must be listed in protected_paths", fileIdx+1)
	}
	return nil
}

func isAllowedPowerShellExecutionPolicy(policy string) bool {
	return equalASCIIFold(policy, "Default") ||
		equalASCIIFold(policy, "AllSigned") ||
		equalASCIIFold(policy, "RemoteSigned") ||
		equalASCIIFold(policy, "Bypass") ||
		equalASCIIFold(policy, "Unrestricted")
}

func equalASCIIFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// CapabilityParamsSummary returns the deterministic parameter summary list ordered by
// first reference in argv, appending "?" to optional parameters.
func CapabilityParamsSummary(cap CapabilityConfig) []string {
	if len(cap.Params) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(cap.Params))
	out := make([]string, 0, len(cap.Params))
	for _, item := range cap.Argv {
		if item.Param == "" {
			continue
		}
		if _, exists := seen[item.Param]; exists {
			continue
		}
		seen[item.Param] = struct{}{}
		label := item.Param
		if !cap.Params[item.Param].Required {
			label += "?"
		}
		out = append(out, label)
	}
	return out
}

// BuildCapabilityInputSchema deterministically compiles a closed Draft 2020-12 JSON Schema
// for a validated CapabilityConfig.
func BuildCapabilityInputSchema(cap CapabilityConfig) (json.RawMessage, error) {
	props := make(map[string]any, len(cap.Params))
	var required []string
	for _, name := range slices.Sorted(maps.Keys(cap.Params)) {
		spec := cap.Params[name]
		prop := map[string]any{"type": spec.Type}
		if spec.Description != "" {
			prop["description"] = spec.Description
		}
		switch spec.Type {
		case "string":
			minLen, maxLen := spec.EffectiveStringLengths()
			prop["minLength"] = minLen
			prop["maxLength"] = maxLen
			if len(spec.Enum) > 0 {
				prop["enum"] = slices.Clone(spec.Enum)
			}
			if spec.Pattern != "" {
				prop["pattern"] = spec.Pattern
			}
		case "integer":
			prop["minimum"] = *spec.Min
			prop["maximum"] = *spec.Max
		}
		if len(bytes.TrimSpace(spec.Default)) > 0 {
			var def any
			dec := json.NewDecoder(bytes.NewReader(spec.Default))
			dec.UseNumber()
			if err := dec.Decode(&def); err != nil {
				return nil, err
			}
			prop["default"] = def
		}
		props[name] = prop
		if spec.Required {
			required = append(required, name)
		}
	}
	schema := device.ObjectSchema(props, required...)
	encoded, err := json.Marshal(schema)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

func hasControlChar(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

func validateCapabilityStringValue(name string, spec CapabilityParamSpec, value string, windows bool) error {
	if !utf8.ValidString(value) || hasControlChar(value) {
		return fmt.Errorf("parameter %q contains invalid UTF-8 or control characters", name)
	}
	if len(value) > limits.MaxCapabilityStringBytes {
		return fmt.Errorf("parameter %q exceeds %d bytes", name, limits.MaxCapabilityStringBytes)
	}
	minLen, maxLen := spec.EffectiveStringLengths()
	runes := utf8.RuneCountInString(value)
	if runes < minLen || runes > maxLen {
		return fmt.Errorf("parameter %q length must be between %d and %d characters", name, minLen, maxLen)
	}
	if !spec.AllowLeadingDash && strings.HasPrefix(value, "-") {
		return fmt.Errorf("parameter %q must not start with '-'", name)
	}
	if windows && !spec.AllowLeadingDash && spec.Pattern == "" && len(spec.Enum) == 0 && strings.HasPrefix(value, "/") {
		return fmt.Errorf("parameter %q must not start with '/' on Windows", name)
	}
	if len(spec.Enum) > 0 && !slices.Contains(spec.Enum, value) {
		return fmt.Errorf("parameter %q must be one of the allowed enum values", name)
	}
	if spec.Pattern != "" {
		re, err := regexp.Compile(spec.Pattern)
		if err != nil || !re.MatchString(value) {
			return fmt.Errorf("parameter %q does not match required pattern", name)
		}
	}
	return nil
}

func decodeCapabilityScalar(name string, spec CapabilityParamSpec, raw json.RawMessage, windows bool) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("parameter %q must not be null", name)
	}
	switch spec.Type {
	case "string":
		var value string
		if err := json.Unmarshal(trimmed, &value); err != nil {
			return nil, fmt.Errorf("parameter %q must be a string", name)
		}
		if err := validateCapabilityStringValue(name, spec, value, windows); err != nil {
			return nil, err
		}
		return value, nil
	case "integer":
		if bytes.ContainsAny(trimmed, ".eE\"") {
			return nil, fmt.Errorf("parameter %q must be an integer", name)
		}
		value, err := strconv.ParseInt(string(trimmed), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parameter %q must be an integer", name)
		}
		if value < *spec.Min || value > *spec.Max {
			return nil, fmt.Errorf("parameter %q must be between %d and %d", name, *spec.Min, *spec.Max)
		}
		return value, nil
	case "boolean":
		if bytes.Equal(trimmed, []byte("true")) {
			return true, nil
		}
		if bytes.Equal(trimmed, []byte("false")) {
			return false, nil
		}
		return nil, fmt.Errorf("parameter %q must be a boolean", name)
	default:
		return nil, fmt.Errorf("unsupported parameter type %q", spec.Type)
	}
}

// ValidateAndExpandCapabilityArgs validates raw JSON parameter values against cap's
// scalar specifications (applying defaults) and expands cap.Argv without shell evaluation.
func ValidateAndExpandCapabilityArgs(cap CapabilityConfig, rawArgs map[string]json.RawMessage, windows bool) ([]string, error) {
	for key := range rawArgs {
		if _, ok := cap.Params[key]; !ok {
			return nil, fmt.Errorf("unknown parameter %q", key)
		}
	}
	resolved := make(map[string]any, len(cap.Params))
	for _, name := range slices.Sorted(maps.Keys(cap.Params)) {
		spec := cap.Params[name]
		raw, provided := rawArgs[name]
		switch {
		case provided:
			val, err := decodeCapabilityScalar(name, spec, raw, windows)
			if err != nil {
				return nil, err
			}
			resolved[name] = val
		case len(bytes.TrimSpace(spec.Default)) > 0:
			val, err := decodeCapabilityScalar(name, spec, spec.Default, windows)
			if err != nil {
				return nil, err
			}
			resolved[name] = val
		case spec.Required:
			return nil, fmt.Errorf("missing required parameter %q", name)
		}
	}

	argv := make([]string, 0, len(cap.Argv))
	for _, item := range cap.Argv {
		if item.Lit != nil {
			argv = append(argv, *item.Lit)
			continue
		}
		val, present := resolved[item.Param]
		if !present {
			continue
		}
		spec := cap.Params[item.Param]
		if spec.Type == "boolean" {
			if val.(bool) {
				argv = append(argv, item.Flag)
			}
			continue
		}
		var formatted string
		switch v := val.(type) {
		case string:
			formatted = v
		case int64:
			formatted = strconv.FormatInt(v, 10)
		default:
			return nil, fmt.Errorf("unexpected value type for %q", item.Param)
		}
		if item.Flag == "" {
			argv = append(argv, formatted)
		} else if item.Join == "=" {
			argv = append(argv, item.Flag+"="+formatted)
		} else {
			argv = append(argv, item.Flag, formatted)
		}
	}
	return argv, nil
}

// ValidateCapabilityScalarFromAny validates a decoded JSON value (as produced by
// mcpserver's schema validator) for control characters and leading-dash rules.
func ValidateCapabilityStringRuntime(name, value string, allowLeadingDash, hasPatternOrEnum, windows bool) error {
	if !utf8.ValidString(value) || hasControlChar(value) {
		return fmt.Errorf("parameter %q contains invalid UTF-8 or control characters", name)
	}
	if len(value) > limits.MaxCapabilityStringBytes {
		return fmt.Errorf("parameter %q exceeds %d bytes", name, limits.MaxCapabilityStringBytes)
	}
	if !allowLeadingDash && strings.HasPrefix(value, "-") {
		return fmt.Errorf("parameter %q must not start with '-'", name)
	}
	if windows && !allowLeadingDash && !hasPatternOrEnum && strings.HasPrefix(value, "/") {
		return fmt.Errorf("parameter %q must not start with '/' on Windows", name)
	}
	return nil
}
