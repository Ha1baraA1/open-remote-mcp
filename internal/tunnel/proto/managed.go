package proto

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// ConfigApplyTimeout bounds one managed configuration publication.
const ConfigApplyTimeout = 15 * time.Second

// StartupShellSource marks an executable that may only be kept unchanged.
const StartupShellSource = "startup"

// Config acknowledgement field error strings are bounded by byte length.
const (
	MaxConfigAckErrors         = 64
	MaxConfigErrorFieldBytes   = 256
	MaxConfigErrorCodeBytes    = maxMachineCodeBytes
	MaxConfigErrorMessageBytes = 4096
)

// Agent managed_state values. Everything but ManagedOK means the Agent runs
// from its startup configuration.
const (
	ManagedOK           = "ok"
	ManagedAbsent       = "absent"
	ManagedReset        = "reset"
	ManagedIgnored      = "ignored"
	ManagedIncompatible = "incompatible"
)

// ConfigAck result codes.
const (
	ConfigOK          = "ok"
	ConfigRejected    = "rejected"
	ConfigConflict    = "conflict"
	ConfigUnconfirmed = "unconfirmed"
	ConfigBusy        = "busy"
	ConfigUnavailable = "unavailable"
	ConfigIgnored     = "ignored"
	ConfigSchema      = "unsupported_schema"
)

var (
	ErrConfigRejected    = errors.New("agent rejected the configuration")
	ErrConfigConflict    = errors.New("agent configuration version changed")
	ErrConfigUnconfirmed = errors.New("agent configuration was not confirmed")
	ErrConfigBusy        = errors.New("agent is busy")
	ErrConfigUnavailable = errors.New("agent connection is unavailable for configuration")
	ErrConfigIgnored     = errors.New("agent is ignoring managed configuration")
	ErrConfigSchema      = errors.New("agent does not support this configuration schema")
)

var configHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (c AgentCapabilities) Valid(windows bool) bool {
	if c.ConfigSchema <= 0 || c.ConfigSchema > 1<<16 || len(c.ManagedFields) > 64 ||
		!device.ValidShells(c.Shells, windows) {
		return false
	}
	for i, f := range c.ManagedFields {
		if !ValidHeaderValue(f.Name, 64) || f.Apply != config.ApplyHot && f.Apply != config.ApplyNewSession ||
			slices.ContainsFunc(c.ManagedFields[:i], func(other config.ManagedField) bool { return other.Name == f.Name }) {
			return false
		}
	}
	return true
}

func (s AgentConfigState) Valid() bool {
	switch s.ManagedState {
	case ManagedOK, ManagedAbsent, ManagedReset, ManagedIgnored, ManagedIncompatible:
	default:
		return false
	}
	if s.ConfigVersion < 0 || !configHash.MatchString(s.ContentHash) || len(s.Fallbacks) > 8 ||
		(s.ManagedState == ManagedOK) != (s.ConfigVersion > 0) ||
		(s.ManagedState == ManagedIncompatible) != (s.Degraded != nil) ||
		s.Degraded != nil && !s.Degraded.valid() {
		return false
	}
	for _, f := range s.Fallbacks {
		if !ValidHeaderValue(f.Field, 64) || !validMachineCode(f.Reason) ||
			!boundedText(f.Configured, device.MaxHostPathLength) || !boundedText(f.Effective, device.MaxHostPathLength) {
			return false
		}
	}
	if !s.Effective.Valid() {
		return false
	}
	return s.StartupConfig == nil || s.StartupConfig.Valid() &&
		device.IsWindowsHostPath(s.StartupConfig.Workspace) == device.IsWindowsHostPath(s.Effective.Workspace)
}

func (d DegradedDetail) valid() bool {
	switch d.Code {
	case "unreadable", "undecodable", "unsupported_schema", "hash_mismatch", "restriction_violation", "install_failed":
	default:
		return false
	}
	return boundedText(d.Message, 1024) && (len(d.Errors) == 0 ||
		d.Code == "restriction_violation" && validConfigFieldErrors(d.Errors))
}

func (r AgentConfigReport) Valid() bool {
	windows := device.IsWindowsHostPath(r.State.Effective.Workspace)
	return r.Capabilities.Valid(windows) && r.LocalRestrictions.Validate(windows) == nil && r.State.Valid() &&
		(!r.PersistenceUnconfirmed || r.State.ManagedState == ManagedOK)
}

func (p ConfigPublish) Valid() bool {
	return p.ConfigVersion > p.BaseVersion && p.BaseVersion >= 0 && p.ConfigSchema > 0 && configHash.MatchString(p.ContentHash) &&
		configHash.MatchString(p.BaseHash) && p.Content.Terminal.LoginEnv != nil && p.Content.Validate() == nil
}

func (a ConfigAck) Valid() bool {
	if _, known := configErrors[a.Result]; !known {
		return false
	}
	applied := a.Result == ConfigOK || a.Result == ConfigUnconfirmed
	if !a.State.Valid() || applied != (a.AppliedPaths != nil) ||
		a.StaleSessions < 0 || !applied && a.StaleSessions != 0 ||
		a.Result == ConfigOK && (a.State.ManagedState != ManagedOK || a.Message != "") ||
		!boundedText(a.Message, 1024) || len(a.Errors) > 0 && a.Result != ConfigRejected ||
		!validConfigFieldErrors(a.Errors) {
		return false
	}
	if applied {
		return a.AppliedPaths.Valid() &&
			device.IsWindowsHostPath(a.AppliedPaths.Workspace) == device.IsWindowsHostPath(a.State.Effective.Workspace)
	}
	return true
}

func validConfigFieldErrors(errs []config.FieldError) bool {
	if len(errs) > MaxConfigAckErrors {
		return false
	}
	for _, e := range errs {
		if !boundedText(e.Field, MaxConfigErrorFieldBytes) || !validMachineCode(e.Code) ||
			!boundedText(e.Message, MaxConfigErrorMessageBytes) {
			return false
		}
	}
	return true
}

var configErrors = map[string]error{
	ConfigOK:          nil,
	ConfigRejected:    ErrConfigRejected,
	ConfigConflict:    ErrConfigConflict,
	ConfigUnconfirmed: ErrConfigUnconfirmed,
	ConfigBusy:        ErrConfigBusy,
	ConfigUnavailable: ErrConfigUnavailable,
	ConfigIgnored:     ErrConfigIgnored,
	ConfigSchema:      ErrConfigSchema,
}

// ConfigResultError maps an acknowledgement code to its error.
func ConfigResultError(result string) error {
	if err, ok := configErrors[result]; ok {
		return err
	}
	return ErrConfigRejected
}

// ConfigErrorResult maps a local error to the code an acknowledgement carries.
func ConfigErrorResult(err error) string {
	if err == nil {
		return ConfigOK
	}
	// Keep precedence deterministic for joined errors.
	for _, code := range [...]string{ConfigConflict, ConfigUnconfirmed, ConfigBusy, ConfigIgnored, ConfigSchema, ConfigUnavailable} {
		if errors.Is(err, configErrors[code]) {
			return code
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ConfigUnavailable
	}
	return ConfigRejected
}

// SupportsField reports whether the Agent declared a managed field.
func (c AgentCapabilities) SupportsField(name string) bool {
	return slices.ContainsFunc(c.ManagedFields, func(f config.ManagedField) bool { return f.Name == name })
}

// Clone returns a report that shares no slices or maps with the original.
func (r AgentConfigReport) Clone() AgentConfigReport {
	r.Capabilities.ManagedFields = slices.Clone(r.Capabilities.ManagedFields)
	r.Capabilities.Shells = slices.Clone(r.Capabilities.Shells)
	r.LocalRestrictions = r.LocalRestrictions.Clone()
	r.State.Fallbacks = slices.Clone(r.State.Fallbacks)
	r.State.Effective = cloneReportedConfig(r.State.Effective)
	if r.State.StartupConfig != nil {
		startup := cloneReportedConfig(*r.State.StartupConfig)
		r.State.StartupConfig = &startup
	}
	if r.State.Degraded != nil {
		degraded := *r.State.Degraded
		degraded.Errors = slices.Clone(degraded.Errors)
		r.State.Degraded = &degraded
	}
	return r
}

func cloneReportedConfig(c config.ReportedConfig) config.ReportedConfig {
	c.Files.AllowedRoots = slices.Clone(c.Files.AllowedRoots)
	c.Files.DenyNames = slices.Clone(c.Files.DenyNames)
	c.Files.DenyPaths = slices.Clone(c.Files.DenyPaths)
	c.Files.ReadonlyPaths = slices.Clone(c.Files.ReadonlyPaths)
	c.Search = c.Search.Clone()
	c.Terminal.Env = maps.Clone(c.Terminal.Env)
	return c
}
