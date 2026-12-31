package proto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	maxMachineCodeBytes = 64
	maxJobIDsPerList    = 32
	maxJobIDBytes       = 128
)

var (
	instanceIDPattern  = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	machineCodePattern = regexp.MustCompile(`^[a-z0-9_]+$`)
)

// RegisterHead is the frozen portion of registration understood across
// protocol generations.
type RegisterHead struct {
	Proto    int                `json:"proto"`
	DeviceID string             `json:"device_id"`
	Agent    agentrelease.Agent `json:"agent"`
}

type Register struct {
	RegisterHead
	HostEnv       HostEnv           `json:"host_env"`
	Facts         HostFacts         `json:"facts"`
	Config        AgentConfigReport `json:"config"`
	IsolatedPaths []string          `json:"isolated_paths"`
	Runtime       RuntimeBoot       `json:"runtime"`
	Jobs          JobInventory      `json:"jobs"`
}

// CheckReportBudget reserves space for any later log change and job snapshot.
// The caller supplies the fixed isolated paths, without the runtime log directory.
func (r Register) CheckReportBudget() error {
	// Four paths cover the isolated directory, log directory, file and default.
	// Each JSON string may cost six bytes per input byte plus quotes and comma.
	// The extra KiB covers field names, punctuation and the runtime ACK ID.
	const logBytes = 4 * (6*device.MaxHostPathLength + 3)
	const jobBytes = 2 * maxJobIDsPerList * (6*maxJobIDBytes + 3)
	const reserve = logBytes + jobBytes + (1 << 10)
	frame, err := marshalFrame(KindRegister, "", r)
	if err != nil {
		return err
	}
	if len(frame) > maxPathReportFrame-reserve {
		return fmt.Errorf("registered host facts and isolated paths: %w", ErrFrameTooLarge)
	}
	return nil
}

type RegisterAck struct {
	Proto  int        `json:"proto"`
	ConnID uint64     `json:"conn_id,omitempty"`
	Error  *WireError `json:"error,omitempty"`
}

type WireError struct {
	Code          string `json:"code"`
	Message       string `json:"message,omitempty"`
	RetryAfterSec int    `json:"retry_after_sec,omitempty"`
}

// HostEnv is private registration diagnostics for the owning account.
type HostEnv struct {
	Hostname   string `json:"hostname,omitempty"`
	OSUser     string `json:"os_user"`
	InstanceID string `json:"instance_id"`
}

type ResolvedPaths struct {
	Workspace    string   `json:"workspace"`
	Shell        string   `json:"shell"`
	AllowedRoots []string `json:"allowed_roots,omitempty"`
}

type HostFacts struct {
	ResolvedPaths
	DisabledTools []string                    `json:"disabled_tools,omitempty"`
	AskTools      []string                    `json:"ask_tools,omitempty"`
	Capabilities  []device.CapabilityManifest `json:"capabilities,omitempty"`
}

type JobInventory struct {
	Active        []string `json:"active,omitempty"`
	PendingResult []string `json:"pending_result,omitempty"`
}

// CallTrace carries only the correlation fields needed on the Agent.
type CallTrace struct {
	RequestID string `json:"request_id"`
	GrantID   string `json:"grant_id"`
}

type ToolCall struct {
	Name                string          `json:"name"`
	Args                json.RawMessage `json:"args"`
	Trace               CallTrace       `json:"trace"`
	ApprovalFingerprint string          `json:"approval_fingerprint,omitempty"`
}

type JobStart struct {
	Name                string          `json:"name"`
	Args                json.RawMessage `json:"args"`
	TimeoutSeconds      int             `json:"timeout_seconds"`
	Trace               CallTrace       `json:"trace"`
	ApprovalFingerprint string          `json:"approval_fingerprint,omitempty"`
}

// HeartbeatStats contains the Agent's latest non-sensitive runtime snapshot.
type HeartbeatStats struct {
	UptimeSec          int64 `json:"uptime_sec"`
	MemBytes           int64 `json:"mem_bytes"`
	MemLimitBytes      int64 `json:"mem_limit_bytes"`
	Goroutines         int32 `json:"goroutines"`
	ActiveCalls        int32 `json:"active_calls"`
	ActiveJobs         int32 `json:"active_jobs"`
	PendingResults     int32 `json:"pending_results"`
	PendingResultBytes int64 `json:"pending_result_bytes"`
}

type ExecStats struct {
	ExecMs          int64  `json:"exec_ms"`
	ProcessMs       *int64 `json:"process_ms,omitempty"`
	DroppedProgress int64  `json:"dropped_progress,omitempty"`
}

type ToolResult struct {
	Result device.Result `json:"result"`
	Stats  *ExecStats    `json:"stats,omitempty"`
}

type JobProgress struct {
	Stream string `json:"stream"`
	Chunk  string `json:"chunk"`
	// DroppedChunks counts chunks lost since the previous sent progress frame.
	DroppedChunks int64 `json:"dropped_chunks,omitempty"`
}

type AgentCapabilities struct {
	ConfigSchema  int                   `json:"config_schema"`
	ManagedFields []config.ManagedField `json:"managed_fields"`
	Shells        []device.Shell        `json:"shells"`
}

type DegradedDetail struct {
	Code    string              `json:"code"`
	Message string              `json:"message,omitempty"`
	Errors  []config.FieldError `json:"errors,omitempty"`
}

type FieldFallback struct {
	Field      string `json:"field"`
	Reason     string `json:"reason"`
	Configured string `json:"configured"`
	Effective  string `json:"effective"`
}

type AgentConfigState struct {
	ManagedState  string                 `json:"managed_state"`
	ConfigVersion int64                  `json:"config_version"`
	ContentHash   string                 `json:"content_hash"`
	Degraded      *DegradedDetail        `json:"degraded,omitempty"`
	StartupConfig *config.ReportedConfig `json:"startup_config,omitempty"`
	Fallbacks     []FieldFallback        `json:"fallbacks,omitempty"`
	Effective     config.ReportedConfig  `json:"effective_config"`
}

type AgentConfigReport struct {
	Capabilities           AgentCapabilities         `json:"capabilities"`
	LocalRestrictions      *config.LocalRestrictions `json:"local_restrictions,omitempty"`
	State                  AgentConfigState          `json:"state"`
	PersistenceUnconfirmed bool                      `json:"persistence_unconfirmed,omitempty"`
}

type ConfigPublish struct {
	ConfigVersion int64                `json:"config_version"`
	BaseVersion   int64                `json:"base_version"`
	BaseHash      string               `json:"base_hash"`
	ConfigSchema  int                  `json:"config_schema"`
	ContentHash   string               `json:"content_hash"`
	Content       config.ManagedConfig `json:"content"`
}

type ConfigAck struct {
	Result        string              `json:"result"`
	State         AgentConfigState    `json:"state"`
	AppliedPaths  *ResolvedPaths      `json:"applied_paths,omitempty"`
	StaleSessions int                 `json:"stale_sessions,omitempty"`
	Errors        []config.FieldError `json:"errors,omitempty"`
	Message       string              `json:"message,omitempty"`
}

type RuntimeState struct {
	Debug        bool   `json:"debug"`
	LogOutput    string `json:"log_output"`
	LogDirectory string `json:"log_directory,omitempty"`
	LogFile      string `json:"log_file,omitempty"`
}

type RuntimeBoot struct {
	RuntimeState
	DefaultLogDirectory string `json:"default_log_directory,omitempty"`
}

type RuntimeSet struct {
	Reset        bool   `json:"reset,omitempty"`
	Debug        bool   `json:"debug,omitempty"`
	LogOutput    string `json:"log_output,omitempty"`
	LogDirectory string `json:"log_directory,omitempty"`
}

type RuntimeAck struct {
	State         *RuntimeState `json:"state,omitempty"`
	IsolatedPaths []string      `json:"isolated_paths,omitempty"`
	Error         *WireError    `json:"error,omitempty"`
}

type UpdateOffer struct {
	Revision uint64              `json:"revision"`
	Offer    *agentrelease.Offer `json:"offer,omitempty"`
}

type UpdateStep struct {
	Revision uint64 `json:"revision"`
}

type UpdateReject struct {
	Revision uint64 `json:"revision"`
	Reason   string `json:"reason"`
}

type UpdateAborted struct {
	Revision uint64 `json:"revision"`
	Stage    string `json:"stage"`
	Reason   string `json:"reason"`
	Message  string `json:"message,omitempty"`
}

// Valid checks the frozen fields, including when the advertised protocol is
// newer than this process supports.
func (h RegisterHead) Valid() bool {
	return h.Proto > 0 && device.ValidDeviceID(h.DeviceID) && h.Agent.Valid()
}

func (r Register) Valid() bool {
	windows := r.Agent.OS == "windows"
	caseFold := device.CaseFoldPlatform(r.Agent.OS)
	return r.Proto == Version && r.RegisterHead.Valid() && r.HostEnv.Valid() &&
		r.Facts.Valid() && device.IsWindowsHostPath(r.Facts.Workspace) == windows &&
		r.Config.Valid() && device.IsWindowsHostPath(r.Config.State.Effective.Workspace) == windows &&
		validIsolatedPaths(r.IsolatedPaths, windows) && r.Runtime.Valid(windows) &&
		r.Runtime.logDirectoryIsolated(r.IsolatedPaths, caseFold) && r.Jobs.Valid()
}

func (a RegisterAck) Valid() bool {
	if a.Proto <= 0 || (a.ConnID == 0) != (a.Error != nil) {
		return false
	}
	mismatch := a.Error != nil && a.Error.Code == CloseProtoMismatch
	return (a.Proto == Version || mismatch) && (a.Error == nil || a.Error.Valid())
}

func (e WireError) Valid() bool {
	return validMachineCode(e.Code) && boundedText(e.Message, 1024) && e.RetryAfterSec >= 0
}

func (e HostEnv) Valid() bool {
	return boundedText(e.Hostname, 255) && !strings.ContainsFunc(e.Hostname, unicode.IsControl) &&
		e.OSUser != "" && utf8.ValidString(e.OSUser) && !strings.ContainsFunc(e.OSUser, unicode.IsControl) &&
		instanceIDPattern.MatchString(e.InstanceID)
}

func (p ResolvedPaths) Valid() bool {
	windows := device.IsWindowsHostPath(p.Workspace)
	return validHostPath(p.Workspace, windows) && validHostPath(p.Shell, windows) && validHostPaths(p.AllowedRoots, windows)
}

func (f HostFacts) Valid() bool {
	return f.ResolvedPaths.Valid() && validTools(f.DisabledTools) && validTools(f.AskTools) &&
		device.ValidateCapabilityManifests(f.Capabilities) == nil
}

func validTools(names []string) bool {
	for i, name := range names {
		if !device.ValidBuiltinToolName(name) || slices.Contains(names[:i], name) {
			return false
		}
	}
	return true
}

func validHostPath(path string, windows bool) bool {
	return device.ValidHostPath(path) && device.IsWindowsHostPath(path) == windows
}

func validHostPathList(paths []string, windows bool, limit int) bool {
	if len(paths) > limit {
		return false
	}
	for _, path := range paths {
		if !validHostPath(path, windows) {
			return false
		}
	}
	return true
}

func validHostPaths(paths []string, windows bool) bool {
	return validHostPathList(paths, windows, device.MaxAllowedRoots)
}

func validIsolatedPaths(paths []string, windows bool) bool {
	return validHostPathList(paths, windows, device.MaxIsolatedPaths)
}

func (j JobInventory) Valid() bool {
	if len(j.Active) > maxJobIDsPerList || len(j.PendingResult) > maxJobIDsPerList || !slices.IsSorted(j.Active) {
		return false
	}
	for _, ids := range [][]string{j.Active, j.PendingResult} {
		for i, id := range ids {
			if !ValidHeaderValue(id, maxJobIDBytes) || slices.Contains(ids[:i], id) {
				return false
			}
		}
	}
	return true
}

func (t CallTrace) Valid() bool {
	return ValidHeaderValue(t.RequestID, MaxAuditIDLength) && ValidHeaderValue(t.GrantID, MaxAuditIDLength)
}

// The encoder and decoder check JSON syntax. The tools require an object
// rather than another valid JSON form.
func validToolArgs(raw json.RawMessage, maxBytes int) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(raw) <= maxBytes && len(trimmed) >= 2 && trimmed[0] == '{'
}

func (r ToolResult) valid(job bool) bool {
	if r.Stats != nil && (r.Stats.ExecMs < 0 || r.Stats.DroppedProgress < 0 || !job && r.Stats.DroppedProgress != 0 ||
		r.Stats.ProcessMs != nil && (*r.Stats.ProcessMs < 0 || *r.Stats.ProcessMs > r.Stats.ExecMs)) {
		return false
	}
	if meta := r.Result.Meta; meta != nil {
		if meta.ExitCode != nil && (*meta.ExitCode < -1 || *meta.ExitCode > math.MaxInt32) {
			return false
		}
		return meta.Status == "" || validMachineCode(meta.Status)
	}
	return true
}

func (p JobProgress) Valid() bool {
	switch p.Stream {
	case "stdout", "stderr", "status":
		return p.DroppedChunks >= 0 && boundedText(p.Chunk, limits.JobProgressChunkBytes)
	default:
		return false
	}
}

func (a UpdateAborted) Valid() bool {
	if a.Revision == 0 || !boundedText(a.Message, 512) {
		return false
	}
	switch a.Stage {
	case "prepare", "drain", "ready", "activate":
	default:
		return false
	}
	switch a.Reason {
	case "invalid_offer", "signature_invalid", "download_failed", "checksum_mismatch", "version_mismatch",
		"io_error", "drain_timeout", "evictions_changed", "activate_failed", "canceled":
		return true
	default:
		return false
	}
}

func boundedText(value string, maxBytes int) bool {
	return len(value) <= maxBytes && utf8.ValidString(value)
}

func validMachineCode(code string) bool {
	return len(code) <= maxMachineCodeBytes && machineCodePattern.MatchString(code)
}

// validatePayload receives the typed value selected by the kind table.
func validatePayload(kind Kind, payload any) error {
	var valid bool
	switch p := payload.(type) {
	case *HeartbeatStats:
		valid = p.UptimeSec >= 0 && p.MemBytes >= 0 && p.MemLimitBytes >= 0 && p.Goroutines >= 0 &&
			p.ActiveCalls >= 0 && p.ActiveJobs >= 0 && p.PendingResults >= 0 && p.PendingResultBytes >= 0
	case interface{ Valid() bool }:
		valid = p.Valid()
	case *ToolCall:
		valid = device.ValidToolNameSyntax(p.Name) && validToolArgs(p.Args, MaxArguments) && p.Trace.Valid() &&
			(p.ApprovalFingerprint == "" || device.ValidApprovalFingerprint(p.ApprovalFingerprint))
	case *JobStart:
		valid = device.ValidToolNameSyntax(p.Name) && validToolArgs(p.Args, limits.JobArgumentsBytes) && p.Trace.Valid() &&
			p.TimeoutSeconds >= 1 && p.TimeoutSeconds <= limits.JobMaxTimeoutSeconds &&
			(p.ApprovalFingerprint == "" || device.ValidApprovalFingerprint(p.ApprovalFingerprint))
	case *ToolResult:
		valid = p.valid(kind == KindJobResult)
	case *RuntimeSet:
		valid = p.Valid(device.IsWindowsHostPath(p.LogDirectory))
	case *RuntimeAck:
		valid = p.validWire()
	case *UpdateOffer:
		valid = p.Revision > 0 && (p.Offer == nil || p.Offer.Valid())
	case *UpdateStep:
		valid = p.Revision > 0
	case *UpdateReject:
		valid = p.Revision > 0 && p.Reason == "active_jobs"
	}
	if !valid {
		return fmt.Errorf("%w: %s", ErrInvalidPayload, kind)
	}
	return nil
}
