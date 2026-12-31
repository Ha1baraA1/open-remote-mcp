//go:build linux || windows || darwin

package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	tunnelagent "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// managedRecord is the durable state file. Everything is replaced as a whole.
type managedRecord struct {
	Version       int                  `json:"version"`
	DeviceID      string               `json:"device_id"`
	ConfigSchema  int                  `json:"config_schema"`
	ConfigVersion int64                `json:"config_version"`
	ContentHash   string               `json:"content_hash"`
	StartupHash   string               `json:"startup_hash"`
	AppliedAt     time.Time            `json:"applied_at"`
	Config        config.ManagedConfig `json:"config"`
}

type agentConfigStorage interface {
	Read() ([]byte, error)
	Write(context.Context, []byte, []byte) error
	Close() error
}

// preparedRuntime is a complete replacement for the file policy and terminal.
type preparedRuntime interface {
	Install()
	Discard()
	Reserve() error
	Release()
}

// hostRuntime builds and switches the pieces a configuration controls.
type hostRuntime interface {
	prepare(ctx context.Context, cfg, previous config.ManagedConfig, restoring bool) (preparedRuntime, error)
	shells() []device.Shell
	activeSessionsCounter() func(context.Context) int
	isolatedPaths() []string
	currentShell() string
	reportedRoots() []string
}

type managedOptions struct {
	deviceID        string
	tokenEnv        string
	platform        string
	windows         bool
	caseFold        bool
	startup         config.ManagedConfig
	restrictions    *config.LocalRestrictions
	capabilities    []device.CapabilityManifest
	capabilityPaths []string
	statePath       string
	disabled        []string
	ask             []string
	ignore          bool
	storage         agentConfigStorage
	log             *slog.Logger
}

// managedBoot is the configuration an Agent starts with and how it got there.
type managedBoot struct {
	effective              config.ManagedConfig
	mode                   string
	version                int64
	hash                   string
	degraded               *proto.DegradedDetail
	fallbacks              []proto.FieldFallback
	persisted              []byte
	recordHash             string
	persistenceUnconfirmed bool
}

func (o managedOptions) hostPlatform() string {
	if o.platform != "" {
		return o.platform
	}
	if o.windows {
		return "windows"
	}
	return runtime.GOOS
}

func (o managedOptions) foldPaths() bool {
	return o.windows || o.caseFold || device.CaseFoldPlatform(o.platform)
}

func (o managedOptions) shellAllowed(path string) bool {
	return o.restrictions.ShellAllowedForPlatform(path, o.foldPaths())
}

func (o managedOptions) startupShell(path string) bool {
	return path != "" && config.ShellPathEqual(path, o.startup.Terminal.Shell, o.foldPaths())
}

func (o managedOptions) shellUsable(path, previous string) bool {
	if path == "" {
		return true
	}
	// A locally configured wrapper may be retained, but selecting another
	// executable always requires discovery, even when switching back.
	if o.startupShell(path) && config.ShellPathEqual(path, previous, o.foldPaths()) {
		return terminal.CheckConfig(terminal.Config{Shell: path, AllowShell: o.shellAllowed}) == nil
	}
	return terminal.ShellUsable(path, o.shellAllowed)
}

func (o managedOptions) validate(cfg config.ManagedConfig, isolated []string) error {
	platform := o.hostPlatform()
	if err := config.ValidateManagedForPlatform(cfg, platform); err != nil {
		return err
	}
	if device.IsWindowsHostPath(cfg.Workspace) != o.windows {
		return config.ValidationError{{Field: "workspace", Code: config.CodePlatform, Message: "path style does not match this host"}}
	}
	if err := o.restrictions.CheckManagedForPlatform(cfg, platform); err != nil {
		return err
	}
	for name := range cfg.Terminal.Env {
		if device.MatchesEnvName(name, o.tokenEnv, o.windows) {
			return config.ValidationError{{Field: "terminal.env." + name, Code: config.CodeReservedEnv, Message: "the Agent token variable is reserved"}}
		}
	}
	for _, ref := range cfg.EnvRefNames() {
		if device.MatchesEnvName(ref, o.tokenEnv, o.windows) {
			return config.ValidationError{{Field: "terminal.env", Code: config.CodeReservedEnv, Message: "the Agent token variable cannot be referenced"}}
		}
	}
	return config.ValidateHost(cfg, o.restrictions, config.HostIsolation{Isolated: isolated, Capabilities: o.capabilityPaths})
}

var errUnsupportedRecord = errors.New("unsupported managed Agent config schema, version or device")

func decodeRecord(raw []byte, deviceID string) (managedRecord, error) {
	var rec managedRecord
	if err := strictjson.DecodeBytes(raw, &rec, strictjson.Options{}); err != nil {
		return rec, err
	}
	if rec.Version != 1 || rec.DeviceID != deviceID || rec.ConfigSchema != config.ManagedSchema || rec.ConfigVersion <= 0 ||
		rec.AppliedAt.IsZero() {
		return rec, errUnsupportedRecord
	}
	return rec, nil
}

func validRecordHash(hash string) bool {
	return len(hash) == 64 && strings.TrimLeft(hash, "0123456789abcdef") == ""
}

// loadManaged decides the configuration to start with. Anything unusable about
// the saved state selects the startup configuration instead of failing the Agent.
func loadManaged(o managedOptions, isolated []string) managedBoot {
	startupHash := o.startup.Hash()
	boot := managedBoot{effective: o.startup, mode: proto.ManagedAbsent, hash: startupHash}
	degrade := func(code, message string, fieldErrs []config.FieldError) managedBoot {
		o.log.Warn("managed Agent config is not used", "reason", code, "detail", message)
		boot.mode = proto.ManagedIncompatible
		boot.degraded = &proto.DegradedDetail{Code: code, Message: message, Errors: fieldErrs}
		return boot
	}
	if o.ignore {
		boot.mode = proto.ManagedIgnored
		return boot
	}
	raw, err := o.storage.Read()
	if err != nil {
		return degrade("unreadable", "the managed config could not be read", nil)
	}
	if raw == nil {
		if agentconfig.ResetMarked(o.statePath) {
			boot.mode = proto.ManagedReset
		}
		return boot
	}
	// Even an incompatible record is the expected value for the first explicit
	// replacement. Keep the snapshot so storage can still detect outside edits.
	boot.persisted = bytes.Clone(raw)
	rec, err := decodeRecord(raw, o.deviceID)
	if errors.Is(err, errUnsupportedRecord) {
		return degrade("unsupported_schema", err.Error(), nil)
	}
	if err != nil {
		return degrade("undecodable", "the managed config could not be decoded", nil)
	}
	if rec.Config.Hash() != rec.ContentHash || !validRecordHash(rec.StartupHash) {
		return degrade("hash_mismatch", "the managed config has an invalid content or startup hash", nil)
	}
	boot.recordHash = rec.StartupHash
	if err := o.validate(rec.Config, isolated); err != nil {
		return degrade("restriction_violation", "the managed config violates current host restrictions", fieldErrors(err))
	}
	saved := rec.Config.Normalize()
	if !o.shellUsable(saved.Terminal.Shell, o.startup.Terminal.Shell) {
		boot.fallbacks = []proto.FieldFallback{{Field: "terminal.shell", Reason: config.CodeShellMissing, Configured: saved.Terminal.Shell}}
		saved.Terminal.Shell = ""
	}
	boot.effective, boot.mode, boot.version, boot.hash = saved, proto.ManagedOK, rec.ConfigVersion, rec.ContentHash
	return boot
}

// fallback returns the boot state used when the saved configuration cannot be installed.
func (b managedBoot) fallback(o managedOptions, err error) managedBoot {
	message := limits.TruncateValidUTF8(config.BuiltinRedactor().Scrub(err.Error()), 1024)
	o.log.Warn("saved managed Agent config could not be installed; using the startup configuration", "detail", message)
	return managedBoot{
		effective: o.startup, mode: proto.ManagedIncompatible, hash: o.startup.Hash(),
		degraded:  &proto.DegradedDetail{Code: "install_failed", Message: message},
		persisted: b.persisted, recordHash: b.recordHash,
	}
}

type managedState struct {
	applyMu     sync.Mutex
	policyMu    sync.Mutex
	mu          sync.Mutex
	counting    atomic.Bool
	opts        managedOptions
	runtime     hostRuntime
	startupHash string
	boot        managedBoot
}

func newManagedState(o managedOptions, boot managedBoot, runtime hostRuntime) *managedState {
	return &managedState{opts: o, runtime: runtime, startupHash: o.startup.Hash(), boot: boot}
}

func (s *managedState) hooks() *tunnelagent.AgentConfigHooks {
	return &tunnelagent.AgentConfigHooks{Current: s.current, Apply: s.apply}
}

// Serialize log destination changes with policy reservation and installation.
func (s *managedState) guardRuntime(hooks *tunnelagent.AgentRuntimeHooks) {
	apply := hooks.Apply
	hooks.Apply = func(ctx context.Context, requested proto.RuntimeSet) (proto.RuntimeState, []string, error) {
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
		return apply(ctx, requested)
	}
	current := hooks.Current
	hooks.Current = func() (proto.RuntimeBoot, []string) {
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
		return current()
	}
}

func (s *managedState) stateLocked() proto.AgentConfigState {
	b := s.boot
	state := proto.AgentConfigState{
		ManagedState: b.mode, ConfigVersion: b.version, ContentHash: b.hash, Degraded: b.degraded,
		Fallbacks: slices.Clone(b.fallbacks), Effective: b.effective.Report(),
	}
	if b.recordHash != "" && b.recordHash != s.startupHash {
		startup := s.opts.startup.Report()
		state.StartupConfig = &startup
	}
	for i := range state.Fallbacks {
		state.Fallbacks[i].Effective = s.runtime.currentShell()
	}
	return state
}

func (s *managedState) factsLocked() proto.HostFacts {
	return proto.HostFacts{
		ResolvedPaths: proto.ResolvedPaths{
			Workspace: s.boot.effective.Workspace, Shell: s.runtime.currentShell(), AllowedRoots: s.runtime.reportedRoots(),
		},
		DisabledTools: slices.Clone(s.opts.disabled), AskTools: slices.Clone(s.opts.ask),
		Capabilities: device.CloneCapabilityManifests(s.opts.capabilities),
	}
}

// facts reports the paths and shell the Agent currently serves.
func (s *managedState) facts() proto.HostFacts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.factsLocked()
}

func (o managedOptions) includeStartupShell(shells []device.Shell) []device.Shell {
	path := o.startup.Terminal.Shell
	custom := device.Shell{Path: path, Family: "custom", Source: proto.StartupShellSource, Supported: true}
	i := slices.IndexFunc(shells, func(shell device.Shell) bool {
		return config.ShellPathEqual(shell.Path, path, o.foldPaths())
	})
	if i < 0 {
		return append(shells[:min(len(shells), device.MaxShells-1)], custom)
	}
	if !shells[i].Supported {
		shells[i] = custom
	}
	return shells
}

func (s *managedState) current() proto.AgentConfigReport {
	shells := s.runtime.shells()
	path := s.opts.startup.Terminal.Shell
	usable := path != "" && s.opts.shellUsable(path, path)
	s.mu.Lock()
	defer s.mu.Unlock()
	if usable && s.opts.startupShell(s.boot.effective.Terminal.Shell) {
		shells = s.opts.includeStartupShell(shells)
	}
	return proto.AgentConfigReport{
		Capabilities: proto.AgentCapabilities{
			ConfigSchema: config.ManagedSchema, ManagedFields: config.ManagedFields(), Shells: shells,
		},
		LocalRestrictions: s.opts.restrictions.Clone(), State: s.stateLocked(),
		PersistenceUnconfirmed: s.boot.persistenceUnconfirmed,
	}
}

func (s *managedState) ack(result string, errs []config.FieldError, message string) proto.ConfigAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ackLocked(result, errs, message)
}

func (s *managedState) ackLocked(result string, errs []config.FieldError, message string) proto.ConfigAck {
	return proto.ConfigAck{Result: result, State: s.stateLocked(), Errors: errs, Message: message}
}

func fieldErrors(err error) []config.FieldError {
	var verr config.ValidationError
	if !errors.As(err, &verr) {
		verr = config.ValidationError{{Code: config.CodeInvalid, Message: err.Error()}}
	}
	redactor := config.BuiltinRedactor()
	verr = verr[:min(len(verr), proto.MaxConfigAckErrors)]
	bounded := make([]config.FieldError, 0, len(verr))
	for _, item := range verr {
		bounded = append(bounded, config.FieldError{
			Field:   limits.TruncateValidUTF8(item.Field, proto.MaxConfigErrorFieldBytes),
			Code:    limits.TruncateValidUTF8(item.Code, proto.MaxConfigErrorCodeBytes),
			Message: limits.TruncateValidUTF8(redactor.Scrub(item.Message), proto.MaxConfigErrorMessageBytes),
		})
	}
	return bounded
}

func (s *managedState) apply(ctx context.Context, p proto.ConfigPublish) proto.ConfigAck {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.Lock()
	boot := s.boot
	s.mu.Unlock()
	switch {
	case ctx.Err() != nil:
		return s.ack(proto.ConfigUnavailable, nil, "")
	case boot.mode == proto.ManagedIgnored:
		return s.ack(proto.ConfigIgnored, nil, "")
	case p.ConfigSchema != config.ManagedSchema:
		return s.ack(proto.ConfigSchema, nil, "")
	case p.BaseVersion != boot.version:
		return s.ack(proto.ConfigConflict, nil, "")
	case p.BaseHash != boot.hash:
		return s.ack(proto.ConfigConflict, nil, "the configuration changed since preview")
	case p.ConfigVersion <= 0 || p.ConfigVersion <= p.BaseVersion:
		return s.ack(proto.ConfigRejected, nil, "configuration version must be greater than the base version")
	}
	cfg := p.Content.Normalize()
	if cfg.Hash() != p.ContentHash {
		return s.ack(proto.ConfigRejected, nil, "content hash mismatch")
	}
	if err := s.opts.validate(cfg, s.runtime.isolatedPaths()); err != nil {
		return s.ack(proto.ConfigRejected, fieldErrors(err), "")
	}
	if !s.opts.shellUsable(cfg.Terminal.Shell, boot.effective.Terminal.Shell) {
		return s.ack(proto.ConfigRejected, []config.FieldError{{Field: "terminal.shell", Code: config.CodeShellMissing, Message: "shell is not a supported shell on this host"}}, "")
	}
	prepared, err := s.runtime.prepare(ctx, cfg, boot.effective, false)
	if err != nil {
		return s.ack(proto.ConfigRejected, fieldErrors(err), "")
	}
	// A log destination can change during preparation. Recheck it before
	// reserving the new policy, then keep both policies in the log path check
	// while storage is updated without holding the state or policy locks.
	s.policyMu.Lock()
	paths := config.HostIsolation{Isolated: s.runtime.isolatedPaths(), Capabilities: s.opts.capabilityPaths}
	if err = config.ValidateHost(cfg, s.opts.restrictions, paths); err == nil {
		err = prepared.Reserve()
	}
	s.policyMu.Unlock()
	if err != nil {
		prepared.Discard()
		return s.ack(proto.ConfigRejected, fieldErrors(err), "")
	}
	defer func() {
		s.policyMu.Lock()
		prepared.Release()
		prepared.Discard()
		s.policyMu.Unlock()
	}()
	entered := cmp.Or(boot.recordHash, s.startupHash)
	raw, err := json.Marshal(managedRecord{
		Version: 1, DeviceID: s.opts.deviceID, ConfigSchema: config.ManagedSchema, ConfigVersion: p.ConfigVersion,
		ContentHash: p.ContentHash, StartupHash: entered, AppliedAt: time.Now().UTC(), Config: cfg,
	})
	if err != nil || len(raw) > agentconfig.MaxBytes {
		return s.ack(proto.ConfigRejected, nil, "configuration cannot be stored")
	}
	unconfirmed := false
	switch err := s.opts.storage.Write(ctx, boot.persisted, raw); {
	case err == nil:
	case errors.Is(err, agentconfig.ErrUnconfirmed):
		unconfirmed = true
	case errors.Is(err, agentconfig.ErrConflict):
		// Another process changed the file; remember its bytes so the next publication can replace them.
		if current, readErr := s.opts.storage.Read(); readErr == nil {
			s.mu.Lock()
			s.boot.persisted = current
			s.mu.Unlock()
		}
		return s.ack(proto.ConfigConflict, nil, "the state file changed on disk")
	case errors.Is(err, agentconfig.ErrBusy):
		return s.ack(proto.ConfigBusy, nil, "")
	default:
		s.opts.log.Warn("managed Agent config could not be saved", "error", err)
		return s.ack(proto.ConfigUnavailable, nil, "the state file could not be written")
	}
	stale := 0
	if !cfg.Equal(boot.effective) {
		stale = s.countSessions(ctx, s.runtime.activeSessionsCounter())
	}
	s.policyMu.Lock()
	s.mu.Lock()
	prepared.Install()
	s.boot = managedBoot{
		effective: cfg, mode: proto.ManagedOK, version: p.ConfigVersion, hash: p.ContentHash,
		persisted: bytes.Clone(raw), recordHash: entered, persistenceUnconfirmed: unconfirmed,
	}
	ack := s.ackLocked(proto.ConfigOK, nil, "")
	facts := s.factsLocked()
	s.mu.Unlock()
	s.policyMu.Unlock()
	if boot.mode == proto.ManagedReset {
		agentconfig.ClearResetMarker(s.opts.statePath)
	}
	ack.AppliedPaths, ack.StaleSessions = &facts.ResolvedPaths, stale
	if unconfirmed {
		ack.Result = proto.ConfigUnconfirmed
	}
	return ack
}

func (s *managedState) countSessions(ctx context.Context, countSessions func(context.Context) int) int {
	// A tmux process may take longer than its deadline to clean up. Bound both
	// the acknowledgement delay and the number of outstanding count tasks.
	if !s.counting.CompareAndSwap(false, true) {
		return 0
	}
	countCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	count := make(chan int, 1)
	go func() {
		stale := countSessions(countCtx)
		s.counting.Store(false)
		count <- stale
	}()
	select {
	case stale := <-count:
		return stale
	case <-countCtx.Done():
		s.opts.log.Warn("active session count unavailable during Agent config publication")
		return 0
	}
}

func envLookup(tokenEnv string, windows bool) func(string) (string, bool) {
	return func(name string) (string, bool) {
		if device.IsReservedEnvName(name, tokenEnv, windows) {
			return "", false
		}
		return os.LookupEnv(name)
	}
}

// expandTerminalEnv resolves ${env:NAME} references against the Agent's own environment.
func expandTerminalEnv(cfg config.ManagedConfig, tokenEnv string, windows bool) (map[string]string, error) {
	out := make(map[string]string, len(cfg.Terminal.Env))
	lookup := envLookup(tokenEnv, windows)
	for name, value := range cfg.Terminal.Env {
		expanded, err := config.ExpandEnvRefs(value, lookup)
		if err != nil {
			return nil, err
		}
		out[name] = expanded
	}
	return out, nil
}
