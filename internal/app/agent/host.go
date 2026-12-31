//go:build linux || windows || darwin

package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	tunnelagent "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// host switches the file policy and terminal together for one configuration.
type host struct {
	files     *executor.Executor
	term      *terminal.Host
	caps      *pinnedCapabilities
	opts      managedOptions
	required  []string
	isolated  []string
	report    proto.Register // immutable boot report, excluding log settings and job inventory
	runLock   string
	logDir    func() string
	configMu  sync.RWMutex
	pendingMu sync.RWMutex
	pending   *executor.Prepared
}

func (h *host) executorConfig(cfg config.ManagedConfig, env []string) executor.Config {
	files := config.EffectiveFiles(cfg.Files, h.opts.restrictions, h.opts.foldPaths())
	return executor.Config{
		Workspace: cfg.Workspace, AllowedRoots: files.AllowedRoots, DenyNames: files.DenyNames, DenyPaths: files.DenyPaths,
		ReadonlyPaths: files.ReadonlyPaths, RequiredProtectedPaths: h.withLogDir(h.required), Environment: env, Search: cfg.Search,
	}
}

func (h *host) isolation(isolated []string) config.HostIsolation {
	return config.HostIsolation{Isolated: isolated, Reserved: h.required, Capabilities: h.opts.capabilityPaths}
}

func (h *host) terminalConfig(cfg config.ManagedConfig, listed bool) (terminal.Config, error) {
	if err := config.ValidateHost(cfg, nil, h.isolation(nil)); err != nil {
		return terminal.Config{}, err
	}
	env, err := expandTerminalEnv(cfg, h.opts.tokenEnv, h.opts.windows)
	if err != nil {
		return terminal.Config{}, err
	}
	return terminal.Config{
		Workspace: cfg.Workspace, Shell: cfg.Terminal.Shell, InheritLoginEnv: cfg.Terminal.LoginEnvEnabled(), ExtraEnv: env,
		AllowShell: h.opts.shellAllowed, Listed: listed && !h.opts.startupShell(cfg.Terminal.Shell), TokenEnv: h.opts.tokenEnv,
	}, nil
}

func startHost(ctx context.Context, h *host, cfg config.ManagedConfig, listed bool, log *slog.Logger) (func(), error) {
	settings, err := h.terminalConfig(cfg, listed)
	if err != nil {
		return nil, err
	}
	term, err := terminal.New(ctx, settings, log)
	if err != nil {
		return nil, err
	}
	files, err := h.openFiles(cfg, term.Environment(), term)
	if err != nil {
		_ = term.Close()
		return nil, err
	}
	closeHost := func() {
		_ = files.Close()
		_ = term.Close()
	}
	h.files, h.term = files, term
	return closeHost, nil
}

func (h *host) openFiles(cfg config.ManagedConfig, env []string, term device.Executor) (*executor.Executor, error) {
	files, err := executor.New(h.executorConfig(cfg, env), term)
	if err != nil {
		return nil, err
	}
	workspace, roots := files.PinnedPaths()
	if err := config.ValidatePinnedHost(workspace, roots, h.opts.restrictions, h.isolation(nil)); err != nil {
		_ = files.Close()
		return nil, err
	}
	return files, nil
}

type preparedHost struct {
	host  *host
	files *executor.Prepared
	term  *terminal.Prepared
}

// Install tightens the file policy first, then switches the terminal for new work.
func (p preparedHost) Install() {
	p.host.configMu.Lock()
	defer p.host.configMu.Unlock()
	_ = p.files.Install()
	if p.term != nil {
		p.term.Install()
	}
}

func (h *host) Execute(ctx context.Context, req device.ExecRequest) device.Result {
	if device.IsCapabilityTool(req.Name) {
		// Scope and workspace must belong to the same installed host configuration.
		h.configMu.RLock()
		matches := req.ApprovalFingerprint == "" || h.files.MatchesApprovalFingerprint(req.ApprovalFingerprint)
		workspace, runExec := h.term.CaptureExecutable()
		h.configMu.RUnlock()
		if !matches {
			return device.ApprovalScopeFailure()
		}
		return h.caps.execute(ctx, workspace, runExec, req)
	}
	if req.ApprovalFingerprint == "" || !slices.Contains(device.TerminalToolNames(), req.Name) {
		return h.files.Execute(ctx, req)
	}

	// Scope and shell must belong to the same installed host configuration.
	// The selected shell is immutable, so the command runs without the lock.
	h.configMu.RLock()
	matches := h.files.MatchesApprovalFingerprint(req.ApprovalFingerprint)
	execute := h.term.CaptureExecution()
	h.configMu.RUnlock()
	if !matches {
		return device.ApprovalScopeFailure()
	}
	return execute(ctx, req)
}

func (p preparedHost) Discard() { p.files.Discard() }

func (p preparedHost) Reserve() error {
	workspace, roots := p.files.PinnedPaths()
	if err := config.ValidatePinnedHost(workspace, roots, p.host.opts.restrictions, p.host.isolation(p.host.isolatedPaths())); err != nil {
		return err
	}
	p.host.pendingMu.Lock()
	p.host.pending = p.files
	p.host.pendingMu.Unlock()
	return nil
}

func (p preparedHost) Release() {
	p.host.pendingMu.Lock()
	p.host.pending = nil
	p.host.pendingMu.Unlock()
}

func (h *host) isolatedCountWith(logDir string) int {
	if logDir != "" {
		clean := filepath.Clean(logDir)
		caseFold := h.opts.foldPaths()
		if !slices.ContainsFunc(h.isolated, func(p string) bool {
			return config.ShellPathEqual(p, clean, caseFold)
		}) {
			return len(h.isolated) + 1
		}
	}
	return len(h.isolated)
}

func (h *host) attachLogDir(logDir func() string) error {
	var dir string
	if logDir != nil {
		dir = logDir()
	}
	if dir != "" && !device.ValidHostPath(dir) {
		return errors.New("invalid isolated log directory")
	}
	if n := h.isolatedCountWith(dir); n > device.MaxIsolatedPaths {
		return fmt.Errorf("isolated paths count %d exceeds limit %d", n, device.MaxIsolatedPaths)
	}
	h.logDir = logDir
	return nil
}

func (h *host) permitLogDir(path string) bool {
	if !device.ValidHostPath(path) || h.isolatedCountWith(path) > device.MaxIsolatedPaths {
		return false
	}
	h.pendingMu.RLock()
	defer h.pendingMu.RUnlock()
	if h.files != nil && h.files.ConflictsWithIsolatedPath(path) {
		return false
	}
	return h.pending == nil || !h.pending.ConflictsWithIsolatedPath(path)
}

func (h *host) prepare(ctx context.Context, cfg, previous config.ManagedConfig, restoring bool) (preparedRuntime, error) {
	env := h.term.Environment()
	var term *terminal.Prepared
	if cfg.Workspace != previous.Workspace || cfg.Terminal.Shell != previous.Terminal.Shell ||
		cfg.Terminal.LoginEnvEnabled() != previous.Terminal.LoginEnvEnabled() || !maps.Equal(cfg.Terminal.Env, previous.Terminal.Env) {
		settings, err := h.terminalConfig(cfg, !restoring)
		if err != nil {
			return nil, err
		}
		term, err = h.term.Prepare(ctx, settings)
		if err != nil {
			return nil, err
		}
		env = term.Environment()
	}
	files, err := h.files.Prepare(h.executorConfig(cfg, env), restoring)
	if err != nil {
		return nil, err
	}
	shell := h.currentShell()
	if term != nil {
		shell = term.Shell()
	}
	// A short configured alias can resolve to a long path. The version and
	// persistence outcome are not yet known, and the hash has a fixed width.
	next := h.report
	next.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: cfg.Workspace, Shell: shell, AllowedRoots: files.ReportedAllowedRoots()}
	next.Config.Capabilities.Shells = h.shells()
	if h.opts.startupShell(cfg.Terminal.Shell) {
		next.Config.Capabilities.Shells = h.opts.includeStartupShell(next.Config.Capabilities.Shells)
	}
	next.Config.State = proto.AgentConfigState{
		ManagedState: proto.ManagedOK, ConfigVersion: math.MaxInt64, ContentHash: h.report.Config.State.ContentHash,
		Effective: cfg.Report(), StartupConfig: h.report.Config.State.StartupConfig,
	}
	next.Config.PersistenceUnconfirmed = true
	if err := next.CheckReportBudget(); err != nil {
		files.Discard()
		return nil, err
	}
	return preparedHost{host: h, files: files, term: term}, nil
}

func (h *host) shells() []device.Shell { return h.term.DiscoverShells(h.opts.shellAllowed) }

func (h *host) activeSessionsCounter() func(context.Context) int {
	return h.term.ActiveSessionsCounter()
}

func (h *host) currentShell() string { return h.term.Shell() }

func (h *host) reportedRoots() []string { return h.files.ReportedAllowedRoots() }

func (h *host) isolatedPaths() []string { return h.withLogDir(h.isolated) }

func uniquePaths(paths []string) []string {
	caseFold := device.CaseFoldPlatform(runtime.GOOS)
	out := make([]string, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		key := p
		if caseFold {
			key = device.FoldKey(p)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	return out
}

func (h *host) withLogDir(base []string) []string {
	paths := slices.Clone(base)
	if h.logDir != nil {
		caseFold := h.opts.foldPaths()
		if dir := h.logDir(); dir != "" && !slices.ContainsFunc(paths, func(p string) bool {
			return config.ShellPathEqual(p, dir, caseFold)
		}) {
			paths = append(paths, dir)
		}
	}
	return paths
}

// protectedControlPaths covers Agent-owned files even when self-update is not
// available. The executable's directory is reported as isolated without
// denying unrelated descendants when an existing startup workspace is there.
func protectedControlPaths(configPath, statePath, executable, resolvedExecutable, platform string, homes []string, primaryRunLock string, updatePaths []string) (required, isolated []string) {
	updateState := filepath.Join(filepath.Dir(resolvedExecutable), "."+filepath.Base(resolvedExecutable)+".update")
	required = []string{
		configPath, filepath.Dir(statePath), executable, resolvedExecutable, updateState,
		primaryRunLock, filepath.Dir(primaryRunLock),
	}
	switch {
	case platform == "linux" || platform == "android":
		// The documented systemd and Termux installations use this env file.
		for _, home := range homes {
			if !filepath.IsAbs(home) {
				continue
			}
			path := filepath.Join(home, ".config", "ha1bara-remote-mcp", "agent.env")
			if !slices.Contains(required, path) {
				required = append(required, path)
			}
		}
	case platform == "darwin":
		for _, home := range homes {
			if !filepath.IsAbs(home) {
				continue
			}
			for _, rel := range []string{
				filepath.Join(".config", "ha1bara-remote-mcp", "agent.json"),
				filepath.Join(".config", "ha1bara-remote-mcp", "agent.env"),
				filepath.Join(".config", "ha1bara-remote-mcp", "install.json"),
				filepath.Join(".local", "libexec", "ha1bara-remote-mcp", "run-agent.sh"),
				filepath.Join("Library", "LaunchAgents", "com.ha1bara.remote-mcp.agent.plist"),
			} {
				path := filepath.Join(home, rel)
				if !slices.Contains(required, path) {
					required = append(required, path)
				}
			}
		}
	case platform == "windows":
		for _, name := range []string{"agent.token.dpapi", "Start-Agent.ps1", "SupervisorJob.cs", "forward.json", agentrelease.WindowsRecoveryExecutable} {
			required = append(required, filepath.Join(filepath.Dir(resolvedExecutable), name))
		}
	}
	required = append(required, updatePaths...)
	isolated = append([]string(nil), required...)
	if (platform == "linux" || platform == "darwin") && filepath.Base(filepath.Dir(primaryRunLock)) == ".remote-mcp-run" {
		// The private lock is always protected by the file policy, including
		// through aliases. A workspace containing its reserved directory is
		// still usable; only the directory itself must remain inaccessible.
		lockDir := filepath.Dir(primaryRunLock)
		isolated = slices.DeleteFunc(isolated, func(path string) bool { return path == primaryRunLock || path == lockDir })
	}
	isolated = append(isolated, filepath.Dir(executable), filepath.Dir(resolvedExecutable))
	for _, p := range updatePaths {
		isolated = append(isolated, filepath.Dir(p))
	}
	return uniquePaths(required), uniquePaths(isolated)
}

func controlHomes(platform string) ([]string, error) {
	home, _ := os.UserHomeDir()
	homes := []string{home}
	if platform == "linux" || platform == "darwin" {
		accountHome, err := currentAccountHomeDir()
		if err != nil {
			return nil, err
		}
		if accountHome != "" {
			homes = append(homes, accountHome)
		}
	}
	return homes, nil
}

const runLockHandoffTimeout = 8 * time.Second

// A Windows replacement starts before the old process has released its lock.
// Reset still uses Hold directly and therefore retains immediate exclusion.
func holdAgentRunLock(ctx context.Context, statePath string, windows bool, hold func(string) (func(), error)) (func(), error) {
	release, err := hold(statePath)
	if !windows || !errors.Is(err, agentconfig.ErrBusy) {
		return release, err
	}
	wait, cancel := context.WithTimeout(ctx, runLockHandoffTimeout)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-wait.Done():
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, agentconfig.ErrBusy
		case <-ticker.C:
			release, err = hold(statePath)
			if !errors.Is(err, agentconfig.ErrBusy) {
				return release, err
			}
		}
	}
}

func newAgentHost(c *config.AgentConfig, statePath string, updatePaths []string, log *slog.Logger) (*host, error) {
	primaryRunLock, err := agentconfig.PrimaryRunLockPath(statePath)
	if err != nil {
		return nil, err
	}
	return newAgentHostWithRunLock(c, statePath, primaryRunLock, updatePaths, log)
}

func newAgentHostWithRunLock(c *config.AgentConfig, statePath, primaryRunLock string, updatePaths []string, log *slog.Logger) (*host, error) {
	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("locate Agent executable: %w", err)
	}
	resolvedExecutable, err := filepath.EvalSymlinks(executable)
	if err != nil {
		return nil, fmt.Errorf("resolve Agent executable: %w", err)
	}
	platform := runtime.GOOS
	homes, err := controlHomes(platform)
	if err != nil {
		return nil, err
	}
	windows := platform == "windows"
	caseFold := device.CaseFoldPlatform(platform)
	caps, err := compileAgentCapabilities(c.Capabilities, c.TokenEnv, windows)
	if err != nil {
		return nil, err
	}
	h := &host{
		caps: caps,
		opts: managedOptions{
			deviceID: c.DeviceID, tokenEnv: c.TokenEnv, platform: platform, windows: windows, caseFold: caseFold,
			startup: c.StartupManaged(), restrictions: c.LocalRestrictions.Normalize(caseFold),
			capabilities: caps.Manifests(), capabilityPaths: caps.IsolatedPaths(),
			statePath: statePath, log: log,
		},
		runLock: primaryRunLock,
	}
	h.required, h.isolated = protectedControlPaths(c.Path, statePath, executable, resolvedExecutable, platform, homes, primaryRunLock, updatePaths)
	if capPaths := h.opts.capabilityPaths; len(capPaths) > 0 {
		h.required = uniquePaths(append(h.required, capPaths...))
		h.isolated = uniquePaths(append(h.isolated, capPaths...))
	}
	if err := h.attachLogDir(h.logDir); err != nil {
		return nil, err
	}
	h.report.IsolatedPaths = h.isolated
	h.report.Facts.Capabilities = h.opts.capabilities
	h.report.Config.LocalRestrictions = h.opts.restrictions
	if err := h.report.CheckReportBudget(); err != nil {
		return nil, err
	}
	return h, nil
}

// The protected lock directory is stable across restarts. A copied state
// directory, a fresh installation or a new Hub must not adopt old sessions.
func sessionSocket(runLock, instanceID, hubURL string) string {
	digest := sha256.Sum256([]byte(runLock + "\x00" + instanceID + "\x00" + hubURL))
	return filepath.Join(filepath.Dir(runLock), fmt.Sprintf("tmux-%x", digest[:12]))
}

// runManaged starts the Agent from its saved managed configuration, or from
// the startup configuration when none can be used, and serves until ctx ends.
func runManaged(ctx context.Context, c *config.AgentConfig, logs *diagnostics.AgentLogger, token, osUser string, ignoreManaged bool) error {
	log := logs.Logger()
	statePath := agentconfig.Path(c.Path, c.DeviceID)
	release, err := holdAgentRunLock(ctx, statePath, runtime.GOOS == "windows", agentconfig.Hold)
	if err != nil {
		if errors.Is(err, agentconfig.ErrBusy) {
			return errors.New("another Agent is already running with this configuration")
		}
		return err
	}
	defer release()
	updates, updatePaths := agentUpdateHooks(c, token, ignoreManaged, log)
	h, err := newAgentHost(c, statePath, updatePaths, log)
	if err != nil {
		return err
	}
	if logs != nil {
		if initialFile := logs.CurrentFile(); initialFile != "" {
			initialDir := filepath.Clean(filepath.Dir(initialFile))
			if err := h.attachLogDir(func() string { return initialDir }); err != nil {
				return err
			}
		}
	}
	insideAllowedRoots := func(path string) bool { return h.files != nil && h.files.InsideAllowedRoots(path) }
	warn := func(err error) { log.Warn("Agent state directory sync failed after publication", "error", err) }
	storage, err := agentconfig.Open(statePath, insideAllowedRoots, warn)
	if err != nil {
		return err
	}
	defer storage.Close()
	h.opts.ignore, h.opts.storage = ignoreManaged, storage
	boot := loadManaged(h.opts, h.isolatedPaths())
	if boot.mode != proto.ManagedOK {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	closeHost, err := startHost(ctx, h, boot.effective, boot.mode == proto.ManagedOK, log)
	if err != nil && boot.mode == proto.ManagedOK && ctx.Err() == nil {
		boot = boot.fallback(h.opts, err)
		if err := c.Validate(); err != nil {
			return err
		}
		closeHost, err = startHost(ctx, h, boot.effective, false, log)
	}
	if err != nil {
		return err
	}
	defer closeHost()

	// The status receipt and managed config have independent file locks and
	// Store handles. An old boot cannot overwrite a replacement's receipt.
	statusStore, err := agentconfig.Open(statePath, insideAllowedRoots, warn)
	if err != nil {
		return err
	}
	defer statusStore.Close()
	tokenHash := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	status, err := statusStore.InitStatus(ctx, c.DeviceID, c.HubWSURL, tokenHash, time.Now())
	if errors.Is(err, agentconfig.ErrStatusCorrupt) {
		return fmt.Errorf("initialize Agent status: %w (run agent config reset --repair-status -config <path> while the Agent is stopped)", err)
	}
	if err != nil {
		return fmt.Errorf("initialize Agent status: %w", err)
	}
	h.term.StartSessions(sessionSocket(h.runLock, status.InstanceID, c.HubWSURL))
	hostname, _ := os.Hostname()
	hostname = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, hostname)
	updates.HostEnv = proto.HostEnv{Hostname: limits.TruncateValidUTF8(hostname, 255), OSUser: osUser, InstanceID: status.InstanceID}
	updates.UpdateStatus = func(ctx context.Context, now time.Time, update func(*agentconfig.AgentLocalStatus) error) error {
		_, err := statusStore.UpdateStatus(ctx, status.BootID, now, update)
		return err
	}

	disabled := map[string]bool{}
	for _, name := range h.term.DisabledTools() {
		disabled[name] = true
	}
	if h.opts.restrictions != nil {
		for _, name := range h.opts.restrictions.DenyTools {
			disabled[name] = true
		}
		for _, name := range h.opts.restrictions.AskTools {
			if !disabled[name] {
				h.opts.ask = append(h.opts.ask, name)
			}
		}
	}
	h.opts.disabled = slices.Sorted(maps.Keys(disabled))
	slices.Sort(h.opts.ask)
	managed := newManagedState(h.opts, boot, h)
	updates.Config = managed.hooks()
	updates.Facts = managed.facts
	hooks, logDir := agentRuntimeHooks(logs, nil, h.permitLogDir, h.isolatedPaths)
	if err := h.attachLogDir(logDir); err != nil {
		return err
	}
	managed.guardRuntime(hooks)
	updates.Runtime = hooks
	h.report.RegisterHead = proto.RegisterHead{Proto: proto.Version, DeviceID: c.DeviceID, Agent: updates.Info}
	h.report.HostEnv = updates.HostEnv
	h.report.Facts, h.report.Config = managed.facts(), managed.current()
	if err := h.report.CheckReportBudget(); err != nil {
		return err
	}
	executor := &agentExecutor{next: h, disabled: disabled}
	return tunnelagent.Run(ctx, c.HubWSURL, c.DeviceID, token, h.report.Facts, executor, log, updates)
}
