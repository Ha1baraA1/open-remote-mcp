//go:build linux || windows || darwin

package terminal

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
)

const defaultSessionTimeout = 10 * time.Second

var errCommandTimeout = errors.New("command timeout")

// Config selects a shell and its environment for new commands and sessions.
type Config struct {
	Workspace       string
	Shell           string
	TokenEnv        string
	InheritLoginEnv bool
	ExtraEnv        map[string]string
	AllowShell      func(string) bool
	Listed          bool
}

// Host uses one immutable configuration snapshot for each request.
type Host struct {
	ctx     context.Context
	cancel  context.CancelFunc
	log     *slog.Logger
	shell   shellDriver
	session sessionDriver
	cfg     atomic.Pointer[shellSnapshot]
	running atomic.Int64

	installMu sync.Mutex
	closeOnce sync.Once
	closeErr  error
}

var _ device.Executor = (*Host)(nil)

// CheckConfig validates shell selection and extra environment without running
// login scripts or starting a session driver.
func CheckConfig(cfg Config) error {
	if err := ValidateExtraEnv(cfg.ExtraEnv, cfg.TokenEnv); err != nil {
		return err
	}
	_, err := selectShell(cfg)
	return err
}

func New(ctx context.Context, cfg Config, log *slog.Logger) (*Host, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, errors.New("a live context is required")
	}
	if log == nil {
		log = slog.Default()
	}
	inner, cancel := context.WithCancel(ctx)
	host := &Host{ctx: inner, cancel: cancel, log: log, shell: newShellDriver()}
	snapshot, err := host.prepare(inner, cfg)
	if err != nil {
		return nil, errors.Join(err, host.Close())
	}
	host.install(snapshot)
	if err := inner.Err(); err != nil {
		return nil, errors.Join(err, host.Close())
	}
	return host, nil
}

func (h *Host) prepare(ctx context.Context, cfg Config) (*shellSnapshot, error) {
	if err := ValidateExtraEnv(cfg.ExtraEnv, cfg.TokenEnv); err != nil {
		return nil, err
	}
	env := baseEnvironment(os.Environ(), cfg.TokenEnv, caseInsensitiveEnv)
	return h.shell.Prepare(ctx, cfg, env, h.log)
}

// Prepare validates a replacement without changing live work.
func (h *Host) Prepare(ctx context.Context, cfg Config) (*Prepared, error) {
	if ctx == nil {
		return nil, errors.New("missing request context")
	}
	ctx, cancel := h.withHostContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snapshot, err := h.prepare(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &Prepared{
		install: func() { h.install(snapshot) },
		shell:   snapshot.shell,
		env:     snapshot.env,
	}, nil
}

func (h *Host) install(snapshot *shellSnapshot) {
	h.installMu.Lock()
	defer h.installMu.Unlock()
	if h.ctx.Err() != nil {
		return
	}
	previous := h.cfg.Swap(snapshot)
	if h.session != nil {
		h.session.OnSwap(previous, snapshot)
	}
}

func (h *Host) Workspace() string { return h.cfg.Load().workspace }
func (h *Host) Shell() string     { return h.cfg.Load().shell }
func (h *Host) Environment() []string {
	return slices.Clone(h.cfg.Load().env)
}

func (h *Host) DiscoverShells(allow func(string) bool) []device.Shell {
	return discoverShells(allow)
}

func (h *Host) DisabledTools() []string {
	if h.session == nil {
		return device.SessionToolNames()
	}
	return nil
}

// ActiveSessionsCounter captures running commands and the current settings.
func (h *Host) ActiveSessionsCounter() func(context.Context) int {
	snapshot := h.cfg.Load()
	running := int(h.running.Load())
	return func(ctx context.Context) int {
		if h.session == nil {
			return running
		}
		return running + h.session.ActiveSessions(ctx, snapshot)
	}
}

func (h *Host) Close() error {
	h.closeOnce.Do(func() {
		h.cancel()
		h.installMu.Lock()
		defer h.installMu.Unlock()
		if h.session != nil {
			h.closeErr = h.session.Close()
		}
	})
	return h.closeErr
}

func (h *Host) withHostContext(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(h.ctx, cancel)
	if h.ctx.Err() != nil {
		cancel()
	}
	return ctx, func() {
		stop()
		cancel()
	}
}

func (h *Host) Execute(ctx context.Context, req device.ExecRequest) device.Result {
	return h.execute(ctx, h.cfg.Load(), req)
}

// CaptureExecution selects the terminal snapshot while the caller still
// holds the Agent's host configuration lock.
func (h *Host) CaptureExecution() func(context.Context, device.ExecRequest) device.Result {
	snapshot := h.cfg.Load()
	return func(ctx context.Context, req device.ExecRequest) device.Result {
		return h.execute(ctx, snapshot, req)
	}
}

// CaptureExecutable reads the workspace under the Agent's host configuration lock.
func (h *Host) CaptureExecutable() (string, func(context.Context, ExecutableRequest, time.Duration, device.ProgressSink) device.Result) {
	return h.Workspace(), h.runExecutable
}

func (h *Host) runExecutable(ctx context.Context, req ExecutableRequest, timeout time.Duration, sink device.ProgressSink) device.Result {
	ctx, cancelHost := h.withHostContext(ctx)
	defer cancelHost()
	if err := ctx.Err(); err != nil {
		return device.Failure(err.Error())
	}
	runCtx, cancel := context.WithTimeoutCause(ctx, timeout, errCommandTimeout)
	defer cancel()
	var capture commandCapture
	stdout, stderr, closeProgress := commandWriters(
		commandStream{capture: &capture}, commandStream{capture: &capture, stderr: true}, sink)
	defer closeProgress()

	h.running.Add(1)
	defer h.running.Add(-1)
	duration, observed, err := h.shell.RunExecutable(runCtx, req,
		diagnostics.AgentCommandWriter(runCtx, "stdout", stdout), diagnostics.AgentCommandWriter(runCtx, "stderr", stderr))
	// Launch errors can include the private executable or working directory path.
	if err != nil && !observed && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		switch {
		case errors.Is(err, os.ErrNotExist):
			err = errors.New("capability executable or working directory not found")
		case errors.Is(err, os.ErrPermission):
			err = errors.New("permission denied starting capability")
		default:
			err = errors.New("capability process unavailable")
		}
	}
	result := capture.result(err, errors.Is(context.Cause(runCtx), errCommandTimeout))
	if observed {
		ms := duration.Milliseconds()
		result.ProcessMs = &ms
	}
	return result
}

func (h *Host) execute(ctx context.Context, snapshot *shellSnapshot, req device.ExecRequest) device.Result {
	if ctx == nil {
		return device.Failure("missing request context")
	}
	ctx, cancel := h.withHostContext(ctx)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return device.Failure(err.Error())
	}
	if req.Name == device.ToolRunCommand {
		return h.runCommand(ctx, snapshot, req)
	}
	if !slices.Contains(device.SessionToolNames(), req.Name) {
		return device.Failure("unknown terminal tool")
	}
	if h.session == nil {
		return device.Failure("tool is unavailable on this platform")
	}
	if err := validateRequestTimeout(req.Timeout); err != nil {
		return device.Failure(err.Error())
	}
	ctx, cancelTimeout := withSessionTimeout(ctx, req.Timeout)
	defer cancelTimeout()
	return h.session.Execute(ctx, snapshot, req)
}

func withSessionTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout == 0 {
		if _, hasDeadline := ctx.Deadline(); hasDeadline {
			return ctx, func() {}
		}
		timeout = defaultSessionTimeout
	}
	return context.WithTimeout(ctx, timeout)
}

func (h *Host) runCommand(ctx context.Context, snapshot *shellSnapshot, req device.ExecRequest) device.Result {
	args, timeout, err := decodeCommand(req.Args, req.Timeout)
	if err != nil {
		return device.Failure(err.Error())
	}
	env, err := args.Env.decode(snapshot.tokenEnv)
	if err != nil {
		return device.Failure(err.Error())
	}
	cwd, err := commandDirectory(snapshot.workspace, args.Cwd)
	if err != nil {
		return device.Failure(err.Error())
	}
	if err := ctx.Err(); err != nil {
		return device.Failure(err.Error())
	}
	runCtx, cancel := context.WithTimeoutCause(ctx, timeout, errCommandTimeout)
	defer cancel()
	var capture commandCapture
	stdout, stderr, closeProgress := commandWriters(
		commandStream{capture: &capture}, commandStream{capture: &capture, stderr: true}, req.Sink)
	defer closeProgress()

	h.running.Add(1)
	defer h.running.Add(-1)
	duration, observed, err := h.shell.RunCommand(runCtx, snapshot, commandRequest{Command: args.Command, Cwd: cwd, Stdin: args.Stdin, Env: env},
		diagnostics.AgentCommandWriter(runCtx, "stdout", stdout), diagnostics.AgentCommandWriter(runCtx, "stderr", stderr))
	if errors.Is(err, context.DeadlineExceeded) {
		err = device.CommandTimeoutError(err)
	}
	result := capture.result(err, errors.Is(context.Cause(runCtx), errCommandTimeout))
	if observed {
		ms := duration.Milliseconds()
		result.ProcessMs = &ms
	}
	return result
}
