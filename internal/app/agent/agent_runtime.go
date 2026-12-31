//go:build linux || windows || darwin

package agent

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	tunnelagent "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type agentRuntime struct {
	mu            sync.Mutex
	defaultLogDir string
	settings      proto.RuntimeState
	logs          *diagnostics.AgentLogger
	openLog       func(string) (*os.File, error)
}

func defaultAgentLogDirectory(permitLogDir func(string) bool) string {
	permit := func(path string) bool {
		return device.ValidHostPath(path) && (permitLogDir == nil || permitLogDir(path))
	}
	if dir := hostfs.DefaultLogDir("ha1bara-remote-mcp"); permit(dir) {
		if err := os.MkdirAll(dir, 0700); err == nil {
			if resolved, err := filepath.EvalSymlinks(dir); err == nil && permit(resolved) {
				return resolved
			}
		}
	}
	if executable, err := os.Executable(); err == nil {
		resolved, err := filepath.EvalSymlinks(executable)
		if dir := filepath.Dir(resolved); err == nil && permit(dir) {
			return dir
		}
	}
	return ""
}

func agentRuntimeHooks(logs *diagnostics.AgentLogger, openLog func(string) (*os.File, error),
	permitLogDir func(string) bool, isolatedPaths func() []string) (*tunnelagent.AgentRuntimeHooks, func() string) {
	if openLog == nil {
		openLog = func(path string) (*os.File, error) { return diagnostics.OpenAgentLogFile(path, permitLogDir) }
	}
	initialSettings := proto.RuntimeState{LogOutput: "stdout"}
	if logs != nil {
		if currentFile := logs.CurrentFile(); currentFile != "" {
			initialSettings = proto.RuntimeState{
				LogOutput:    "file",
				LogFile:      currentFile,
				LogDirectory: filepath.Clean(filepath.Dir(currentFile)),
			}
		}
	}
	r := &agentRuntime{
		defaultLogDir: defaultAgentLogDirectory(permitLogDir), settings: initialSettings,
		logs: logs, openLog: openLog,
	}
	return &tunnelagent.AgentRuntimeHooks{
		Current: func() (proto.RuntimeBoot, []string) {
			// A managed policy change may have placed the default under a file root.
			dir := r.defaultLogDir
			if dir != "" && permitLogDir != nil && !permitLogDir(dir) {
				dir = ""
			}
			return proto.RuntimeBoot{RuntimeState: r.current(), DefaultLogDirectory: dir}, isolatedPaths()
		},
		Apply: func(ctx context.Context, requested proto.RuntimeSet) (proto.RuntimeState, []string, error) {
			state, err := r.apply(ctx, requested)
			if err != nil {
				return proto.RuntimeState{}, nil, err
			}
			return state, isolatedPaths(), nil
		},
		LogFallback: func() (bool, <-chan struct{}) {
			r.mu.Lock()
			defer r.mu.Unlock()
			active := r.settings.LogOutput == "file" && logs.CurrentFile() == ""
			return active, logs.LogFallbacks()
		},
	}, r.logDirectory
}

// logDirectory keeps the configured file destination isolated after a fallback.
func (r *agentRuntime) logDirectory() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.settings.LogDirectory
}

func (r *agentRuntime) current() proto.RuntimeState {
	r.mu.Lock()
	defer r.mu.Unlock()
	settings := r.settings
	if settings.LogOutput == "file" {
		settings.LogFile = r.logs.CurrentFile()
		if settings.LogFile == "" {
			return proto.RuntimeState{Debug: settings.Debug, LogOutput: "stdout"}
		}
	}
	return settings
}

func (r *agentRuntime) apply(ctx context.Context, requested proto.RuntimeSet) (proto.RuntimeState, error) {
	if !requested.Valid(runtime.GOOS == "windows") {
		return proto.RuntimeState{}, proto.ErrAgentRuntimeRejected
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := proto.RuntimeState{Debug: requested.Debug, LogOutput: requested.LogOutput}
	if requested.Reset {
		next.LogOutput = "stdout"
	}
	if next.LogOutput == "file" {
		next.LogDirectory = cmp.Or(requested.LogDirectory, r.defaultLogDir)
		if next.LogDirectory == "" {
			return proto.RuntimeState{}, proto.ErrAgentRuntimeLogDestination
		}
		next.LogDirectory = filepath.Clean(next.LogDirectory)
		if err := r.configureFile(ctx, &next); err != nil {
			return proto.RuntimeState{}, err
		}
	} else if err := r.logs.Configure(ctx, next.Debug, nil); err != nil {
		return proto.RuntimeState{}, proto.ErrAgentRuntimeUnavailable
	}
	r.settings = next
	return next, nil
}

func (r *agentRuntime) configureFile(ctx context.Context, next *proto.RuntimeState) error {
	if ctx.Err() != nil {
		return proto.ErrAgentRuntimeUnavailable
	}
	rotate := func() (*os.File, error) { return r.openLog(next.LogDirectory) }
	if hostfs.SamePath(next.LogDirectory, r.settings.LogDirectory) {
		current, err := r.logs.SetDebug(ctx, next.Debug, rotate)
		if err != nil {
			return proto.ErrAgentRuntimeUnavailable
		}
		if current != "" {
			next.LogFile = current
			return nil
		}
	}
	file, err := r.openLog(next.LogDirectory)
	if err != nil {
		return fmt.Errorf("%w: %v", proto.ErrAgentRuntimeLogDestination, err)
	}
	// Keep the resolved directory for isolation and rotation through symlinks.
	next.LogFile = file.Name()
	next.LogDirectory = filepath.Dir(next.LogFile)
	if err := r.logs.Configure(ctx, next.Debug, file, rotate); err != nil {
		_ = file.Close()
		return proto.ErrAgentRuntimeUnavailable
	}
	return nil
}
