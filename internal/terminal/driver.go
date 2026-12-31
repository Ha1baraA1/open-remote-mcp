//go:build linux || windows || darwin

package terminal

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

type shellSnapshot struct {
	workspace string
	shell     string
	tokenEnv  string
	env       []string
	driver    platformSnapshot
}

type commandRequest struct {
	Command string
	Cwd     string
	Stdin   string
	Env     map[string]string
}

// ExecutableRequest binds the absolute cwd and complete environment of a capability.
type ExecutableRequest struct {
	Executable string
	Argv       []string
	Cwd        string
	Env        map[string]string
	// Linux keeps the validated executable, file arguments and explicit cwd open through Start.
	ExtraFiles []*os.File
	CwdDir     *hostfs.Dir
}

type shellDriver interface {
	Prepare(ctx context.Context, cfg Config, baseEnv []string, log *slog.Logger) (*shellSnapshot, error)
	RunCommand(ctx context.Context, snap *shellSnapshot, req commandRequest, stdout, stderr io.Writer) (time.Duration, bool, error)
	RunExecutable(ctx context.Context, req ExecutableRequest, stdout, stderr io.Writer) (time.Duration, bool, error)
}

type sessionDriver interface {
	Execute(ctx context.Context, snap *shellSnapshot, req device.ExecRequest) device.Result
	ActiveSessions(ctx context.Context, snap *shellSnapshot) int
	OnSwap(prev, next *shellSnapshot)
	Close() error
}
