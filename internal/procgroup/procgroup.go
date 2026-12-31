//go:build linux || windows || darwin

// Package procgroup starts commands in isolated process groups and owns their
// termination and reaping.
package procgroup

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"time"
)

type Options struct {
	GracePeriod time.Duration // Linux cancellation grace. Zero kills immediately.
	HideWindow  bool          // Windows CREATE_NO_WINDOW.
}

// Process is a running command and its group. It must not be copied.
type Process struct {
	cmd   *exec.Cmd
	group processGroup
	start time.Time

	mu           sync.Mutex
	graceful     bool
	exited       chan struct{}
	exitErr      error
	exitDuration time.Duration
	exitObserved bool
	killed       chan struct{}
	killErr      error

	waitOnce sync.Once
	waitErr  error
}

// Start launches cmd in an isolated process group. Build cmd with exec.Command
// and pass its cancellation context to Wait. The caller must call Wait to reap
// cmd, including after a call to Kill.
func Start(cmd *exec.Cmd, opts Options) (*Process, error) {
	if cmd.Cancel != nil {
		return nil, errors.New("procgroup requires a command without its own cancellation")
	}
	group, start, err := startGroup(cmd, opts)
	if err != nil {
		return nil, err
	}
	p := &Process{
		cmd:    cmd,
		group:  group,
		start:  start,
		exited: make(chan struct{}),
		killed: make(chan struct{}),
	}
	go p.observe()
	return p, nil
}

func (p *Process) observe() {
	err := observeExit(p.cmd.Process)
	observed := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.exitErr = err
	if err == nil {
		p.exitDuration = observed.Sub(p.start)
		p.exitObserved = true
	}
	if !p.graceful {
		// Clear descendants holding inherited output pipes even when the
		// caller is still draining them before calling Wait.
		p.killLocked()
	}
	close(p.exited)
}

// Duration returns the monotonic time from successful start to exit observation.
// It is unavailable until exit has been observed, or if observation failed.
func (p *Process) Duration() (time.Duration, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitDuration, p.exitObserved
}

// Wait uses the first caller's context to cancel and reap the command. When
// using Cmd.StdoutPipe, drain the reader before Wait as required by os/exec.
// Use Kill to interrupt a blocked pipe consumer before Wait.
func (p *Process) Wait(ctx context.Context) error {
	p.waitOnce.Do(func() {
		select {
		case <-p.exited:
		case <-ctx.Done():
			p.stopGracefully()
		}
		p.Kill()
		<-p.exited
		p.waitErr = p.cmd.Wait()
		if err := ctx.Err(); err != nil {
			p.waitErr = err
		}
		if p.exitErr != nil {
			p.waitErr = errors.Join(p.waitErr, fmt.Errorf("observe command exit: %w", p.exitErr))
		}
		if p.killErr != nil {
			p.waitErr = errors.Join(p.waitErr, fmt.Errorf("terminate process group: %w", p.killErr))
		}
	})
	return p.waitErr
}

// Kill requests immediate termination of the command's process group. It may
// be called concurrently with Wait and has no effect after cleanup.
func (p *Process) Kill() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.killLocked()
}

func (p *Process) killLocked() {
	select {
	case <-p.killed:
		return
	default:
	}
	p.killErr = p.group.kill(p.cmd.Process, p.exitErr)
	close(p.killed)
}

// Run starts cmd and waits for it under ctx.
func Run(ctx context.Context, cmd *exec.Cmd, opts Options) error {
	_, _, err := RunWithTiming(ctx, cmd, opts)
	return err
}

// RunWithTiming is Run with the process duration, when its exit was observed.
func RunWithTiming(ctx context.Context, cmd *exec.Cmd, opts Options) (time.Duration, bool, error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err
	}
	p, err := Start(cmd, opts)
	if err != nil {
		return 0, false, err
	}
	err = p.Wait(ctx)
	duration, ok := p.Duration()
	return duration, ok, err
}
