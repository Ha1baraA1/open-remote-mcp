package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/app/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func addPlatformDiagnostics(ctx context.Context, c *config.AgentConfig, result *agent.ConfigCheckOutput) {
	err := probeForward(ctx, c)
	if err == nil {
		return
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 3 || errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		result.Warnings = append(result.Warnings, "Start-Agent.ps1 -ProbeOnly: the Hub is unreachable through the configured SSH forward")
		return
	}
	result.Errors = append(result.Errors, "Start-Agent.ps1 -ProbeOnly: "+err.Error())
}

func probeForward(ctx context.Context, c *config.AgentConfig) error {
	dir, err := hostfs.OpenDirResolved(filepath.Dir(c.Path))
	if err != nil {
		return err
	}
	defer dir.Close()
	forward, _, _, err := dir.OpenFileReadNoFollow("forward.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer forward.Close()

	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	if !hostfs.SamePath(filepath.Dir(executable), dir.Path()) {
		return errors.New("forward.json and the Agent executable must be in the same directory")
	}
	user, err := winsec.AgentUserSID()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	if err := hostfs.VerifySecurity(forward, hostfs.SecRestricted, false, "forward.json"); err != nil {
		return err
	}
	_, releaseForward, err := winsec.PinPath(ctx, filepath.Join(dir.Path(), "forward.json"), user, winsec.PinOpts{Checked: forward})
	if err != nil {
		return err
	}
	defer releaseForward()
	for _, name := range []string{"Start-Agent.ps1", "SupervisorJob.cs"} {
		release, err := pinProbeScript(ctx, dir, name, user)
		if err != nil {
			return err
		}
		defer release()
	}

	shell, err := exec.LookPath("pwsh.exe")
	if err != nil {
		shell = c.Terminal.Shell
	}
	shell, releaseShell, err := winsec.VerifyExecutablePath(ctx, shell, user, true)
	if err != nil {
		return fmt.Errorf("resolve trusted PowerShell 7: %w", err)
	}
	defer releaseShell()
	cmd := exec.CommandContext(ctx, shell, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-File", filepath.Join(dir.Path(), "Start-Agent.ps1"), "-ProbeOnly")
	cmd.Dir = dir.Path()
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Env = make([]string, 0)
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if device.IsReservedEnvName(name, c.TokenEnv, true) {
			continue
		}
		cmd.Env = append(cmd.Env, entry)
	}
	err = cmd.Run()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func pinProbeScript(ctx context.Context, dir *hostfs.Dir, name string, user *windows.SID) (func(), error) {
	f, _, _, err := dir.OpenFileReadNoFollow(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := hostfs.VerifySecurity(f, hostfs.SecRestricted, false, name); err != nil {
		return nil, err
	}
	_, release, err := winsec.PinPath(ctx, filepath.Join(dir.Path(), name), user, winsec.PinOpts{Checked: f})
	return release, err
}
