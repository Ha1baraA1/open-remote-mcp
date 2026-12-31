//go:build linux || windows || darwin

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentupdate"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type ConfigCheckOutput struct {
	OK               bool     `json:"ok"`
	ConfigPath       string   `json:"config_path"`
	DeviceID         string   `json:"device_id"`
	StateDir         string   `json:"state_dir"`
	HasManagedConfig bool     `json:"has_managed_config"`
	CanUpdate        bool     `json:"can_update"`
	Errors           []string `json:"errors"`
	Warnings         []string `json:"warnings"`
}

// CheckConfig inspects a loaded startup configuration without changing files,
// taking the run lock, launching a shell, or contacting the Hub.
func CheckConfig(ctx context.Context, c *config.AgentConfig, skipToken bool) ConfigCheckOutput {
	statePath := agentconfig.Path(c.Path, c.DeviceID)
	result := ConfigCheckOutput{
		ConfigPath: c.Path, DeviceID: c.DeviceID, StateDir: filepath.Dir(statePath),
		Errors: []string{}, Warnings: []string{},
	}
	redactor := config.BuiltinRedactor()
	addError := func(err error) {
		if err != nil {
			result.Errors = append(result.Errors, redactor.Scrub(err.Error()))
		}
	}
	_, err := agentOSUser()
	addError(err)
	addError(validateAgentEnvironment(c.TokenEnv))
	if !skipToken {
		_, err := config.BearerSecret(c.TokenEnv)
		addError(err)
	}
	addError(agentconfig.CheckRunLockDir(statePath))
	addError(checkStateDirectory(result.StateDir))
	log := slog.New(slog.DiscardHandler)
	installer, err := newAgentInstaller(c, "", false, log)
	var updatePaths []string
	switch {
	case err == nil:
		result.CanUpdate = true
		updatePaths = installer.ProtectedPaths()
	case errors.Is(err, agentupdate.ErrUnsupported):
		result.Warnings = append(result.Warnings, "Agent self-update is unavailable for this build")
	default:
		result.Warnings = append(result.Warnings, "Agent self-update is unavailable: "+redactor.Scrub(err.Error()))
	}
	h, err := newAgentHost(c, statePath, updatePaths, log)
	addError(err)
	if err == nil {
		addError(h.checkHost(h.opts.startup, false))
		found, warning, err := h.checkManagedConfig()
		result.HasManagedConfig = found
		if warning != "" {
			result.Warnings = append(result.Warnings, warning)
		}
		addError(err)
	}
	addError(ctx.Err())
	result.OK = len(result.Errors) == 0
	return result
}

func checkStateDirectory(path string) error {
	dir, err := hostfs.OpenDirNoFollow(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := agentDirectoryWritable(filepath.Dir(path), true); err != nil {
			return fmt.Errorf("cannot create Agent state directory: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("open Agent state directory: %w", err)
	}
	defer dir.Close()
	if runtime.GOOS != "windows" {
		meta, err := dir.Stat()
		if err != nil {
			return err
		}
		if meta.Mode.Perm() != 0700 {
			return errors.New("Agent state directory must have mode 0700")
		}
	}
	if err := dir.VerifySecurity(hostfs.SecPrivate, "Agent state directory"); err != nil {
		return err
	}
	if err := agentDirectoryWritable(path, false); err != nil {
		return fmt.Errorf("Agent state directory is not writable: %w", err)
	}
	return nil
}

func (h *host) checkHost(cfg config.ManagedConfig, listed bool) error {
	settings, err := h.terminalConfig(cfg, listed)
	if err != nil {
		return err
	}
	if err := terminal.CheckConfig(settings); err != nil {
		return fmt.Errorf("terminal shell or environment: %w", err)
	}
	files, err := h.openFiles(cfg, nil, nil)
	if err != nil {
		return err
	}
	return files.Close()
}

func (h *host) checkManagedConfig() (bool, string, error) {
	storage, err := agentconfig.Open(h.opts.statePath, func(string) bool { return false }, nil)
	if err != nil {
		return false, "", err
	}
	defer storage.Close()
	h.opts.storage = storage
	status, err := storage.ReadStatus()
	if err != nil {
		return false, "", fmt.Errorf("read Agent status: %w", err)
	}
	if status != nil && status.DeviceID != h.opts.deviceID {
		return false, "", errors.New("Agent status belongs to a different device")
	}
	boot := loadManaged(h.opts, h.isolatedPaths())
	if boot.mode == proto.ManagedOK {
		if err := h.checkHost(boot.effective, true); err != nil {
			boot = boot.fallback(h.opts, err)
		}
	}
	if boot.degraded != nil {
		return false, "Agent managed config will use startup config: " + boot.degraded.Code, nil
	}
	return boot.mode == proto.ManagedOK, "", nil
}
