package agentupdate

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

// RestoreInterruptedWindowsUpdate restores the verified previous Agent when
// its installed name is absent. The restored Agent confirms the transaction
// on registration and retires the remaining files.
func RestoreInterruptedWindowsUpdate(ctx context.Context, installDir string) error {
	if err := winsec.ValidateRawPath(installDir); err != nil {
		return err
	}
	if !filepath.IsAbs(installDir) {
		return errors.New("Agent installation directory must be an absolute local path")
	}
	user, err := winsec.CurrentUserSID()
	if err != nil {
		return fmt.Errorf("identify Agent installation user: %w", err)
	}
	binary := agentrelease.WindowsAgentExecutable
	i := &Installer{
		path:      filepath.Join(installDir, binary),
		statePath: filepath.Join(installDir, "."+binary+".update"),
		platform:  platformInstaller{user: user},
		log:       slog.Default(),
	}
	ctx, cancel := context.WithTimeout(ctx, updateConflictTimeout)
	defer cancel()
	var state *lockedState
	if err := retryPlatformConflict(ctx, func() error {
		var err error
		state, err = i.openStateWithLock(windows.FILE_OPEN, windows.FILE_OPEN)
		return err
	}); err != nil {
		return err
	}
	defer state.close()
	if _, err := state.runningIdentity(); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return errors.New("Agent executable already exists; refusing recovery over it")
		}
		return err
	}
	record, err := state.readRecord()
	if err != nil {
		return err
	}
	if record == nil {
		return errors.New("Agent update transaction record is missing")
	}
	if err := retryPlatformConflict(ctx, func() error {
		previous, err := state.openPrevious(*record)
		if err != nil {
			return err
		}
		defer previous.Close()
		return winsec.RenameOpenFile(previous, state.dir, binary, false)
	}); err != nil {
		return fmt.Errorf("restore previous Agent: %w", err)
	}
	if err := state.verifyIdentity(state.dir, binary, record.Old); err != nil {
		return fmt.Errorf("verify restored Agent: %w", err)
	}
	return errors.Join(i.syncWindowsDir(state.dir), i.syncWindowsDir(state.state))
}
