//go:build !linux && !windows && !darwin

package agentupdate

import (
	"context"
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

const supportsUpdates = false

type platformInstaller struct{}

func (*Installer) initializePlatform() error { return ErrUnsupported }

func (*Installer) openLockedState(bool) (platformState, error) { return nil, ErrUnsupported }

func retryPlatformConflict(context.Context, func() error) error { return ErrUnsupported }

func checkBuildInfo(context.Context, string, agentrelease.Offer, *os.File, fileID) error {
	return ErrUnsupported
}
