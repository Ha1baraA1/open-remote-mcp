package proto

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const AgentRuntimeTimeout = 15 * time.Second

var (
	ErrAgentRuntimeUnavailable    = errors.New("agent connection is unavailable for runtime settings")
	ErrAgentRuntimeConflict       = errors.New("agent runtime settings changed or are being applied")
	ErrAgentRuntimeRejected       = errors.New("agent rejected runtime settings")
	ErrAgentRuntimeBusy           = errors.New("agent is busy")
	ErrAgentRuntimeLogDestination = errors.New("agent log destination is unavailable")
	ErrAgentRuntimeUnconfirmed    = errors.New("agent runtime settings were not confirmed")
)

func (s RuntimeState) Valid(windows bool) bool {
	switch s.LogOutput {
	case "stdout":
		return s.LogDirectory == "" && s.LogFile == ""
	case "file":
		return validHostPath(s.LogDirectory, windows) && validHostPath(s.LogFile, windows)
	default:
		return false
	}
}

func (s RuntimeBoot) Valid(windows bool) bool {
	return s.RuntimeState.Valid(windows) &&
		(s.DefaultLogDirectory == "" || validHostPath(s.DefaultLogDirectory, windows))
}

func (s RuntimeSet) Valid(windows bool) bool {
	if s.Reset {
		return !s.Debug && s.LogOutput == "" && s.LogDirectory == ""
	}
	switch s.LogOutput {
	case "stdout":
		return s.LogDirectory == ""
	case "file":
		return s.LogDirectory == "" || validHostPath(s.LogDirectory, windows)
	default:
		return false
	}
}

func (a RuntimeAck) Valid(windows bool) bool {
	return a.valid(windows, windows)
}

func (a RuntimeAck) ValidForPlatform(platform string) bool {
	return a.valid(platform == "windows", device.CaseFoldPlatform(platform))
}

func (a RuntimeAck) validWire() bool {
	windows := a.windows()
	return a.valid(windows, true)
}

func (a RuntimeAck) valid(windows, caseFold bool) bool {
	if a.Error != nil {
		return a.State == nil && len(a.IsolatedPaths) == 0 && a.Error.Valid() && RuntimeAckError(a.Error.Code) != nil
	}
	return a.State != nil && a.State.Valid(windows) && len(a.IsolatedPaths) != 0 &&
		validIsolatedPaths(a.IsolatedPaths, windows) && a.State.logDirectoryIsolated(a.IsolatedPaths, caseFold)
}

func (a RuntimeAck) windows() bool {
	return len(a.IsolatedPaths) != 0 && device.IsWindowsHostPath(a.IsolatedPaths[0])
}

func (s RuntimeState) logDirectoryIsolated(paths []string, caseFold bool) bool {
	if s.LogOutput != "file" {
		return true
	}
	dir := device.CleanHostPath(s.LogDirectory)
	for _, p := range paths {
		p = device.CleanHostPath(p)
		if p == dir || caseFold && strings.EqualFold(p, dir) {
			return true
		}
	}
	return false
}

func RuntimeErrorCode(err error) string {
	switch {
	case errors.Is(err, ErrAgentRuntimeBusy):
		return "busy"
	case errors.Is(err, ErrAgentRuntimeLogDestination):
		return "log_destination"
	case errors.Is(err, ErrAgentRuntimeUnavailable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "unavailable"
	default:
		return "rejected"
	}
}

var runtimeErrors = map[string]error{
	"busy":            ErrAgentRuntimeBusy,
	"log_destination": ErrAgentRuntimeLogDestination,
	"unavailable":     ErrAgentRuntimeUnavailable,
	"rejected":        ErrAgentRuntimeRejected,
}

func RuntimeAckError(code string) error {
	return runtimeErrors[code]
}
