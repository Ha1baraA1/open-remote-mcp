package hub

import (
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

const (
	ConfigStatusUnmanaged   = "unmanaged"
	ConfigStatusApplied     = "applied"
	ConfigStatusQueued      = "queued"
	ConfigStatusPublishing  = "publishing"
	ConfigStatusRejected    = "rejected"
	ConfigStatusConflict    = "conflict"
	ConfigStatusUnconfirmed = "unconfirmed"
	ConfigStatusDiverged    = "diverged"
)

type ConfigAttempt struct {
	Version int64
	State   string
	At      *time.Time
	Error   *store.ConfigFailure
}

// ConfigFacts combines a device's last report with the current desired state.
type ConfigFacts struct {
	Desired, Applied int64
	DesiredBaseHash  string
	Hash             map[int64]string
	Attempt          ConfigAttempt
	Report           proto.AgentConfigState
	InFlight         bool
}

type ConfigVerdict struct {
	Status  string
	Deliver bool
}

type ConfigAccess struct {
	CanRead        bool `json:"canRead"`
	CanEdit        bool `json:"canEdit"`
	CanQueue       bool `json:"canQueue"`
	RequiresOnline bool `json:"requiresOnline"`
}

// ConfigAccessFor keeps snapshot, list and publication checks in agreement.
func ConfigAccessFor(enabled, online, reported bool, managedState, status string) ConfigAccess {
	access := ConfigAccess{CanRead: reported}
	if !reported || !enabled || managedState == proto.ManagedIgnored || status == ConfigStatusPublishing {
		return access
	}
	access.RequiresOnline = managedState == proto.ManagedReset || managedState == proto.ManagedIncompatible ||
		status == ConfigStatusDiverged || status == ConfigStatusConflict || status == ConfigStatusUnconfirmed
	access.CanQueue = !access.RequiresOnline
	access.CanEdit = online || access.CanQueue
	return access
}

// EvaluateConfig derives publication status from observations, the last
// durable confirmation and the current connection's exchange.
func EvaluateConfig(f ConfigFacts) ConfigVerdict {
	managed := f.Report.ManagedState == proto.ManagedOK
	if f.Report.ManagedState == proto.ManagedReset || f.Desired == 0 && managed {
		return ConfigVerdict{Status: ConfigStatusDiverged}
	}
	if f.Desired == 0 {
		return ConfigVerdict{Status: ConfigStatusUnmanaged}
	}
	matches := func(version int64) bool {
		hash := f.Hash[version]
		return managed && f.Report.ConfigVersion == version && hash != "" && hash == f.Report.ContentHash
	}
	if matches(f.Desired) {
		if f.Applied == f.Desired {
			return ConfigVerdict{Status: ConfigStatusApplied}
		}
		return ConfigVerdict{Status: ConfigStatusUnconfirmed}
	}
	if f.InFlight {
		return ConfigVerdict{Status: ConfigStatusPublishing}
	}
	// Version zero is shared by all startup configurations. A legacy queued
	// version with no retained baseline needs a fresh preview as well.
	first := f.Applied == 0 && f.Report.ManagedState == proto.ManagedAbsent && f.DesiredBaseHash != ""
	changed := f.DesiredBaseHash != "" && f.DesiredBaseHash != f.Report.ContentHash
	if changed || !first && !matches(f.Applied) {
		return ConfigVerdict{Status: ConfigStatusDiverged}
	}
	if f.Attempt.Version == f.Desired {
		switch f.Attempt.State {
		case store.ConfigAttemptRejected:
			return ConfigVerdict{Status: ConfigStatusRejected}
		case store.ConfigAttemptConflict:
			return ConfigVerdict{Status: ConfigStatusConflict}
		case store.ConfigAttemptSent:
			return ConfigVerdict{Status: ConfigStatusUnconfirmed}
		}
	}
	return ConfigVerdict{Status: ConfigStatusQueued, Deliver: true}
}
