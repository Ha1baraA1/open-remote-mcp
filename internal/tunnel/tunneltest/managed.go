// Package tunneltest provides a scriptable managed-configuration Agent for tunnel tests.
package tunneltest

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// Managed behaves like an Agent's configuration state without a host.
type Managed struct {
	mu                 sync.Mutex
	startup            config.ManagedConfig
	startupAtApplyHash string
	cfg                config.ManagedConfig
	version            int64
	mode               string
	local              *config.LocalRestrictions
	shells             []device.Shell
	isolated           []string
	applies            []proto.ConfigPublish

	Result    string
	Started   chan struct{}
	Release   chan struct{}
	Fields    []config.ManagedField
	SchemaNum int
	// CommitOnCancel completes a publication even when the connection is lost
	// while it is applying, as an Agent past its persistence boundary would.
	CommitOnCancel bool
}

// NewManaged returns an unmanaged Agent whose startup configuration is workspace.
func NewManaged(workspace string) *Managed {
	cfg := config.ManagedConfig{Workspace: workspace}.Normalize()
	shells := []device.Shell{{Path: "/bin/bash", Family: "posix", Source: "login", Auto: true, Supported: true}, {Path: "/usr/bin/fish", Family: "fish", Source: "etc_shells"}}
	if device.IsWindowsHostPath(workspace) {
		shells = []device.Shell{{Path: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Family: "powershell", Source: "system", Auto: true, Supported: true}}
	}
	return &Managed{
		startup: cfg, cfg: cfg, mode: proto.ManagedAbsent, Fields: config.ManagedFields(), SchemaNum: config.ManagedSchema,
		shells: shells,
	}
}

func (m *Managed) SetLocal(r *config.LocalRestrictions) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.local = r.Clone()
}

func (m *Managed) SetIsolated(paths ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.isolated = slices.Clone(paths)
}

// IsolatedPaths returns the paths for Register and RuntimeAck.
func (m *Managed) IsolatedPaths() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.isolated)
}

// SetStartup simulates a change to the startup configuration on restart.
func (m *Managed) SetStartup(cfg config.ManagedConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.startup = cfg.Normalize()
	if m.mode != proto.ManagedOK {
		m.cfg = m.startup
	}
}

// SetState makes the Agent report a managed version, as after a restart.
func (m *Managed) SetState(mode string, version int64, cfg config.ManagedConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mode, m.version, m.cfg = mode, version, cfg.Normalize()
	if mode != proto.ManagedOK {
		m.startup = m.cfg
		m.startupAtApplyHash = ""
	} else if m.startupAtApplyHash == "" {
		m.startupAtApplyHash = m.startup.Hash()
	}
}

func (m *Managed) Version() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

func (m *Managed) Config() config.ManagedConfig {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Clone()
}

func (m *Managed) AppliedPublications() []proto.ConfigPublish {
	m.mu.Lock()
	defer m.mu.Unlock()
	applied := slices.Clone(m.applies)
	for i := range applied {
		applied[i].Content = applied[i].Content.Clone()
	}
	return applied
}

func (m *Managed) stateLocked() proto.AgentConfigState {
	state := proto.AgentConfigState{
		ManagedState: m.mode, ConfigVersion: m.version, ContentHash: m.cfg.Hash(), Effective: m.cfg.Report(),
	}
	if m.mode == proto.ManagedIncompatible {
		state.Degraded = &proto.DegradedDetail{Code: "undecodable"}
	}
	if m.startupAtApplyHash != "" && m.startupAtApplyHash != m.startup.Hash() {
		startup := m.startup.Report()
		state.StartupConfig = &startup
	}
	return state
}

func (m *Managed) Current() proto.AgentConfigReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	return proto.AgentConfigReport{
		Capabilities: proto.AgentCapabilities{
			ConfigSchema: m.SchemaNum, ManagedFields: slices.Clone(m.Fields), Shells: slices.Clone(m.shells),
		},
		LocalRestrictions: m.local.Clone(),
		State:             m.stateLocked(),
	}
}

func (m *Managed) Apply(ctx context.Context, p proto.ConfigPublish) proto.ConfigAck {
	pastBoundary := false
	if m.Started != nil && ctx.Err() == nil {
		pastBoundary = m.CommitOnCancel
		select {
		case m.Started <- struct{}{}:
		default:
		}
		select {
		case <-m.Release:
		case <-ctx.Done():
			if pastBoundary {
				<-m.Release
			}
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	fail := func(result string) proto.ConfigAck {
		return proto.ConfigAck{Result: result, State: m.stateLocked()}
	}
	switch {
	case ctx.Err() != nil && !pastBoundary:
		return fail(proto.ConfigUnavailable)
	case m.Result != "" && m.Result != proto.ConfigOK && m.Result != proto.ConfigUnconfirmed:
		return fail(m.Result)
	case m.mode == proto.ManagedIgnored:
		return fail(proto.ConfigIgnored)
	case p.ConfigSchema != m.SchemaNum:
		return fail(proto.ConfigSchema)
	case p.BaseVersion != m.version || p.BaseHash != m.cfg.Hash():
		return fail(proto.ConfigConflict)
	case p.ConfigVersion <= p.BaseVersion || p.ContentHash != p.Content.Hash():
		return fail(proto.ConfigRejected)
	}
	if m.startupAtApplyHash == "" {
		m.startupAtApplyHash = m.startup.Hash()
	}
	p.Content = p.Content.Normalize()
	m.applies = append(m.applies, p)
	m.cfg, m.version, m.mode = p.Content, p.ConfigVersion, proto.ManagedOK

	result := m.Result
	if result == "" {
		result = proto.ConfigOK
	}
	return proto.ConfigAck{Result: result, State: m.stateLocked(), AppliedPaths: m.appliedPathsLocked()}
}

func (m *Managed) appliedPathsLocked() *proto.ResolvedPaths {
	paths := &proto.ResolvedPaths{
		Workspace: m.cfg.Workspace, Shell: m.cfg.Terminal.Shell, AllowedRoots: slices.Clone(m.cfg.Files.AllowedRoots),
	}
	if paths.Shell == "" {
		paths.Shell = m.shells[0].Path
	}
	if len(paths.AllowedRoots) == 1 {
		root := paths.AllowedRoots[0]
		if root == paths.Workspace || device.IsWindowsHostPath(paths.Workspace) && strings.EqualFold(root, paths.Workspace) {
			paths.AllowedRoots = nil
		}
	}
	return paths
}
