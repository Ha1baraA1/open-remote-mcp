package agent

import (
	"context"
	"sync"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// AgentConfigHooks live for the lifetime of the Agent. Current describes the
// Agent for registration. Apply validates, persists and installs one complete
// configuration version, and always reports the Agent's resulting state.
type AgentConfigHooks struct {
	Current func() proto.AgentConfigReport
	Apply   func(context.Context, proto.ConfigPublish) proto.ConfigAck
}

type agentConfigSession struct {
	connection *agentConnection
	hooks      *AgentConfigHooks
	commands   *agentCommandQueue[*proto.ConfigPublish]
	ackMu      sync.Mutex
}

func newAgentConfigSession(c *agentConnection, hooks *AgentConfigHooks) *agentConfigSession {
	s := &agentConfigSession{
		connection: c, hooks: hooks, commands: newAgentCommandQueue[*proto.ConfigPublish](c.Ctx, &c.configPending),
	}
	c.Go(func() { s.commands.run(s.apply, nil, nil) })
	return s
}

func (s *agentConfigSession) enqueue(id string, publish *proto.ConfigPublish, updating bool) bool {
	if updating {
		return s.reject(id, proto.ConfigUnavailable)
	}
	if device.IsWindowsHostPath(publish.Content.Workspace) != s.connection.windows {
		return s.reject(id, proto.ConfigRejected)
	}
	if s.commands.enqueue(id, publish) {
		return true
	}
	return s.reject(id, proto.ConfigBusy)
}

func (s *agentConfigSession) reject(id, result string) bool {
	// A busy or draining reply uses a snapshot. Queue it before any applied
	// acknowledgement that could otherwise overtake the older observation.
	s.ackMu.Lock()
	defer s.ackMu.Unlock()
	if s.connection.Ctx.Err() != nil {
		return false
	}
	return s.ack(id, proto.ConfigAck{Result: result, State: s.hooks.Current().State})
}

func (s *agentConfigSession) apply(id string, publish *proto.ConfigPublish) bool {
	c := s.connection
	ctx, cancel := context.WithTimeout(c.Ctx, proto.ConfigApplyTimeout)
	defer cancel()
	ack := s.hooks.Apply(ctx, *publish)
	if (ack.Result == proto.ConfigOK || ack.Result == proto.ConfigUnconfirmed) &&
		(ack.State.ConfigVersion != publish.ConfigVersion || ack.State.ContentHash != publish.ContentHash) {
		c.CancelWithReason(proto.CloseProtocolError, proto.ErrInvalidPayload)
		return false
	}
	s.ackMu.Lock()
	sent := s.ack(id, ack)
	s.ackMu.Unlock()
	if !sent {
		return false
	}
	if ack.Result == proto.ConfigOK {
		c.log.InfoContext(ctx, "agent configuration applied", "device_id", c.deviceID, "config_version", ack.State.ConfigVersion)
	} else {
		c.log.WarnContext(ctx, "agent configuration not confirmed", "device_id", c.deviceID, "result", ack.Result)
	}
	return true
}

func (s *agentConfigSession) ack(id string, ack proto.ConfigAck) bool {
	c := s.connection
	if device.IsWindowsHostPath(ack.State.Effective.Workspace) != c.windows {
		c.CancelWithReason(proto.CloseProtocolError, proto.ErrInvalidPayload)
		return false
	}
	return c.sendCommandAck(proto.KindConfigAck, id, ack)
}
