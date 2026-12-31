package agent

import (
	"context"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// AgentRuntimeHooks live on the Agent process, across its tunnel connections.
// Apply honors an explicit reset and returns the resulting state and isolation paths together.
type AgentRuntimeHooks struct {
	Current func() (boot proto.RuntimeBoot, isolatedPaths []string)
	Apply   func(context.Context, proto.RuntimeSet) (state proto.RuntimeState, isolatedPaths []string, err error)
	// LogFallback reports whether a file error is still forcing stdout and
	// provides a coalesced wakeup when a new fallback starts.
	LogFallback func() (active bool, wake <-chan struct{})
}

type agentRuntimeSession struct {
	connection *agentConnection
	hooks      *AgentRuntimeHooks
	commands   *agentCommandQueue[*proto.RuntimeSet]
}

func newAgentRuntimeSession(c *agentConnection, hooks *AgentRuntimeHooks) *agentRuntimeSession {
	s := &agentRuntimeSession{
		connection: c, hooks: hooks, commands: newAgentCommandQueue[*proto.RuntimeSet](c.Ctx, &c.runtimePending),
	}
	c.Go(s.run)
	return s
}

func (s *agentRuntimeSession) run() {
	var wake <-chan struct{}
	if s.hooks.LogFallback != nil && s.connection.Conn.Subprotocol() == proto.RuntimeStatusSubprotocol {
		var active bool
		active, wake = s.hooks.LogFallback()
		// A fallback may still be active after reconnecting.
		if active && !s.sendLogFallback() {
			s.commands.stop()
			return
		}
	}
	// Serialize fallbacks and settings ACKs on the same worker and send queue.
	s.commands.run(s.apply, wake, s.reportLogFallback)
}

func (s *agentRuntimeSession) reportLogFallback() bool {
	active, _ := s.hooks.LogFallback()
	return !active || s.sendLogFallback()
}

func (s *agentRuntimeSession) sendLogFallback() bool {
	frame, _ := proto.Encode(proto.KindLogFallback, "", nil)
	c := s.connection
	return c.Send(c.Ctx, frame)
}

func (s *agentRuntimeSession) enqueue(id string, requested *proto.RuntimeSet, updating bool) bool {
	if updating {
		return s.reject(id, proto.ErrAgentRuntimeUnavailable)
	}
	if dir := requested.LogDirectory; dir != "" && device.IsWindowsHostPath(dir) != s.connection.windows {
		return s.reject(id, proto.ErrAgentRuntimeRejected)
	}
	if s.commands.enqueue(id, requested) {
		return true
	}
	return s.reject(id, proto.ErrAgentRuntimeUnavailable)
}

func (s *agentRuntimeSession) reject(id string, err error) bool {
	ack := proto.RuntimeAck{Error: &proto.WireError{Code: proto.RuntimeErrorCode(err)}}
	return s.connection.sendCommandAck(proto.KindRuntimeAck, id, ack)
}

func (s *agentRuntimeSession) apply(id string, requested *proto.RuntimeSet) bool {
	c := s.connection
	ctx, cancel := context.WithTimeout(c.Ctx, proto.AgentRuntimeTimeout)
	defer cancel()
	state, isolatedPaths, err := s.hooks.Apply(ctx, *requested)
	if err != nil {
		failure := proto.WireError{Code: proto.RuntimeErrorCode(err), Message: c.cleanError(err)}
		c.log.WarnContext(ctx, "agent runtime settings failed", "device_id", c.deviceID,
			"debug", requested.Debug, "log_output", requested.LogOutput, "error", failure.Message)
		return c.sendCommandAck(proto.KindRuntimeAck, id, proto.RuntimeAck{Error: &failure})
	}
	if len(isolatedPaths) > 0 && device.IsWindowsHostPath(isolatedPaths[0]) != c.windows {
		c.CancelWithReason(proto.CloseProtocolError, proto.ErrInvalidPayload)
		return false
	}
	ack := proto.RuntimeAck{State: &state, IsolatedPaths: isolatedPaths}
	if !c.sendCommandAck(proto.KindRuntimeAck, id, ack) {
		return false
	}
	c.log.InfoContext(ctx, "agent runtime settings applied", "device_id", c.deviceID,
		"debug", state.Debug, "log_output", state.LogOutput)
	return true
}
