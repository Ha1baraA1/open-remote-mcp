package hub

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// DeviceRef is the authenticated identity and frozen build for one connection.
type DeviceRef struct {
	ID        string
	Owner     string
	TokenHash string `json:"-"`
	Agent     agentrelease.Agent
	HostEnv   proto.HostEnv
}

// Session contains one connection. Its routing snapshots are immutable between
// replacements under the device gate.
type Session struct {
	*proto.Channel
	Device      DeviceRef
	Epoch       uint64
	ConnectedAt time.Time

	route routeGate
	calls callTable
	info  atomic.Pointer[device.Info]

	activity map[string]device.DispatchActivity // guarded by route.mu

	config  configSession
	runtime runtimeSession
	update  updateSession

	// These fields are guarded by the device gate.
	jobSlots        map[string]time.Time
	jobCancelQueued bool

	lastPong  atomic.Int64
	lastTouch atomic.Int64
	touching  atomic.Bool

	heartbeatMu   sync.Mutex
	pingSent      []time.Time
	pingUntracked uint64
	heartbeatInfo atomic.Pointer[HeartbeatInfo]
}

// Ping and pong carry no ID in v1. The Agent answers every ping in wire order,
// so their send times are matched in FIFO order. Limit the retained times if a
// peer stays active but stops responding to heartbeats.
func (s *Session) queueHeartbeat(frame []byte) bool {
	return s.queueControl(proto.Outbound{FrameSource: func() []byte {
		s.heartbeatMu.Lock()
		if len(s.pingSent) < 32 && s.pingUntracked == 0 {
			s.pingSent = append(s.pingSent, time.Now())
		} else if s.pingUntracked < ^uint64(0) {
			s.pingUntracked++
		}
		s.heartbeatMu.Unlock()
		return frame
	}})
}

func (s *Session) recordHeartbeat(now time.Time, stats *proto.HeartbeatStats) (time.Duration, bool) {
	s.heartbeatMu.Lock()
	defer s.heartbeatMu.Unlock()
	var rtt time.Duration
	previous := s.heartbeatInfo.Load()
	matched := len(s.pingSent) != 0
	switch {
	case matched:
		rtt = max(now.Sub(s.pingSent[0]), 0)
		s.pingSent = s.pingSent[1:]
	case s.pingUntracked != 0:
		s.pingUntracked--
	default:
		return 0, false
	}
	// A discarded timestamp can refresh an established snapshot, but cannot
	// supply a new RTT or establish a snapshot without one.
	if previous == nil && (!matched || stats == nil) {
		return rtt, matched
	}
	next := HeartbeatInfo{LastHeartbeatAt: now.UTC(), RTTMs: rtt.Milliseconds()}
	if !matched {
		next.RTTMs = previous.RTTMs
	}
	if stats != nil {
		next.HeartbeatStats = *stats
	} else {
		next.HeartbeatStats = previous.HeartbeatStats
	}
	s.heartbeatInfo.Store(&next)
	return rtt, matched
}

func (s *Session) routingInfo() device.Info {
	state := s.info.Load()
	if state == nil {
		return device.Info{}
	}
	out := *state
	out.AllowedRoots = slices.Clone(out.AllowedRoots)
	out.Ask = slices.Clone(out.Ask)
	out.Deny = slices.Clone(out.Deny)
	out.Capabilities = slices.Clone(out.Capabilities)
	out.CapabilityManifests = device.CloneCapabilityManifests(out.CapabilityManifests)
	return out
}

func (s *Session) setMetadata(description string, hidden bool) {
	state := *s.info.Load()
	state.Description, state.MCPHidden = description, hidden
	s.info.Store(&state)
}

func (s *Session) setPaths(paths proto.ResolvedPaths) {
	state := *s.info.Load()
	state.Workspace = paths.Workspace
	state.Shell = paths.Shell
	state.AllowedRoots = slices.Clone(paths.AllowedRoots)
	s.info.Store(&state)
}

func (s *Session) queueControl(item proto.Outbound) bool {
	if s.Ctx.Err() != nil {
		return false
	}
	select {
	case <-s.Ctx.Done():
		return false
	case s.Control <- item:
		return true
	default:
		return false
	}
}

type routeState uint8

const (
	routePending routeState = iota
	routeOpen
	routeDraining
	routeClosed
)

type routeGate struct {
	mu      sync.Mutex
	state   routeState
	blocked bool
}

func (g *routeGate) Open()        { g.transition(routePending, routeOpen) }
func (g *routeGate) Drain() bool  { return g.transition(routeOpen, routeDraining) }
func (g *routeGate) Reopen() bool { return g.transition(routeDraining, routeOpen) }

func (g *routeGate) transition(from, to routeState) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != from || to == routeDraining && g.blocked {
		return false
	}
	g.state = to
	return true
}

func (g *routeGate) CanDispatch() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state == routeOpen && !g.blocked
}

// TryQueue takes the routing decision and the nonblocking enqueue together.
// The callback must only enqueue to a channel or update in-memory state.
func (g *routeGate) TryQueue(enqueue func() bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state == routeOpen && !g.blocked && enqueue()
}

// A credential mutation blocks new work independently of the update phase.
func (g *routeGate) setBlocked(blocked bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.blocked = blocked
}

func (g *routeGate) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state = routeClosed
}
