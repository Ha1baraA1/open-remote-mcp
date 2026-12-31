package hub

import (
	"context"
	"maps"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

const (
	authTimeout         = 5 * time.Second
	instanceConflictTTL = 15 * time.Minute
	userRevocationTTL   = 2 * (authTimeout + proto.HandshakeTimeout)
)

// LiveInfo is the current in-memory view. Catalog adds persisted device facts
// for devices without an active Session.
type LiveInfo struct {
	Online           bool
	ConfigPending    bool
	Epoch            uint64
	ConnectedAt      *time.Time
	OwnerUserID      string `json:"-"`
	TokenHash        string `json:"-"`
	Platform            string
	Deny                []string
	Ask                 []string
	CapabilityManifests []device.CapabilityManifest
	OfflineSince        *time.Time
	InstanceConflict *InstanceConflict
	Update           *UpdateStatus
	Telemetry        *HeartbeatInfo
}

// HeartbeatInfo is the latest Agent snapshot and its associated round trip.
type HeartbeatInfo struct {
	LastHeartbeatAt time.Time
	RTTMs           int64
	proto.HeartbeatStats
}

type InstanceConflict struct {
	ReplacedAt         time.Time
	PreviousInstanceID string
	PreviousHostname   string
}

type userRevocation struct {
	gen uint64
	at  time.Time
}

type offlineSession struct {
	owner string
	at    time.Time
}

type pendingConnection struct {
	id, owner string
	ctx       context.Context
	cancel    context.CancelFunc
}

// Registry owns active connections and their generations. Device operations
// enter the device gate before changing the directory. Revocation and shutdown
// may close route gates without waiting on device I/O.
type Registry struct {
	mu        sync.RWMutex
	live      map[string]*Session
	offline   map[string]offlineSession
	conflicts map[string]InstanceConflict
	revoked   map[string]userRevocation
	pending   map[*pendingConnection]struct{}
	nextGen   uint64
	nextEpoch uint64
	closed    bool
	handlers  sync.WaitGroup
	now       func() time.Time
}

func newRegistry() *Registry {
	return &Registry{
		live:      make(map[string]*Session),
		offline:   make(map[string]offlineSession),
		conflicts: make(map[string]InstanceConflict),
		revoked:   make(map[string]userRevocation),
		pending:   make(map[*pendingConnection]struct{}),
		now:       time.Now,
	}
}

func (r *Registry) isClosed() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.closed
}

func (r *Registry) beginHandler() (uint64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, false
	}
	r.handlers.Add(1)
	return r.nextGen, true
}

func (r *Registry) registerPending(p *pendingConnection, generation uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.revoked[p.owner].gen > generation {
		return false
	}
	r.pending[p] = struct{}{}
	return true
}

func (r *Registry) releasePending(p *pendingConnection) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pending, p)
}

func (r *Registry) pendingActive(p *pendingConnection) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.pendingActiveLocked(p)
}

func (r *Registry) pendingActiveLocked(p *pendingConnection) bool {
	_, tracked := r.pending[p]
	return tracked && !r.closed && p.ctx.Err() == nil
}

func (r *Registry) reserveEpoch(p *pendingConnection, candidate *Session) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pendingActiveLocked(p) {
		return false
	}
	r.nextEpoch++
	candidate.Epoch = r.nextEpoch
	return true
}

func (r *Registry) beginTakeover(p *pendingConnection) (*Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pendingActiveLocked(p) {
		return nil, false
	}
	old := r.live[p.id]
	if old != nil {
		r.retireLocked(old)
	}
	return old, true
}

func (r *Registry) publish(p *pendingConnection, candidate, old *Session) (replacedByDifferentInstance, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pendingActiveLocked(p) {
		return false, false
	}
	now := r.now().UTC()
	candidate.ConnectedAt = now
	candidate.route.Open()
	r.live[p.id] = candidate
	delete(r.offline, p.id)
	delete(r.pending, p)
	maps.DeleteFunc(r.conflicts, func(_ string, conflict InstanceConflict) bool {
		return !now.Before(conflict.ReplacedAt.Add(instanceConflictTTL))
	})
	if old != nil && old.replacedByDifferentInstance(candidate) {
		r.conflicts[p.id] = InstanceConflict{
			ReplacedAt:         now,
			PreviousInstanceID: old.Device.HostEnv.InstanceID,
			PreviousHostname:   old.Device.HostEnv.Hostname,
		}
		return true, true
	}
	return false, true
}

func (s *Session) replacedByDifferentInstance(next *Session) bool {
	return s.Device.Owner == next.Device.Owner && s.Device.HostEnv.InstanceID != next.Device.HostEnv.InstanceID
}

func (r *Registry) session(id string) *Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.live[id]
	if s == nil || r.closed || s.Ctx.Err() != nil {
		return nil
	}
	return s
}

func (r *Registry) sessionFor(row store.Device) *Session {
	s := r.session(row.ID)
	if s == nil || !s.matches(row) {
		return nil
	}
	return s
}

func (s *Session) matches(row store.Device) bool {
	return row.Enabled && s.Device.Owner == row.OwnerUserID && sameTokenHash(s.Device.TokenHash, row.TokenHash)
}

func (r *Registry) sessions() []*Session {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]*Session, 0, len(r.live))
	for _, s := range r.live {
		if !r.closed && s.Ctx.Err() == nil {
			result = append(result, s)
		}
	}
	return result
}

func (r *Registry) detach(s *Session) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.live[s.Device.ID] != s {
		return false
	}
	r.retireLocked(s)
	return true
}

func (r *Registry) retireLocked(s *Session) {
	s.route.Close()
	delete(r.live, s.Device.ID)
	r.offline[s.Device.ID] = offlineSession{owner: s.Device.Owner, at: r.now().UTC()}
}

// retireDevice is used after a credential mutation while the device gate is held.
func (r *Registry) retireDevice(id string, forget bool) *Session {
	r.mu.Lock()
	s := r.live[id]
	if s != nil {
		r.retireLocked(s)
	}
	delete(r.conflicts, id)
	if forget {
		delete(r.offline, id)
	}
	cancel := r.takePendingLocked(func(p *pendingConnection) bool { return p.id == id })
	r.mu.Unlock()
	cancel()
	return s
}

// Remove pending handshakes under the registry lock and cancel their I/O after releasing it.
func (r *Registry) takePendingLocked(match func(*pendingConnection) bool) func() {
	var pending []*pendingConnection
	for p := range r.pending {
		if match == nil || match(p) {
			delete(r.pending, p)
			pending = append(pending, p)
		}
	}
	return func() {
		for _, p := range pending {
			p.cancel()
		}
	}
}

func (r *Registry) forgetDevice(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.offline, id)
	delete(r.conflicts, id)
}

func (r *Registry) liveInfoLocked(id string, now time.Time) LiveInfo {
	var out LiveInfo
	if offline, exists := r.offline[id]; exists {
		out.OwnerUserID, out.OfflineSince = offline.owner, &offline.at
	}
	if conflict, exists := r.conflicts[id]; exists && now.Before(conflict.ReplacedAt.Add(instanceConflictTTL)) {
		out.InstanceConflict = &conflict
	}
	if s := r.live[id]; s != nil && !r.closed && s.Ctx.Err() == nil {
		facts := s.routingInfo()
		out.Online, out.Epoch, out.ConnectedAt = true, s.Epoch, new(s.ConnectedAt)
		out.ConfigPending = s.config.exchange.Pending()
		out.OwnerUserID, out.TokenHash = s.Device.Owner, s.Device.TokenHash
		out.Platform, out.Deny, out.Ask = facts.Platform, facts.Deny, facts.Ask
		out.CapabilityManifests = facts.CapabilityManifests
		if heartbeat := s.heartbeatInfo.Load(); heartbeat != nil {
			out.Telemetry = new(*heartbeat)
		}
		out.Update = s.update.snapshot()
	}
	return out
}

func (r *Registry) Live(id string) LiveInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.liveInfoLocked(id, r.now())
}

func (r *Registry) LiveSnapshot() map[string]LiveInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	out := make(map[string]LiveInfo, len(r.live)+len(r.offline))
	for id := range r.offline {
		out[id] = r.liveInfoLocked(id, now)
	}
	for id := range r.live {
		out[id] = r.liveInfoLocked(id, now)
	}
	return out
}

// agentHeartbeatStats copies only snapshots from currently active sessions.
func (r *Registry) agentHeartbeatStats() []proto.HeartbeatStats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return nil
	}
	stats := make([]proto.HeartbeatStats, 0, len(r.live))
	for _, s := range r.live {
		if s.Ctx.Err() == nil {
			if heartbeat := s.heartbeatInfo.Load(); heartbeat != nil {
				stats = append(stats, heartbeat.HeartbeatStats)
			}
		}
	}
	return stats
}

func (r *Registry) onlineCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		return 0
	}
	count := 0
	for _, s := range r.live {
		if s.Ctx.Err() == nil {
			count++
		}
	}
	return count
}

// fenceUser blocks new dispatch and authentication before the caller flushes
// cancellation frames on the old connections.
func (r *Registry) fenceUser(owner string) map[string]*Session {
	if owner == "" {
		return nil
	}
	r.mu.Lock()
	now := r.now()
	maps.DeleteFunc(r.revoked, func(_ string, revocation userRevocation) bool {
		return !now.Before(revocation.at.Add(userRevocationTTL))
	})
	r.nextGen++
	r.revoked[owner] = userRevocation{gen: r.nextGen, at: now}
	live := make(map[string]*Session)
	for id, s := range r.live {
		if s.Device.Owner == owner {
			s.route.Close()
			live[id] = s
		}
	}
	cancel := r.takePendingLocked(func(p *pendingConnection) bool { return p.owner == owner })
	r.mu.Unlock()
	cancel()
	return live
}

func (r *Registry) stop(cancelAuth context.CancelFunc) {
	r.mu.Lock()
	r.closed = true
	live := make([]*Session, 0, len(r.live))
	for _, s := range r.live {
		s.route.Close()
		live = append(live, s)
	}
	cancel := r.takePendingLocked(nil)
	r.mu.Unlock()
	cancel()
	for _, s := range live {
		s.CancelWithReason(proto.CloseManagerClosed, nil)
	}
	cancelAuth()
	r.handlers.Wait()
}
