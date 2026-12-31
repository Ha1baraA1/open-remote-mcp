package hub

import (
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const (
	activityTTL       = 2 * time.Minute
	activityMaxGrants = 128
)

// Called inside TryQueue after a successful enqueue, before releasing route.mu.
func (s *Session) recordDispatchLocked(grantID, tool string, now time.Time) {
	entry, found := s.activity[grantID]
	var stamp *time.Time
	switch {
	case device.IsConditionalFileTool(tool) || tool == device.ToolMoveFile:
		stamp = &entry.LastFileDispatchAt
	case tool == device.ToolRunCommand || device.IsCapabilityTool(tool) || tool == device.ToolSessionStart || tool == device.ToolSessionSend:
		stamp = &entry.LastExecutionDispatchAt
	default:
		return
	}
	if !now.After(*stamp) {
		return
	}
	*stamp = now
	if s.activity == nil {
		s.activity = make(map[string]device.DispatchActivity)
	}
	if !found && len(s.activity) == activityMaxGrants {
		var oldest string
		var oldestAt time.Time
		for id, other := range s.activity {
			last := other.LastFileDispatchAt
			if other.LastExecutionDispatchAt.After(last) {
				last = other.LastExecutionDispatchAt
			}
			if oldest == "" || last.Before(oldestAt) {
				oldest, oldestAt = id, last
			}
		}
		delete(s.activity, oldest)
	}
	s.activity[grantID] = entry
}

// RecentActivity is for an already authorized device context. Retiring a
// connection closes its route before another session can replace it.
func (p *ControlPlane) RecentActivity(target device.ResolvedTarget, grantID string) *device.DispatchActivity {
	s := p.registry.session(target.DeviceID)
	if s == nil || s.Epoch != target.Generation || s.Device.Owner != target.OwnerUserID || !sameTokenHash(s.Device.TokenHash, target.TokenHash) {
		return nil
	}
	s.route.mu.Lock()
	defer s.route.mu.Unlock()
	if s.route.state != routeOpen || s.route.blocked || s.Ctx.Err() != nil {
		return nil
	}
	entry, found := s.activity[grantID]
	if !found {
		return nil
	}
	cutoff := p.registry.now().Add(-activityTTL)
	if !entry.LastFileDispatchAt.After(cutoff) {
		entry.LastFileDispatchAt = time.Time{}
	}
	if !entry.LastExecutionDispatchAt.After(cutoff) {
		entry.LastExecutionDispatchAt = time.Time{}
	}
	if entry == (device.DispatchActivity{}) {
		delete(s.activity, grantID)
		return nil
	}
	entry.LastFileDispatchAt = entry.LastFileDispatchAt.UTC()
	entry.LastExecutionDispatchAt = entry.LastExecutionDispatchAt.UTC()
	return &entry
}
