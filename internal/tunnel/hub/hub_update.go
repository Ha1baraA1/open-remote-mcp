package hub

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type UpdatePhase string

const (
	UpdateIdle      UpdatePhase = "idle"
	UpdatePreparing UpdatePhase = "preparing"
	UpdateDraining  UpdatePhase = "draining"
	UpdateCommitted UpdatePhase = "committed"
)

const updateBarrierTimeout = time.Minute

type UpdateFailure struct {
	Version string
	Stage   string
	Reason  string
	Message string
	At      time.Time
}

type UpdateStatus struct {
	TargetVersion string
	Phase         UpdatePhase
	LastAbort     *UpdateFailure
}

// The device gate protects the offer and wire revision. Registry readers
// and the heartbeat read status and deadline without taking that gate.
type updateSession struct {
	offer        *agentrelease.Offer
	revision     uint64
	refreshOffer bool
	status       atomic.Pointer[UpdateStatus]
	deadline     atomic.Int64
}

func (u *updateSession) needsOffer(latest *agentrelease.Offer) bool {
	return !sameUpdate(latest, u.offer) || latest != nil && u.refreshOffer
}

type UpdateController struct {
	*deviceAccess
	onEvent func(owner, id string)
}

// SetTargets saves the entire batch before notifying the reconciler.
func (c *UpdateController) SetTargets(ctx context.Context, offers map[string]*agentrelease.Offer, generations map[string]string, actor store.Actor) error {
	ids := slices.Sorted(maps.Keys(offers))
	if err := c.saveTargets(ctx, ids, offers, generations, actor); err != nil {
		return err
	}
	for _, id := range ids {
		c.reconciler.Enqueue(id)
		c.notify(actor.UserID, id)
	}
	return nil
}

func (c *UpdateController) saveTargets(ctx context.Context, ids []string, offers map[string]*agentrelease.Offer, generations map[string]string, actor store.Actor) error {
	// Each target write shares the gate held from update.ready's final read
	// through commit admission. Sort batches to keep lock acquisition ordered.
	for _, id := range ids {
		unlock, err := c.gates.Lock(ctx, id)
		if err != nil {
			return err
		}
		defer unlock()
	}
	if err := c.db.SetTargetsForActor(ctx, offers, generations, actor); err != nil {
		return err
	}
	for _, id := range ids {
		if s := c.registry.session(id); s != nil && s.Device.Owner == actor.UserID {
			// A new explicit selection can replace an equal offer. Reconnecting
			// sessions start their own attempt from the persisted target.
			s.update.refreshOffer = offers[id] != nil
		}
	}
	return nil
}

func sameUpdate(a, b *agentrelease.Offer) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Version == b.Version && a.TunnelProto == b.TunnelProto && a.OS == b.OS &&
		a.Arch == b.Arch && a.Variant == b.Variant && a.URL == b.URL &&
		a.SHA256 == b.SHA256 && a.Size == b.Size && a.ManifestSHA256 == b.ManifestSHA256 &&
		slices.Equal(a.Signatures, b.Signatures)
}

func (u *updateSession) phase() UpdatePhase {
	if status := u.status.Load(); status != nil {
		return status.Phase
	}
	return UpdateIdle
}

func (u *updateSession) snapshot() *UpdateStatus {
	status := u.status.Load()
	if status == nil {
		return nil
	}
	out := *status
	if status.LastAbort != nil {
		out.LastAbort = new(*status.LastAbort)
	}
	return &out
}

func (u *updateSession) setStatus(phase UpdatePhase, failure *UpdateFailure) {
	if u.offer == nil {
		u.status.Store(nil)
	} else {
		u.status.Store(&UpdateStatus{TargetVersion: u.offer.Version, Phase: phase, LastAbort: failure})
	}
	if phase == UpdateDraining || phase == UpdateCommitted {
		u.deadline.Store(time.Now().Add(updateBarrierTimeout).UnixNano())
	} else {
		u.deadline.Store(0)
	}
}

func (u *updateSession) expired(now time.Time) bool {
	deadline := u.deadline.Load()
	return deadline != 0 && now.UnixNano() >= deadline
}

func (c *UpdateController) currentTargetLocked(ctx context.Context, s *Session) (*agentrelease.Offer, error) {
	ctx, cancel := context.WithTimeout(ctx, proto.WriteTimeout)
	defer cancel()
	row, err := c.sessionDevice(ctx, s)
	if err != nil {
		return nil, err
	}
	// A nil replacement also cancels in-flight preparation on the Agent.
	target, info := row.AgentUpdate, s.Device.Agent
	if target == nil || target.Version == info.Version || target.ManifestSHA256 == "" ||
		target.TunnelProto != proto.Version || !target.Matches(info) || !target.Valid() {
		return nil, nil
	}
	return target, nil
}

func (c *UpdateController) reconcileLocked(ctx context.Context, s *Session) (reconcileOutcome, error) {
	// An enqueued commit may already be executing. The next registration or
	// an abort will release the gate and observe any later target changes.
	if !s.Device.Agent.CanUpdate || s.update.phase() == UpdateCommitted {
		return reconcileNoop, nil
	}
	latest, err := c.currentTargetLocked(ctx, s)
	if err != nil {
		return reconcileNoop, err
	}
	if !s.update.needsOffer(latest) {
		return reconcileNoop, nil
	}
	if !c.replaceOfferLocked(s, latest) {
		return reconcileNoop, errors.New("update offer could not be queued")
	}
	return reconcileDelivered, nil
}

func (c *UpdateController) replaceOfferLocked(s *Session, offer *agentrelease.Offer) bool {
	revision := s.update.revision + 1
	if !queueUpdate(s, proto.KindUpdateOffer, proto.UpdateOffer{Revision: revision, Offer: offer}) {
		return false
	}
	s.update.offer, s.update.revision, s.update.refreshOffer = offer, revision, false
	s.update.setStatus(UpdatePreparing, nil)
	c.releaseBarrierLocked(s)
	return true
}

func (c *UpdateController) onPreparedLocked(s *Session, step proto.UpdateStep) (ok, changed bool) {
	if !s.Device.Agent.CanUpdate {
		return false, false
	}
	if step.Revision != s.update.revision || s.update.phase() != UpdatePreparing {
		return true, false
	}
	if !s.route.Drain() || !queueUpdate(s, proto.KindUpdateDrain, step) {
		return false, false
	}
	s.update.setStatus(UpdateDraining, nil)
	return true, true
}

func (c *UpdateController) onReadyLocked(s *Session, step proto.UpdateStep) (ok, changed bool) {
	if !s.Device.Agent.CanUpdate {
		return false, false
	}
	if step.Revision != s.update.revision || s.update.phase() != UpdateDraining {
		return true, false
	}
	// Check the authoritative target before admitting commit, even if the
	// target transaction finished before its reconciliation was scheduled.
	latest, err := c.currentTargetLocked(s.Ctx, s)
	if err != nil {
		return false, false
	}
	if s.update.needsOffer(latest) {
		replaced := c.replaceOfferLocked(s, latest)
		return replaced, replaced
	}
	s.pruneJobReservations(time.Now())
	if len(s.jobSlots) != 0 {
		reject := proto.UpdateReject{Revision: step.Revision, Reason: "active_jobs"}
		if !queueUpdate(s, proto.KindUpdateReject, reject) {
			return false, false
		}
		return c.finishUpdateLocked(s, "ready", "", "")
	}
	if !queueUpdate(s, proto.KindUpdateCommit, step) {
		return false, false
	}
	s.update.setStatus(UpdateCommitted, nil)
	return true, true
}

func (c *UpdateController) onAbortedLocked(s *Session, aborted proto.UpdateAborted) (ok, changed bool) {
	if !s.Device.Agent.CanUpdate {
		return false, false
	}
	status := s.update.status.Load()
	if aborted.Revision != s.update.revision || status == nil || status.LastAbort != nil {
		return true, false
	}
	message := c.redactor.Scrub(aborted.Message)
	if strings.ContainsAny(message, "/\\") {
		message = "details redacted"
	}
	return c.finishUpdateLocked(s, aborted.Stage, aborted.Reason, limits.TruncateValidUTF8(message, 256))
}

func (c *UpdateController) finishUpdateLocked(s *Session, stage, reason, message string) (ok, changed bool) {
	var failure *UpdateFailure
	if reason != "" {
		failure = &UpdateFailure{
			Version: s.update.offer.Version, Stage: stage, Reason: reason, Message: message, At: time.Now().UTC(),
		}
	}
	s.update.setStatus(UpdateIdle, failure)
	c.releaseBarrierLocked(s)
	return true, true
}

func (c *UpdateController) releaseBarrierLocked(s *Session) {
	if s.route.Reopen() {
		c.reconciler.Enqueue(s.Device.ID)
	}
}

func (c *UpdateController) notify(owner, id string) {
	if c.onEvent != nil {
		c.onEvent(owner, id)
	}
}

func queueUpdate(s *Session, kind proto.Kind, payload any) bool {
	frame, err := proto.Encode(kind, "", payload)
	if err != nil {
		s.CancelWithReason(proto.CloseProtocolError, err)
		return false
	}
	// Barrier frames must follow already admitted work on the wire.
	return s.SendFrame(frame, nil)
}
