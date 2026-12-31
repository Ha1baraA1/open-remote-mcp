package agent

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentupdate"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// AgentUpdateHooks give the tunnel access to process registration and update
// state. A successful activation replaces the process without returning.
type AgentUpdateHooks struct {
	Info    agentrelease.Agent
	HostEnv proto.HostEnv
	Prepare func(context.Context, agentrelease.Offer) (activate func() error, discard func(), err error)
	Confirm func(context.Context) error
	// UpdateStatus persists a change to the current boot's status receipt.
	UpdateStatus func(context.Context, time.Time, func(*agentconfig.AgentLocalStatus) error) error
	Runtime      *AgentRuntimeHooks
	Config       *AgentConfigHooks
	// Facts, when set, reports the host's current paths at each registration.
	Facts func() proto.HostFacts
}

type agentUpdatePhase uint8

const (
	agentUpdatePreparing agentUpdatePhase = iota
	agentUpdateAwaitDrain
	agentUpdateDraining
	agentUpdateAwaitCommit
	agentUpdateCommitted
	agentUpdateActivating
)

type agentUpdateAttempt struct {
	ctx      context.Context
	cancel   context.CancelFunc
	offer    agentrelease.Offer
	revision uint64
	drain    chan struct{}
	commit   chan struct{}
	phase    agentUpdatePhase // guarded by the session mutex
}

type agentUpdateSession struct {
	c       *agentConnection
	hooks   AgentUpdateHooks
	wake    chan struct{}
	mu      sync.Mutex
	latest  uint64
	attempt *agentUpdateAttempt
}

func newAgentUpdateSession(c *agentConnection, hooks AgentUpdateHooks) *agentUpdateSession {
	u := &agentUpdateSession{c: c, hooks: hooks, wake: make(chan struct{}, 1)}
	c.Go(u.run)
	return u
}

// Only the socket reader installs the desired offer. A single worker prepares
// it, so a cancelled download finishes cleanup before a replacement starts.
func (u *agentUpdateSession) setOffer(revision uint64, offer *agentrelease.Offer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	// A commit already admitted by the reader keeps the local dispatch gate
	// closed until activation returns or replaces the process.
	if revision <= u.latest || u.attempt != nil && u.attempt.phase >= agentUpdateCommitted && u.attempt.ctx.Err() == nil {
		return
	}
	u.latest = revision
	if u.attempt != nil {
		u.attempt.cancel()
		u.attempt = nil
	}
	if offer == nil {
		return
	}
	candidate := *offer
	candidate.Signatures = slices.Clone(offer.Signatures)
	ctx, cancel := context.WithCancel(u.c.Ctx)
	u.attempt = &agentUpdateAttempt{ctx: ctx, cancel: cancel, offer: candidate, revision: revision,
		drain: make(chan struct{}), commit: make(chan struct{})}
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

func (u *agentUpdateSession) currentLocked(revision uint64) *agentUpdateAttempt {
	a := u.attempt
	if a == nil || revision != a.revision || a.ctx.Err() != nil {
		return nil
	}
	return a
}

func (u *agentUpdateSession) observeDrain(step *proto.UpdateStep) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a := u.currentLocked(step.Revision); a != nil && a.phase == agentUpdateAwaitDrain {
		a.phase = agentUpdateDraining
		close(a.drain)
	}
}

func (u *agentUpdateSession) observeCommit(commit *proto.UpdateStep) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a := u.currentLocked(commit.Revision); a != nil && a.phase == agentUpdateAwaitCommit {
		a.phase = agentUpdateCommitted
		close(a.commit)
	}
}

func (u *agentUpdateSession) observeReject(reject *proto.UpdateReject) {
	u.mu.Lock()
	defer u.mu.Unlock()
	a := u.currentLocked(reject.Revision)
	if a != nil && a.phase < agentUpdateCommitted {
		a.cancel()
	}
}

func (u *agentUpdateSession) draining() bool {
	if u == nil {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	a := u.attempt
	return a != nil && a.ctx.Err() == nil && a.phase >= agentUpdateDraining
}

func (u *agentUpdateSession) run() {
	// Persist the connected receipt and confirm the installation before preparing an update.
	if !u.confirmRegistration() {
		return
	}
	for a := u.nextAttempt(nil); a != nil; a = u.nextAttempt(a) {
		u.install(a)
	}
}

func (u *agentUpdateSession) confirmRegistration() bool {
	c := u.c.confirmation
	if c == nil {
		return true
	}
	if !waitUpdateSignal(u.c.Ctx, c.done) {
		return false
	}
	for c.err != nil {
		for _, delay := range [...]time.Duration{250 * time.Millisecond, time.Second, 2 * time.Second} {
			if waitReconnect(u.c.Ctx, delay) != nil {
				return false
			}
			if c.err = c.retry(u.c.Ctx); c.err == nil {
				return true
			}
		}
		// Exhausted this round. A fresh selection can retry on this connection.
		u.mu.Lock()
		failed := u.attempt
		u.mu.Unlock()
		if failed != nil {
			u.abort(failed, "prepare", string(agentupdate.ReasonIOError), c.err)
		}
		if u.nextAttempt(failed) == nil {
			return false
		}
	}
	return true
}

func (u *agentUpdateSession) nextAttempt(previous *agentUpdateAttempt) *agentUpdateAttempt {
	for {
		u.mu.Lock()
		a := u.attempt
		u.mu.Unlock()
		if a != nil && a != previous {
			return a
		}
		select {
		case <-u.c.Ctx.Done():
			return nil
		case <-u.wake:
		}
	}
}

func (u *agentUpdateSession) send(kind proto.Kind, payload any) bool {
	frame, err := proto.Encode(kind, "", payload)
	if err != nil {
		u.c.CancelWithReason(proto.CloseProtocolError, err)
		return false
	}
	return u.c.SendFrame(frame, nil)
}

func (u *agentUpdateSession) request(a *agentUpdateAttempt, phase agentUpdatePhase, kind proto.Kind) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.attempt != a || a.ctx.Err() != nil {
		return false
	}
	a.phase = phase
	return u.send(kind, proto.UpdateStep{Revision: a.revision})
}

func (u *agentUpdateSession) beginActivation(ctx context.Context, a *agentUpdateAttempt) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if ctx.Err() != nil || u.attempt != a || a.phase != agentUpdateCommitted {
		return false
	}
	a.phase = agentUpdateActivating
	return true
}

func prepareFailureReason(err error) string {
	var failure *agentupdate.Error
	if errors.As(err, &failure) && failure != nil {
		switch failure.Reason {
		case agentupdate.ReasonInvalidOffer, agentupdate.ReasonSignatureInvalid, agentupdate.ReasonDownloadFailed,
			agentupdate.ReasonChecksumMismatch, agentupdate.ReasonVersionMismatch, agentupdate.ReasonIOError, agentupdate.ReasonCanceled:
			return string(failure.Reason)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return string(agentupdate.ReasonCanceled)
	}
	return string(agentupdate.ReasonIOError)
}

func (u *agentUpdateSession) abort(a *agentUpdateAttempt, stage, reason string, err error) {
	// Release the local gate before the peer can act on update.aborted.
	a.cancel()
	message := u.c.cleanError(err)
	u.send(proto.KindUpdateAborted, proto.UpdateAborted{Revision: a.revision, Stage: stage, Reason: reason, Message: message})
	outcome := "failed"
	if reason == string(agentupdate.ReasonCanceled) {
		outcome = "cancelled"
	}
	u.c.log.WarnContext(u.c.Ctx, "agent update aborted", "event", "audit", "audit_type", "device.update",
		"device_id", u.c.deviceID, "revision", a.revision, "stage", stage, "outcome", outcome, "error_code", reason, "error", message)
}

func (u *agentUpdateSession) abortWait(a *agentUpdateAttempt, stage string, ctx context.Context) {
	if a.ctx.Err() == nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		u.abort(a, stage, "drain_timeout", context.DeadlineExceeded)
		return
	}
	u.abort(a, stage, string(agentupdate.ReasonCanceled), context.Canceled)
}

func (u *agentUpdateSession) install(a *agentUpdateAttempt) {
	defer a.cancel()
	if a.ctx.Err() != nil {
		return
	}
	if !a.offer.Valid() || !a.offer.Matches(u.hooks.Info) || a.offer.TunnelProto != proto.Version || a.offer.Version == u.hooks.Info.Version {
		u.abort(a, "prepare", string(agentupdate.ReasonInvalidOffer), errors.New("invalid Agent update target"))
		return
	}
	activate, discard, err := u.hooks.Prepare(a.ctx, a.offer)
	if discard != nil {
		defer discard()
	}
	if a.ctx.Err() != nil {
		u.abortWait(a, "prepare", a.ctx)
		return
	}
	if err != nil {
		u.abort(a, "prepare", prepareFailureReason(err), err)
		return
	}
	u.c.log.InfoContext(a.ctx, "agent update prepared", "device_id", u.c.deviceID, "version", a.offer.Version, "revision", a.revision)
	// Let long jobs finish without fencing normal dispatch. The second idle
	// check accounts for calls admitted just before the Hub closes its gate.
	if !u.c.awaitUpdateIdle(a.ctx) || !u.request(a, agentUpdateAwaitDrain, proto.KindUpdatePrepared) {
		u.abortWait(a, "prepare", a.ctx)
		return
	}
	drainCtx, cancel := context.WithTimeout(a.ctx, 45*time.Second)
	defer cancel()
	if !waitUpdateSignal(drainCtx, a.drain) {
		u.abortWait(a, "drain", drainCtx)
		return
	}
	u.c.log.InfoContext(a.ctx, "agent update draining", "device_id", u.c.deviceID, "version", a.offer.Version, "revision", a.revision)
	if !u.c.awaitUpdateIdle(drainCtx) {
		u.abortWait(a, "drain", drainCtx)
		return
	}
	if !u.request(a, agentUpdateAwaitCommit, proto.KindUpdateReady) || !waitUpdateSignal(drainCtx, a.commit) {
		u.abortWait(a, "ready", drainCtx)
		return
	}
	// update.ready travels on the result FIFO. By the time the Hub replies,
	// it has processed the final call results and acknowledged every job.
	u.c.log.InfoContext(a.ctx, "agent update commit received", "device_id", u.c.deviceID, "version", a.offer.Version, "revision", a.revision)
	if !u.beginActivation(drainCtx, a) {
		u.abortWait(a, "ready", drainCtx)
		return
	}
	err = activate()
	if err == nil {
		err = errors.New("Agent update activation returned without restarting")
	}
	u.abort(a, "activate", string(agentupdate.ReasonActivateFailed), err)
}

func waitUpdateSignal(ctx context.Context, ch <-chan struct{}) bool {
	select {
	case <-ch:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (c *agentConnection) awaitUpdateIdle(ctx context.Context) bool {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for ctx.Err() == nil {
		c.mu.Lock()
		callCount := len(c.active)
		c.mu.Unlock()
		c.jobs.mu.Lock()
		jobCount := len(c.jobs.active) + len(c.jobs.pending)
		c.jobs.mu.Unlock()
		if callCount == 0 && jobCount == 0 && c.runtimePending.Load() == 0 && c.configPending.Load() == 0 {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
	return false
}
