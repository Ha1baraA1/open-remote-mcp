package hub

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	reconcileSweepInterval = time.Minute
	reconcileWorkers       = 4
	reconcileGateTimeout   = 2 * time.Second
	reconcileWorkTimeout   = 12 * time.Second
)

var reconcileRetryDelays = [...]time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}

type reconcileOutcome string

const (
	reconcileNoop           reconcileOutcome = "noop"
	reconcileDelivered      reconcileOutcome = "delivered"
	reconcileSettled        reconcileOutcome = "settled"
	reconcileRetryScheduled reconcileOutcome = "retry_scheduled"
	reconcileError          reconcileOutcome = "error"
)

type reconcileRetryReason string

const (
	reconcileBusy        reconcileRetryReason = "busy"
	reconcileUnavailable reconcileRetryReason = "unavailable"
)

type reconcileBackoff struct {
	epoch          uint64
	attempts       int
	due            time.Time
	exhausted      bool
	waitForTrigger bool
}

type reconcileTrigger struct {
	sweep bool
	// A timer alone may only wake the connection that requested the retry.
	retryEpoch uint64
}

type reconcileWork struct {
	id      string
	trigger reconcileTrigger
}

// Reconciler coalesces notifications and reconciles the latest persisted state
// for active device sessions. A pending configuration retry does not delay
// update reconciliation.
type Reconciler struct {
	registry *Registry
	gates    *deviceLocker
	config   *ConfigController
	updates  *UpdateController
	metrics  MetricsHooks

	mu      sync.Mutex
	dirty   map[string]reconcileTrigger
	pending []string
	retry   map[string]reconcileBackoff
	wake    chan struct{}
}

func newReconciler(registry *Registry, gates *deviceLocker, config *ConfigController, updates *UpdateController, metrics MetricsHooks) *Reconciler {
	return &Reconciler{
		registry: registry, gates: gates, config: config, updates: updates, metrics: metrics,
		dirty: make(map[string]reconcileTrigger), retry: make(map[string]reconcileBackoff),
		wake: make(chan struct{}, 1),
	}
}

func (r *Reconciler) Enqueue(id string) {
	r.mu.Lock()
	r.enqueueLocked(id, reconcileTrigger{sweep: r.dirty[id].sweep})
	r.mu.Unlock()
	r.signal()
}

func (r *Reconciler) enqueueLocked(id string, trigger reconcileTrigger) {
	if _, pending := r.dirty[id]; !pending {
		r.pending = append(r.pending, id)
	}
	r.dirty[id] = trigger
}

func (r *Reconciler) Forget(id string, epoch uint64) {
	r.mu.Lock()
	state, ok := r.retry[id]
	forgotten := ok && state.epoch == epoch
	if forgotten {
		delete(r.retry, id)
	}
	r.mu.Unlock()
	if forgotten && !state.due.IsZero() {
		r.signal()
	}
}

func (r *Reconciler) retryConfig(id string, epoch uint64, reason reconcileRetryReason) {
	s := r.registry.session(id)
	if s == nil || s.Epoch != epoch {
		return
	}
	if r.scheduleConfigRetry(id, epoch) {
		r.reportRetry(reason)
	}
}

func (r *Reconciler) scheduleConfigRetry(id string, epoch uint64) bool {
	r.mu.Lock()
	state := r.retry[id]
	if state.epoch > epoch {
		r.mu.Unlock()
		return false
	}
	if state.epoch != epoch {
		state = reconcileBackoff{epoch: epoch}
	}
	if !state.due.IsZero() || state.exhausted {
		r.mu.Unlock()
		return false
	}
	scheduled := state.attempts < len(reconcileRetryDelays)
	if scheduled {
		state.due = time.Now().Add(reconcileRetryDelays[state.attempts])
	} else {
		state.exhausted = true
	}
	r.retry[id] = state
	r.mu.Unlock()
	if scheduled {
		r.signal()
	}
	return scheduled
}

func (r *Reconciler) signal() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Reconciler) enqueueOnline() {
	sessions := r.registry.sessions()
	r.mu.Lock()
	for _, session := range sessions {
		r.enqueueLocked(session.Device.ID, reconcileTrigger{sweep: true})
	}
	r.mu.Unlock()
}

func (r *Reconciler) run(ctx context.Context) {
	r.runLoop(ctx, r.enqueueOnline, r.reconcile)
}

func (r *Reconciler) runLoop(ctx context.Context, sweep func(), reconcile func(context.Context, string, reconcileTrigger)) {
	var workers sync.WaitGroup
	defer workers.Wait()
	inFlight := make(map[string]struct{}, reconcileWorkers)
	finished := make(chan string, reconcileWorkers)

	tick := time.NewTicker(reconcileSweepInterval)
	defer tick.Stop()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()

	for ctx.Err() == nil {
		// Continuous notifications must not starve the full reconciliation.
		select {
		case <-tick.C:
			sweep()
		default:
		}
		var next time.Time
		if slots := reconcileWorkers - len(inFlight); slots > 0 {
			var work []reconcileWork
			work, next = r.take(time.Now(), inFlight, slots)
			for _, item := range work {
				inFlight[item.id] = struct{}{}
				workers.Go(func() {
					if ctx.Err() == nil {
						reconcile(ctx, item.id, item.trigger)
					}
					finished <- item.id
				})
			}
		}

		var due <-chan time.Time
		if !next.IsZero() {
			timer.Reset(time.Until(next))
			due = timer.C
		}
		select {
		case <-ctx.Done():
			return
		case id := <-finished:
			delete(inFlight, id)
		case <-r.wake:
		case <-due:
		case <-tick.C:
			sweep()
		}
		timer.Stop()
	}
}

func (r *Reconciler) take(now time.Time, inFlight map[string]struct{}, limit int) ([]reconcileWork, time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var next time.Time
	for id, state := range r.retry {
		if _, running := inFlight[id]; running || state.due.IsZero() || state.waitForTrigger {
			continue
		}
		if !state.due.After(now) {
			if _, pending := r.dirty[id]; !pending {
				r.enqueueLocked(id, reconcileTrigger{retryEpoch: state.epoch})
			}
		} else if next.IsZero() || state.due.Before(next) {
			next = state.due
		}
	}
	var work []reconcileWork
	pending := r.pending[:0]
	for i, id := range r.pending {
		if len(work) == limit {
			pending = append(pending, r.pending[i:]...)
			break
		}
		if _, running := inFlight[id]; running {
			pending = append(pending, id)
			continue
		}
		work = append(work, reconcileWork{id: id, trigger: r.dirty[id]})
		delete(r.dirty, id)
	}
	clear(r.pending[len(pending):])
	r.pending = pending
	return work, next
}

func (r *Reconciler) deferRetryUntilTrigger(id string, epoch uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.retry[id]
	if state.epoch == epoch && !state.due.IsZero() {
		// Keep the matured retry for the next notification or sweep without
		// repeatedly scheduling gate waits or charging a delivery attempt.
		state.waitForTrigger = true
		r.retry[id] = state
	}
}

func (r *Reconciler) configReady(id string, epoch uint64, sweep bool, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.retry[id]
	if state.epoch != epoch {
		return true
	}
	if !state.due.IsZero() {
		if state.due.After(now) {
			return false
		}
		state.due = time.Time{}
		state.waitForTrigger = false
		state.attempts++
		r.retry[id] = state
		return true
	}
	if !state.exhausted {
		return true
	}
	if sweep {
		state.exhausted = false
		r.retry[id] = state
		return true
	}
	return false
}

func (r *Reconciler) reconcile(ctx context.Context, id string, trigger reconcileTrigger) {
	gateCtx, cancelGate := context.WithTimeout(ctx, reconcileGateTimeout)
	unlock, err := r.gates.Lock(gateCtx, id)
	cancelGate()
	if err != nil {
		if trigger.retryEpoch != 0 && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			r.deferRetryUntilTrigger(id, trigger.retryEpoch)
		}
		return
	}
	s := r.registry.session(id)
	if s == nil || trigger.retryEpoch != 0 && trigger.retryEpoch != s.Epoch {
		unlock()
		if trigger.retryEpoch != 0 {
			r.Forget(id, trigger.retryEpoch)
		}
		return
	}

	workCtx, cancel := context.WithTimeout(s.Ctx, reconcileWorkTimeout)
	stop := context.AfterFunc(ctx, cancel)
	defer stop()
	defer cancel()
	if ctx.Err() != nil || workCtx.Err() != nil {
		unlock()
		return
	}

	var configOutcome reconcileOutcome
	var scheduled reconcileRetryReason
	if r.configReady(id, s.Epoch, trigger.sweep, time.Now()) {
		configOutcome, err = r.config.reconcileLocked(workCtx, s)
		if err != nil {
			configOutcome = reconcileError
			reason := transientReconcileReason(err)
			if reason != "" && workCtx.Err() == nil && r.scheduleConfigRetry(id, s.Epoch) {
				configOutcome, scheduled = reconcileRetryScheduled, reason
			}
		}
	}
	updateOutcome, err := r.updates.reconcileLocked(workCtx, s)
	if err != nil {
		updateOutcome = reconcileError
	}
	unlock()

	if configOutcome == reconcileDelivered || configOutcome == reconcileSettled {
		r.config.notify(workCtx, s.Device.Owner, id)
	}
	if updateOutcome == reconcileDelivered {
		r.updates.notify(s.Device.Owner, id)
	}
	if scheduled != "" {
		r.reportRetry(scheduled)
	}
	if r.metrics.OnReconcile != nil {
		if configOutcome != "" {
			r.metrics.OnReconcile("config", string(configOutcome))
		}
		r.metrics.OnReconcile("update", string(updateOutcome))
	}
}

func transientReconcileReason(err error) reconcileRetryReason {
	switch {
	case errors.Is(err, ErrExchangeBusy):
		return reconcileBusy
	case errors.Is(err, ErrExchangeUnavailable):
		return reconcileUnavailable
	default:
		return ""
	}
}

func (r *Reconciler) reportRetry(reason reconcileRetryReason) {
	if r.metrics.OnReconcileRetry != nil {
		r.metrics.OnReconcileRetry("config", string(reason))
	}
}
