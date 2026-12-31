// Package toolpolicy enforces Hub tool policy and holds short-lived approvals.
package toolpolicy

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const (
	maxPending     = 128
	maxArguments   = limits.ToolArgumentsBytes
	maxQueuedBytes = limits.QueuedArgumentBytes
	maxUserPending = 32
	maxUserBytes   = limits.QueuedArgumentBytes / 2
)

// Pending contains the metadata and optional argument preview of a live approval.
type Pending struct {
	ID              string
	OwnerUserID     string
	DeviceID        string
	ToolName        string
	AgentLocalAsk   bool // Bound host restriction in UpdatePolicies snapshots.
	Args            json.RawMessage
	ArgsBytes       int
	ArgsTruncated   bool
	RequestID       string
	GrantID         string
	ClientID        string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	ReasonCode      string
	OnTimeout       string
	Scope           device.ApprovalScope
	CredentialBound bool
}

func (p Pending) metadata() Pending {
	p.Args = nil
	p.ArgsTruncated = p.ArgsBytes > 0
	p.Scope = device.ApprovalScope{}
	p.CredentialBound = false
	return p
}

type entry struct {
	Pending
	ctx       context.Context
	ready     bool
	decision  chan queueDecision
	committed chan error
	removed   chan struct{}
}

type queueDecision struct {
	status string
	at     time.Time // Zero when the call stopped without a queue decision.
}

var errDenied = errors.New("tool call denied")

func cancellationStatus(ctx context.Context) string {
	if ctx.Err() == nil {
		return ""
	}
	if context.Cause(ctx) == errDenied {
		return "denied"
	}
	return "cancelled"
}

type policyUpdate struct {
	scope string
	tools map[string]string
	done  chan struct{}
}

func (u *policyUpdate) affects(deviceID, toolName string) bool {
	_, ok := u.tools[toolName]
	return ok && (u.scope == "*" || u.scope == deviceID)
}

// HumanQueue reserves capacity only for the human phase of each approval.
type HumanQueue struct {
	reviewRedactor *config.Redactor
	mu             sync.Mutex
	policyGate     chan struct{}
	entries        map[string]*entry
	active         map[string]*routedCall
	updating       *policyUpdate
	limit          int
	argumentLimit  int
	byteLimit      int
	userLimit      int
	userByteLimit  int
	bytes          int
	closed         bool
	onEvent        func(ownerUserID string, pending, delta int)
}

// NewHumanQueue accepts an optional callback for changes to a user's pending
// approvals. Callbacks may run concurrently and are invoked outside the lock.
func NewHumanQueue(onEvent func(ownerUserID string, pending, delta int)) *HumanQueue {
	return NewHumanQueueWithRedactor(config.BuiltinReviewRedactor(), onEvent)
}

func NewHumanQueueWithRedactor(redactor *config.Redactor, onEvent func(ownerUserID string, pending, delta int)) *HumanQueue {
	return &HumanQueue{
		reviewRedactor: redactor,
		policyGate:     make(chan struct{}, 1),
		entries:        make(map[string]*entry),
		active:         make(map[string]*routedCall),
		limit:          maxPending,
		argumentLimit:  maxArguments,
		byteLimit:      maxQueuedBytes,
		userLimit:      maxUserPending,
		userByteLimit:  maxUserBytes,
		onEvent:        onEvent,
	}
}

// Keep a single cancellation handle from the first policy read through the
// remote reply, including the interval after a human decision is consumed.
func (q *HumanQueue) track(ctx context.Context, call *routedCall) context.Context {
	ctx, call.cancel = context.WithCancelCause(ctx)
	call.id = rand.Text()
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		call.cancel(errDenied)
		return ctx
	}
	q.active[call.id] = call
	// A write already in progress did not include this call in its snapshot.
	q.waitPolicyLocked(ctx, call)
	return ctx
}

func (q *HumanQueue) finish(call *routedCall) {
	q.mu.Lock()
	delete(q.active, call.id)
	q.mu.Unlock()
	call.cancel(nil)
}

// Wait outside the lock for matching writes, returning with the lock held so
// admission and a subsequent policy write are ordered.
func (q *HumanQueue) waitPolicyLocked(ctx context.Context, call *routedCall) string {
	for ctx.Err() == nil && q.updating != nil && q.updating.affects(call.target.DeviceID, call.request.Name) {
		done := q.updating.done
		q.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
		}
		q.mu.Lock()
	}
	return cancellationStatus(ctx)
}

func (q *HumanQueue) admitReview(ctx context.Context, call *routedCall) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.waitPolicyLocked(ctx, call)
}

func (q *HumanQueue) admitDispatch(ctx context.Context, call *routedCall) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	if status := q.waitPolicyLocked(ctx, call); status != "" {
		return status
	}
	call.dispatched = true
	return ""
}

func (q *HumanQueue) userUsageLocked(userID string) (count, bytes int) {
	for _, e := range q.entries {
		if e.OwnerUserID == userID {
			count++
			bytes += e.ArgsBytes
		}
	}
	return count, bytes
}

// Reserve capacity before starting the clock. Only publish after the start
// time is committed, without holding the queue lock across database I/O.
func (q *HumanQueue) reserve(ctx context.Context, call *routedCall, approval store.Approval) (*entry, string) {
	if len(call.request.Args) > q.argumentLimit {
		return nil, "denied"
	}
	args := call.request.Args
	if name, capability := device.ParseCapabilityTool(call.request.Name); capability {
		manifest, ok := device.FindCapability(call.target.Info.CapabilityManifests, name)
		if !ok || manifest.ContractHash != device.ExtractCapabilityContractHash(args) {
			return nil, device.ApprovalContextChanged
		}
		var err error
		args, err = store.PrepareCapabilityPreview(manifest, args, q.reviewRedactor)
		if err != nil {
			return nil, device.StatusInvalid
		}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if status := q.waitPolicyLocked(ctx, call); status != "" {
		return nil, status
	}
	request := Pending{
		ID: call.id, OwnerUserID: call.identity.OwnerUserID, DeviceID: call.target.DeviceID, ToolName: call.request.Name,
		Args: args, RequestID: call.identity.RequestID, GrantID: call.identity.GrantID,
		ClientID: call.identity.ClientID, Scope: call.target.Info.ApprovalScope(), CredentialBound: call.target.TokenHash != "",
		ReasonCode: approval.ReasonCode, OnTimeout: store.EffectiveOnTimeout(approval.OnTimeout, approval.ReasonCode),
	}
	now := time.Now().UTC()
	q.pruneLocked(now)
	userCount, userBytes := q.userUsageLocked(request.OwnerUserID)
	request.ArgsBytes = len(call.request.Args)
	if len(q.entries) >= q.limit || q.bytes+request.ArgsBytes > q.byteLimit ||
		userCount >= q.userLimit || userBytes+request.ArgsBytes > q.userByteLimit {
		return nil, "busy"
	}
	request.CreatedAt, request.ExpiresAt = now, now.Add(time.Duration(approval.HumanTimeoutSeconds)*time.Second)
	e := &entry{Pending: request, ctx: ctx, decision: make(chan queueDecision, 1), committed: make(chan error, 1), removed: make(chan struct{})}
	q.entries[e.ID] = e
	q.bytes += e.ArgsBytes
	return e, ""
}

func (q *HumanQueue) complete(e *entry, err error) {
	q.mu.Lock()
	q.removeLocked(e)
	q.mu.Unlock()
	e.committed <- err
	if e.ready && q.onEvent != nil {
		q.onEvent(e.OwnerUserID, q.PendingCountForUser(e.OwnerUserID), -1)
	}
}

func (q *HumanQueue) wait(ctx context.Context, call *routedCall, e *entry) queueDecision {
	q.mu.Lock()
	if status := q.waitPolicyLocked(ctx, call); status != "" {
		q.mu.Unlock()
		return queueDecision{status: status}
	}
	if !time.Now().Before(e.ExpiresAt) {
		q.mu.Unlock()
		return queueDecision{status: "unavailable"}
	}
	e.ready = true
	q.mu.Unlock()
	if q.onEvent != nil {
		q.onEvent(e.OwnerUserID, q.PendingCountForUser(e.OwnerUserID), 1)
	}
	timer := time.NewTimer(time.Until(e.ExpiresAt))
	defer timer.Stop()
	var decision queueDecision
	select {
	case decision = <-e.decision:
	case <-ctx.Done():
		return queueDecision{status: cancellationStatus(ctx)}
	case <-timer.C:
		q.mu.Lock()
		if q.entries[e.ID] == e {
			q.finishLocked(e, "approval_timeout", time.Now().UTC())
		}
		q.mu.Unlock()
		decision = <-e.decision
	}
	if cancelled := cancellationStatus(ctx); cancelled != "" {
		return queueDecision{status: cancelled}
	}
	return decision
}

// UpdatePolicies serializes policy writes while allowing unrelated queue work.
// The callback sees matching requests without arguments and returns the IDs
// whose effective policy changed. A failed write leaves approvals untouched.
// The callback must not call HumanQueue methods.
func (q *HumanQueue) UpdatePolicies(ctx context.Context, scope string, changes map[string]string, update func(pending []Pending) ([]string, error)) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case q.policyGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-q.policyGate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	u := &policyUpdate{scope: scope, tools: changes, done: make(chan struct{})}
	q.mu.Lock()
	pending := make([]Pending, 0, len(q.active))
	for id, call := range q.active {
		if u.affects(call.target.DeviceID, call.request.Name) {
			pending = append(pending, Pending{ID: id, OwnerUserID: call.identity.OwnerUserID,
				DeviceID: call.target.DeviceID, ToolName: call.request.Name, AgentLocalAsk: call.agentLocalAsk})
		}
	}
	q.updating = u
	q.mu.Unlock()

	var changed []string
	completed := false
	defer func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		if !completed {
			for _, call := range q.active {
				if u.affects(call.target.DeviceID, call.request.Name) {
					call.cancel(errDenied)
				}
			}
		} else if err == nil {
			for _, id := range changed {
				if call := q.active[id]; call != nil {
					call.cancel(errDenied)
				}
			}
		}
		q.updating = nil
		close(u.done)
	}()
	changed, err = update(pending)
	completed = true
	return err
}

func (q *HumanQueue) removeLocked(e *entry) {
	if q.entries[e.ID] == e {
		delete(q.entries, e.ID)
		q.bytes -= e.ArgsBytes
		close(e.removed)
	}
}

func (q *HumanQueue) finishLocked(e *entry, status string, now time.Time) {
	q.removeLocked(e)
	e.decision <- queueDecision{status: status, at: now}
}

func (q *HumanQueue) pruneLocked(now time.Time) {
	for _, e := range q.entries {
		if !e.ready {
			continue
		}
		if e.ctx.Err() != nil {
			q.finishLocked(e, "cancelled", now)
		} else if !now.Before(e.ExpiresAt) {
			q.finishLocked(e, "approval_timeout", now)
		}
	}
}

// PendingCount counts all live calls without copying their arguments.
func (q *HumanQueue) PendingCount() int {
	return q.pendingCount("")
}

func (q *HumanQueue) pendingCount(userID string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pruneLocked(time.Now().UTC())
	count := 0
	for _, e := range q.entries {
		if e.ready && (userID == "" || e.OwnerUserID == userID) {
			count++
		}
	}
	return count
}

// PendingCountForUser counts only the user's live approvals.
func (q *HumanQueue) PendingCountForUser(userID string) int {
	if userID == "" {
		return 0
	}
	return q.pendingCount(userID)
}

// PendingPreviewForUser returns only the user's oldest-first snapshots.
func (q *HumanQueue) PendingPreviewForUser(userID string, maxArgsBytes int) []Pending {
	if userID == "" {
		return []Pending{}
	}
	return q.pendingPreview(userID, maxArgsBytes)
}

// PendingAudit returns metadata only for trusted audit views.
func (q *HumanQueue) PendingAudit() []Pending {
	return q.pendingPreview("", 0)
}

func (q *HumanQueue) pendingPreview(userID string, maxArgsBytes int) []Pending {
	q.mu.Lock()
	q.pruneLocked(time.Now().UTC())
	requests := make([]Pending, 0, len(q.entries))
	for _, e := range q.entries {
		if !e.ready {
			continue
		}
		if userID == "" {
			requests = append(requests, e.metadata())
		} else if e.OwnerUserID == userID {
			requests = append(requests, e.Pending)
		}
	}
	q.mu.Unlock()

	// Entry arguments are immutable after insertion, so previews can be built
	// after releasing the queue lock.
	if userID != "" {
		for i := range requests {
			item := &requests[i]
			item.Args, item.ArgsTruncated = store.ApprovalPreview(item.ToolName, item.Args, maxArgsBytes)
		}
	}
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].CreatedAt.Equal(requests[j].CreatedAt) {
			return requests[i].ID < requests[j].ID
		}
		return requests[i].CreatedAt.Before(requests[j].CreatedAt)
	})
	return requests
}

// ResolvePendingForUser reports whether the owner's decision was committed.
func (q *HumanQueue) ResolvePendingForUser(ctx context.Context, userID, id string, approve bool) (Pending, bool) {
	pending, consumed, err := q.resolvePendingForUser(ctx, userID, id, approve, nil)
	return pending, consumed && err == nil
}

// The queue consumes one decision under the lock. An HTTP success also requires
// the router's durable acknowledgement, which may fail after consumption.
func (q *HumanQueue) resolvePendingForUser(ctx context.Context, userID, id string, approve bool, verify func() error) (Pending, bool, error) {
	if userID == "" {
		return Pending{}, false, nil
	}
	verified := verify == nil
	for {
		q.mu.Lock()
		e := q.entries[id]
		if e == nil || !e.ready || ctx.Err() != nil || e.OwnerUserID != userID {
			q.mu.Unlock()
			return Pending{}, false, nil
		}
		now := time.Now().UTC()
		if e.ctx.Err() != nil {
			q.finishLocked(e, "cancelled", now)
			q.mu.Unlock()
			return Pending{}, false, nil
		}
		if !now.Before(e.ExpiresAt) {
			q.finishLocked(e, "approval_timeout", now)
			q.mu.Unlock()
			return Pending{}, false, nil
		}
		if u := q.updating; approve && u != nil && u.affects(e.DeviceID, e.ToolName) {
			q.mu.Unlock()
			select {
			case <-u.done:
			case <-e.removed:
			case <-e.ctx.Done():
			case <-ctx.Done():
				return Pending{}, false, ctx.Err()
			}
			verified = verify == nil
			continue
		}
		if !verified {
			// Check after waiting for policy changes, outside the queue lock.
			q.mu.Unlock()
			if err := verify(); err != nil {
				return Pending{}, false, err
			}
			verified = true
			continue
		}
		status := "denied"
		if approve {
			status = "approved"
		}
		q.finishLocked(e, status, now)
		q.mu.Unlock()
		select {
		case err := <-e.committed:
			return e.metadata(), true, err
		case <-ctx.Done():
			return Pending{}, false, ctx.Err()
		}
	}
}

func (q *HumanQueue) cancelMatching(match func(*routedCall) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, call := range q.active {
		if match(call) {
			call.cancel(errDenied)
		}
	}
}

// CancelRevoked denies only credentials affected by a committed bulk revocation.
func (q *HumanQueue) CancelRevoked(impact store.TokenRevocation) {
	q.cancelMatching(func(call *routedCall) bool {
		auth := call.identity
		return impact.Includes(auth.OwnerUserID, auth.TokenEpoch, auth.UserEpoch)
	})
}

func (q *HumanQueue) CancelUser(userID string) {
	if userID != "" {
		q.cancelMatching(func(call *routedCall) bool { return call.identity.OwnerUserID == userID })
	}
}

func (q *HumanQueue) CancelGrant(grantID string) {
	q.cancelMatching(func(call *routedCall) bool { return call.identity.GrantID == grantID })
}

// CancelGrantDevices denies calls from grantID whose device is no longer in scope.
func (q *HumanQueue) CancelGrantDevices(grantID string, keep func(deviceID string) bool) {
	if grantID == "" {
		return
	}
	q.cancelMatching(func(call *routedCall) bool {
		return call.identity.GrantID == grantID && !keep(call.target.DeviceID)
	})
}

func (q *HumanQueue) CancelDevice(deviceID string) {
	q.cancelMatching(func(call *routedCall) bool { return call.target.DeviceID == deviceID })
}

func (q *HumanQueue) CancelAll() {
	q.cancelMatching(func(*routedCall) bool { return true })
}

// Drain stops new calls and releases waiting approvals. Dispatched calls
// retain their normal cancellation hooks until they finish.
func (q *HumanQueue) Drain() { q.stop(false) }

func (q *HumanQueue) Close() { q.stop(true) }

func (q *HumanQueue) stop(includeDispatched bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.closed = true
	for _, call := range q.active {
		if includeDispatched || !call.dispatched {
			call.cancel(errDenied)
		}
	}
}
