// Package eventstream delivers Console events to bounded, user-scoped subscriptions.
package eventstream

import (
	"context"
	"errors"
	"slices"
	"sync"
)

const (
	streamsPerUser = 8
	queueSize      = 32
)

// Hooks run outside the broker lock and may run concurrently.
type Hooks struct {
	OnStreamsDelta func(int)
	OnDropped      func() // Called once for each event discarded during overflow.
}

// Broker fans out lightweight events to bounded, user-scoped streams.
// Its zero value can be used without metrics hooks.
type Broker struct {
	mu     sync.Mutex
	byUser map[string][]*Subscription
	hooks  Hooks
	closed bool
}

var (
	errBrokerClosed = errors.New("event broker closed")
	ErrStreamLimit  = errors.New("event stream limit reached")
)

// Subscription delivers events for a single authenticated Console stream.
type Subscription struct {
	broker       *Broker
	userID       string
	sessionHash  string
	sessionEpoch int64
	ctx          context.Context
	cancel       context.CancelFunc
	wakeup       chan struct{}
	pending      []Frame
	overflow     bool
	revoked      bool
}

// NewBroker attaches optional monitoring hooks to a new broker.
func NewBroker(hooks Hooks) *Broker {
	return &Broker{hooks: hooks}
}

// AtStreamLimit reports whether userID currently holds the maximum number of live streams.
func (b *Broker) AtStreamLimit(userID string) bool {
	if userID == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.closed && len(b.byUser[userID]) >= streamsPerUser
}

// Subscribe registers a stream. The caller must close it when the request ends.
func (b *Broker) Subscribe(ctx context.Context, userID, sessionHash string, sessionEpoch int64) (*Subscription, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, errBrokerClosed
	}
	streams := b.byUser[userID]
	if len(streams) >= streamsPerUser {
		b.mu.Unlock()
		return nil, ErrStreamLimit
	}
	if b.byUser == nil {
		b.byUser = make(map[string][]*Subscription)
	}
	streamCtx, cancel := context.WithCancel(ctx)
	sub := &Subscription{
		broker: b, userID: userID, sessionHash: sessionHash, sessionEpoch: sessionEpoch,
		ctx: streamCtx, cancel: cancel, wakeup: make(chan struct{}, 1),
		pending: make([]Frame, 0, queueSize),
	}
	b.byUser[userID] = append(streams, sub)
	b.mu.Unlock()
	if b.hooks.OnStreamsDelta != nil {
		b.hooks.OnStreamsDelta(1)
	}
	return sub, nil
}

// Context is canceled when the request ends, the subscription closes or the broker shuts down.
func (sub *Subscription) Context() context.Context { return sub.ctx }

// Notify signals that Next can be called without waiting for a new event.
func (sub *Subscription) Notify() <-chan struct{} { return sub.wakeup }

// Close unregisters this stream and cancels pending writes.
func (sub *Subscription) Close() {
	b := sub.broker
	sub.cancel()
	b.mu.Lock()
	streams := b.byUser[sub.userID]
	i := slices.Index(streams, sub)
	if i >= 0 {
		streams = slices.Delete(streams, i, i+1)
		if len(streams) == 0 {
			delete(b.byUser, sub.userID)
		} else {
			b.byUser[sub.userID] = streams
		}
	}
	b.mu.Unlock()
	if i >= 0 && b.hooks.OnStreamsDelta != nil {
		b.hooks.OnStreamsDelta(-1)
	}
}

// Close cancels all streams so the HTTP server can drain ordinary requests.
func (b *Broker) Close() {
	b.mu.Lock()
	b.closed = true
	removed := 0
	for _, streams := range b.byUser {
		for _, sub := range streams {
			sub.cancel()
			removed++
		}
	}
	b.byUser = nil
	b.mu.Unlock()
	if removed > 0 && b.hooks.OnStreamsDelta != nil {
		b.hooks.OnStreamsDelta(-removed)
	}
}

func (b *Broker) broadcast(ev Frame) {
	b.mu.Lock()
	dropped := 0
	for _, streams := range b.byUser {
		dropped += enqueueEvents(streams, "", ev)
	}
	b.mu.Unlock()
	b.reportDrops(dropped)
}

func (b *Broker) publishUser(userID, sessionHash string, ev Frame) {
	if userID == "" {
		return
	}
	b.mu.Lock()
	dropped := enqueueEvents(b.byUser[userID], sessionHash, ev)
	b.mu.Unlock()
	b.reportDrops(dropped)
}

func enqueueEvents(streams []*Subscription, sessionHash string, ev Frame) int {
	dropped := 0
	for _, sub := range streams {
		if sessionHash == "" || sub.sessionHash == sessionHash {
			dropped += sub.enqueue(ev)
		}
	}
	return dropped
}

func (b *Broker) reportDrops(dropped int) {
	if b.hooks.OnDropped != nil {
		for range dropped {
			b.hooks.OnDropped()
		}
	}
}

// enqueue holds the broker lock. A revocation supersedes the pending queue so
// it survives overflow and the stream can terminate as soon as it is writable.
func (sub *Subscription) enqueue(ev Frame) int {
	if sub.revoked {
		return 0
	}
	dropped := 0
	switch {
	case ev.Terminal:
		sub.revoked = true
		sub.overflow = false
		clear(sub.pending)
		sub.pending = append(sub.pending[:0], ev)
	case sub.overflow:
		return 1
	case len(sub.pending) == queueSize:
		dropped = len(sub.pending) + 1
		clear(sub.pending)
		sub.pending = sub.pending[:0]
		sub.overflow = true
	default:
		sub.pending = append(sub.pending, ev)
	}
	sub.signal()
	return dropped
}

func (sub *Subscription) signal() {
	select {
	case sub.wakeup <- struct{}{}:
	default:
	}
}

// Next removes one pending frame and signals again if more remain.
func (sub *Subscription) Next() (Frame, bool) {
	b := sub.broker
	b.mu.Lock()
	defer b.mu.Unlock()
	if sub.ctx.Err() != nil {
		return Frame{}, false
	}
	if sub.overflow {
		sub.overflow = false
		return resyncEvent, true
	}
	if len(sub.pending) == 0 {
		return Frame{}, false
	}
	event := sub.pending[0]
	sub.pending = slices.Delete(sub.pending, 0, 1)
	if len(sub.pending) != 0 {
		sub.signal()
	}
	return event, true
}
