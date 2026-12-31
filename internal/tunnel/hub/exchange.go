package hub

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

var (
	ErrExchangeUnavailable = errors.New("exchange unavailable")
	ErrExchangeUnconfirmed = errors.New("exchange unconfirmed")
	ErrExchangeBusy        = errors.New("exchange busy")
)

// Exchange correlates one outstanding request and ACK on a session.
type Exchange[T any] struct {
	mu     sync.Mutex
	cur    *ExchangeCall[T]
	fenced bool
}

type ExchangeCall[T any] struct {
	exchange *Exchange[T]
	session  *Session
	id       string
	done     chan struct{}

	// Protected by exchange.mu until done closes.
	started    bool
	confirming bool
	deadline   time.Time
	value      T
	err        error
}

// Begin enqueues a request under the device gate. The writer honors ctx until
// it starts the write. Wait must run outside the gate.
func (x *Exchange[T]) Begin(ctx context.Context, s *Session, kind proto.Kind, payload any) (*ExchangeCall[T], error) {
	if ctx.Err() != nil || s.Ctx.Err() != nil {
		return nil, ErrExchangeUnavailable
	}
	call := &ExchangeCall[T]{exchange: x, session: s, id: rand.Text(), done: make(chan struct{})}
	frame, err := proto.Encode(kind, call.id, payload)
	if err != nil {
		return nil, err
	}

	queueErr := ErrExchangeUnavailable
	if s.route.TryQueue(func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.fenced || ctx.Err() != nil {
			return false
		}
		if x.cur != nil {
			queueErr = ErrExchangeBusy
			return false
		}
		select {
		case <-s.Ctx.Done():
			return false
		case s.Outgoing <- proto.Outbound{
			Frame: frame, Valid: func() bool { return call.start(ctx) }, AfterWrite: call.written,
		}:
			x.cur = call
			return true
		default:
			return false
		}
	}) {
		return call, nil
	}
	return nil, queueErr
}

func (c *ExchangeCall[T]) start(ctx context.Context) bool {
	x := c.exchange
	if c.session.route.TryQueue(func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		if x.cur != c || ctx.Err() != nil || c.session.Ctx.Err() != nil {
			return false
		}
		c.started = true
		return true
	}) {
		return true
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	if x.cur == c {
		x.finish(c, ErrExchangeUnavailable)
	}
	return false
}

func (c *ExchangeCall[T]) written(err error) {
	if err != nil {
		return
	}
	x := c.exchange
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.cur == c {
		c.deadline = time.Now().Add(max(proto.ConfigApplyTimeout, proto.AgentRuntimeTimeout) + proto.ControlReplyGrace)
	}
}

// Wait abandons a queued request on cancellation. A request whose write has
// started stays correlated until confirmation or until its grace period ends.
func (c *ExchangeCall[T]) Wait(ctx context.Context) (T, error) {
	select {
	case <-c.done:
		return c.value, c.err
	case <-ctx.Done():
	case <-c.session.Ctx.Done():
	}

	x := c.exchange
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.cur != c {
		return c.value, c.err
	}
	if !c.started {
		x.finish(c, ErrExchangeUnavailable)
		return c.value, c.err
	}
	return c.value, ErrExchangeUnconfirmed
}

// unsent lets background reconciliation clear a delivery attempt that the
// writer skipped, even when there was no synchronous waiter.
func (c *ExchangeCall[T]) unsent() bool {
	select {
	case <-c.done:
		return errors.Is(c.err, ErrExchangeUnavailable)
	default:
		return false
	}
}

func (x *Exchange[T]) Pending() bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.cur != nil
}

// Complete reserves the matching ACK, performs persistence without the
// exchange mutex, then releases the waiter.
func (x *Exchange[T]) Complete(id string, value T, persist func() error) bool {
	x.mu.Lock()
	call := x.cur
	if call == nil || call.id != id || !call.started || call.confirming || call.session.Ctx.Err() != nil {
		x.mu.Unlock()
		return false
	}
	if call.expired(time.Now()) {
		x.fence(call)
		x.mu.Unlock()
		return false
	}
	call.confirming = true
	x.mu.Unlock()

	var err error
	if persist != nil {
		err = persist()
	}

	x.mu.Lock()
	defer x.mu.Unlock()
	if err != nil || call.session.Ctx.Err() != nil {
		x.fence(call)
		return false
	}
	call.value = value
	x.finish(call, nil)
	return true
}

// Expired fences the exchange before the heartbeat closes its session.
func (x *Exchange[T]) Expired(now time.Time) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	call := x.cur
	if call == nil || call.confirming || !call.expired(now) {
		return false
	}
	x.fence(call)
	return true
}

func (c *ExchangeCall[T]) expired(now time.Time) bool {
	if c.deadline.IsZero() || now.Before(c.deadline) {
		return false
	}
	// A progressing result can hold the peer's writer ahead of the ACK.
	// Leave time for the next control frames after that progress, with an
	// absolute cap even if unrelated large messages keep arriving.
	return !now.Before(c.deadline.Add(proto.MaxResultWriteTime()+proto.ControlReplyGrace)) ||
		!c.session.LargeReadDelaysControlReply(now, c.deadline)
}

func (x *Exchange[T]) fence(call *ExchangeCall[T]) {
	x.fenced = true
	x.finish(call, ErrExchangeUnconfirmed)
}

func (x *Exchange[T]) finish(call *ExchangeCall[T], err error) {
	x.cur = nil
	call.err = err
	close(call.done)
}
