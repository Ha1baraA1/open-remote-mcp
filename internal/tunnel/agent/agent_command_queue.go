package agent

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type agentCommand[T any] struct {
	id      string
	payload T
}

type agentCommandQueue[T any] struct {
	ctx      context.Context
	pending  *atomic.Int32
	messages chan agentCommand[T]
	mu       sync.Mutex
	stopped  bool
}

func newAgentCommandQueue[T any](ctx context.Context, pending *atomic.Int32) *agentCommandQueue[T] {
	return &agentCommandQueue[T]{ctx: ctx, pending: pending, messages: make(chan agentCommand[T], 1)}
}

func (q *agentCommandQueue[T]) enqueue(id string, payload T) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped || q.ctx.Err() != nil {
		return false
	}
	q.pending.Add(1)
	select {
	case q.messages <- agentCommand[T]{id, payload}:
		return true
	default:
		q.pending.Add(-1)
		return false
	}
}

func (q *agentCommandQueue[T]) run(apply func(string, T) bool, wake <-chan struct{}, report func() bool) {
	defer q.stop()
	for {
		select {
		case <-q.ctx.Done():
			return
		case <-wake:
			if q.ctx.Err() != nil || !report() {
				return
			}
		case command := <-q.messages:
			ok := q.ctx.Err() == nil && apply(command.id, command.payload)
			q.pending.Add(-1)
			if !ok {
				return
			}
		}
	}
}

// stop prevents later enqueues before releasing the pending queued commands.
func (q *agentCommandQueue[T]) stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = true
	// The queue holds at most one outstanding command.
	select {
	case <-q.messages:
		q.pending.Add(-1)
	default:
	}
}

func (c *agentConnection) sendCommandAck(kind proto.Kind, id string, payload any) bool {
	if c.Ctx.Err() != nil {
		return false
	}
	frame, err := proto.Encode(kind, id, payload)
	if err != nil {
		// The change may already have taken effect. Reconnect so the Hub
		// can reconcile the actual state from registration.
		c.CancelWithReason(proto.CloseProtocolError, err)
		return false
	}
	return c.Send(c.Ctx, frame)
}
