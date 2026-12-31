//go:build linux && !android

package hub

import (
	"context"
	"slices"
	"sync"
)

const approvalNotificationLimit = 64

type approvalNotification struct {
	owner string
	delta int
}

// approvalNotifications keeps database reads off the job and approval callbacks.
type approvalNotifications struct {
	mu       sync.Mutex
	wake     chan struct{}
	pending  []approvalNotification
	overflow bool
}

func (n *approvalNotifications) enqueue(owner string, delta int) {
	if owner == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.overflow {
		return
	}
	for i := range n.pending {
		if n.pending[i].owner == owner {
			n.pending[i].delta += delta
			return
		}
	}
	if len(n.pending) == approvalNotificationLimit {
		clear(n.pending)
		n.pending = n.pending[:0]
		n.overflow = true
	} else {
		n.pending = append(n.pending, approvalNotification{owner: owner, delta: delta})
	}
	n.signal()
}

func (n *approvalNotifications) signal() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *approvalNotifications) next() (approvalNotification, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.overflow {
		n.overflow = false
		return approvalNotification{}, true
	}
	if len(n.pending) == 0 {
		return approvalNotification{}, false
	}
	event := n.pending[0]
	n.pending = slices.Delete(n.pending, 0, 1)
	if len(n.pending) != 0 {
		n.signal()
	}
	return event, false
}

func (n *approvalNotifications) start(parent context.Context, publish func(context.Context, string, int), resync func()) func(context.Context) error {
	return startWorker(parent, func(ctx context.Context) {
		for {
			select {
			case <-ctx.Done():
				return
			case <-n.wake:
			}
			if ctx.Err() != nil {
				return
			}
			event, overflow := n.next()
			if overflow {
				resync()
			} else if event.owner != "" {
				publish(ctx, event.owner, event.delta)
			}
		}
	})
}
