package agent

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

type agentReceipt struct {
	at           time.Time
	state        agentconfig.StatusState
	connID       uint64
	summary      string
	confirmation *agentUpdateConfirmation
}

type agentUpdateConfirmation struct {
	done  chan struct{}
	err   error // owned by the update worker after done closes
	retry func(context.Context) error
}

// Preserve ACK history and the current receipt while the writer is stalled.
// Only its earliest and latest pending ACK and its latest state can queue.
type agentReceiptQueue struct {
	mu       sync.Mutex
	wake     chan struct{}
	firstAck *agentReceipt
	lastAck  *agentReceipt
	latest   *agentReceipt
}

func (q *agentReceiptQueue) push(receipt *agentReceipt) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if receipt.state == agentconfig.StatusConnected {
		if q.firstAck == nil {
			q.firstAck = receipt
		}
		q.lastAck = receipt
	}
	q.latest = receipt
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *agentReceiptQueue) next() *agentReceipt {
	q.mu.Lock()
	defer q.mu.Unlock()
	receipt := q.firstAck
	if receipt == nil {
		receipt = q.latest
	} else if receipt == q.lastAck {
		q.firstAck, q.lastAck = nil, nil
	} else {
		q.firstAck = q.lastAck
	}
	if receipt == q.latest {
		q.latest = nil
	}
	return receipt
}

const policyReconnectDelay = 5 * time.Minute

func policyCloseReason(err error) string {
	var closeErr websocket.CloseError
	if errors.As(err, &closeErr) && closeErr.Code == websocket.StatusPolicyViolation {
		return closeErr.Reason
	}
	return ""
}

func (a *agentRunner) handleDisconnect(reason string, fallback agentconfig.StatusState) (agentconfig.StatusState, time.Duration) {
	switch reason {
	case proto.CloseDeviceRevoked, proto.CloseUserDisabled:
		a.jobs.cancelAll()
		return agentconfig.StatusAuthRejected, policyReconnectDelay
	case proto.CloseInstanceReplaced:
		a.jobs.cancelAll()
		return agentconfig.StatusDisconnected, policyReconnectDelay
	case proto.CloseReplaced:
		return agentconfig.StatusDisconnected, policyReconnectDelay
	case proto.CloseProtoMismatch:
		return agentconfig.StatusProtoMismatch, policyReconnectDelay
	default:
		return fallback, 0
	}
}

func (a *agentRunner) recordStatus(state agentconfig.StatusState, connID uint64, summary string) *agentUpdateConfirmation {
	receipt := &agentReceipt{at: a.now(), state: state, connID: connID, summary: summary}
	if state == agentconfig.StatusConnected && a.updates.Confirm != nil {
		receipt.confirmation = &agentUpdateConfirmation{done: make(chan struct{})}
	}
	a.receipts.push(receipt)
	return receipt.confirmation
}

func (a *agentRunner) writeReceipts(ctx context.Context) {
	for range a.receipts.wake {
		for receipt := a.receipts.next(); receipt != nil; receipt = a.receipts.next() {
			a.writeReceipt(ctx, receipt)
		}
	}
}

func (a *agentRunner) writeReceipt(ctx context.Context, receipt *agentReceipt) {
	persist := func(ctx context.Context) error {
		return a.updateStatus(ctx, receipt.at, func(status *agentconfig.AgentLocalStatus) error {
			status.State, status.ConnID, status.LastError = receipt.state, receipt.connID, receipt.summary
			return nil
		})
	}
	err := persist(context.WithoutCancel(ctx))
	confirmation := receipt.confirmation
	if confirmation == nil {
		return
	}
	// Retry only the unfinished step, preserving the original ACK timestamp.
	persisted := err == nil
	confirmation.retry = func(ctx context.Context) error {
		if !persisted {
			if err := persist(ctx); err != nil {
				return err
			}
			persisted = true
		}
		confirmCtx, cancel := context.WithTimeout(ctx, proto.HandshakeTimeout)
		err := a.updates.Confirm(confirmCtx)
		cancel()
		if err != nil {
			a.log.WarnContext(ctx, "agent update confirmation failed", "device_id", a.deviceID, "error", cleanAgentError(err, a.token))
		}
		return err
	}
	if persisted {
		err = confirmation.retry(ctx)
	}
	confirmation.err = err
	close(confirmation.done)
}

func (a *agentRunner) updateStatus(ctx context.Context, now time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
	ctx, cancel := context.WithTimeout(ctx, proto.WriteTimeout)
	defer cancel()
	if err := a.updates.UpdateStatus(ctx, now, change); err != nil {
		a.log.WarnContext(ctx, "agent status update failed", "device_id", a.deviceID, "error", cleanAgentError(err, a.token))
		return err
	}
	return nil
}
