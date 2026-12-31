package proto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

type closeCause struct {
	reason string
	err    error
}

// A single writer preserves call/cancel ordering. Controls may pass queued
// data messages, but cannot interrupt a WebSocket message already on the wire.
type Channel struct {
	Conn               *websocket.Conn
	Ctx                context.Context
	Cancel             context.CancelFunc
	Outgoing           chan Outbound
	Control            chan Outbound
	Progress           chan Outbound
	lastRead           atomic.Int64
	largeReadMu        sync.Mutex
	largeReadSince     time.Time
	largeReadLast      time.Time
	heartbeatMu        sync.Mutex
	heartbeatActivity  int64
	heartbeatDelay     time.Duration
	heartbeatWaitSince int64
	writeStarted       int64
	writing            bool
	reasonMu           sync.Mutex
	reason             closeCause
	once               sync.Once
	closing            chan struct{}
	closed             chan struct{}
	wg                 sync.WaitGroup
}

type Outbound struct {
	// Frames remain immutable until the writer consumes them.
	Frame       []byte
	FrameSource func() []byte
	Done        chan<- error
	Call        *OutboundCall
	Valid       func() bool
	AfterWrite  func(error)
}

// A queued call may be skipped, but once started it must precede its
// cancellation on the wire, even when controls take precedence over data.
type OutboundCall struct {
	mu          sync.Mutex
	frame       []byte
	cancelFrame []byte
	sent        bool
	canceled    bool
	skipped     bool
	onSkipped   func()
}

func NewChannel(ctx context.Context, conn *websocket.Conn) *Channel {
	ctx, cancel := context.WithCancel(ctx)
	c := &Channel{
		Conn: conn, Ctx: ctx, Cancel: cancel,
		Outgoing: make(chan Outbound, MaxCalls*4), Control: make(chan Outbound, MaxCalls*4),
		Progress: make(chan Outbound, 32),
		closing:  make(chan struct{}),
		closed:   make(chan struct{}),
	}
	c.lastRead.Store(time.Now().UnixNano())
	return c
}

func (c *Channel) StartLoops(heartbeat func()) {
	c.Go(c.writeLoop)
	c.Go(heartbeat)
}

// Go starts a connection-scoped task that Wait joins before shutdown.
func (c *Channel) Go(f func()) {
	c.wg.Go(f)
}

func (c *Channel) Wait() {
	c.wg.Wait()
}

func (c *Channel) setCloseReason(reason string, err error) {
	c.reasonMu.Lock()
	if c.reason.reason == "" {
		c.reason = closeCause{reason: reason, err: err}
	}
	c.reasonMu.Unlock()
}

func (c *Channel) closeReason() (string, error) {
	c.reasonMu.Lock()
	defer c.reasonMu.Unlock()
	return c.reason.reason, c.reason.err
}

// CancelWithReason starts closing the channel without waiting on the peer.
func (c *Channel) CancelWithReason(reason string, err error) {
	if c.beginClose(reason, err) {
		go c.closeWithFrame(reason)
	}
}

// CloseWithReason sends a close frame before ending the channel.
func (c *Channel) CloseWithReason(reason string, err error) {
	if c.beginClose(reason, err) {
		c.closeWithFrame(reason)
	} else {
		<-c.closed
	}
}

// Close ends the channel immediately if no close handshake is underway.
func (c *Channel) Close() {
	if c.beginClose("", nil) {
		defer c.finishClose()
		c.Cancel()
		if c.Conn != nil {
			_ = c.Conn.CloseNow()
		}
	} else {
		<-c.closed
	}
}

func (c *Channel) beginClose(reason string, err error) bool {
	started := false
	c.once.Do(func() {
		if reason != "" {
			c.setCloseReason(reason, err)
		}
		close(c.closing)
		started = true
	})
	return started
}

func (c *Channel) finishClose() {
	c.Cancel()
	close(c.closed)
}

const closeFrameTimeout = 2 * time.Second

func (c *Channel) closeWithFrame(reason string) {
	defer c.finishClose()
	if c.Conn == nil {
		return
	}
	code, known := closeStatusForReason(reason)
	if !known {
		reason = ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), closeFrameTimeout)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- c.Conn.Close(code, reason) }()

	select {
	case err := <-done:
		if err == nil {
			return
		}
	case <-ctx.Done():
		// CloseNow joins an ongoing websocket.Close rather than interrupting
		// it. End any active I/O and use an expired CloseRead to end the
		// underlying connection even when the close frame itself is blocked.
		c.Cancel()
		c.Conn.CloseRead(ctx)
	}
	_ = c.Conn.CloseNow()
}

// Tunnel close/disconnect reasons shared by Hub, Agent and metrics.
const (
	CloseReplaced                = "replaced"
	CloseInstanceReplaced        = "instance_replaced"
	CloseDeviceRevoked           = "device_revoked"
	CloseUserDisabled            = "user_disabled"
	CloseProtoMismatch           = "proto_mismatch"
	CloseProtocolError           = "protocol_error"
	CloseHeartbeatTimeout        = "heartbeat_timeout"
	CloseQueueFull               = "queue_full"
	CloseEventQueueFull          = "event_queue_full"
	CloseAgentSyncTimeout        = "agent_sync_timeout"
	CloseUpdateTimeout           = "update_timeout"
	CloseManagerClosed           = "manager_closed"
	CloseRegistrationUnavailable = "registration_unavailable"
)

func closeStatusForReason(reason string) (websocket.StatusCode, bool) {
	switch reason {
	case CloseReplaced, CloseInstanceReplaced, CloseDeviceRevoked, CloseUserDisabled, CloseProtoMismatch:
		return websocket.StatusPolicyViolation, true
	case CloseProtocolError, CloseHeartbeatTimeout, CloseQueueFull, CloseEventQueueFull,
		CloseAgentSyncTimeout, CloseUpdateTimeout, CloseManagerClosed, CloseRegistrationUnavailable:
		return websocket.StatusGoingAway, true
	default:
		return websocket.StatusGoingAway, false
	}
}

func ClassifyReadDisconnect(c *Channel, parentCtx context.Context, parentReason string, err error) (string, error) {
	// Writing a final job result can race a policy close from the Hub. Keep
	// the peer's revocation signal even if the local writer failed first.
	if reason, causeErr := c.closeReason(); reason != "" &&
		!(reason == "write_error" && websocket.CloseStatus(err) == websocket.StatusPolicyViolation) {
		return reason, causeErr
	}
	if parentCtx != nil && parentCtx.Err() != nil {
		return parentReason, parentCtx.Err()
	}
	switch {
	case errors.Is(err, ErrInvalidEnvelope), errors.Is(err, ErrUnknownKind),
		errors.Is(err, ErrWrongDirection), errors.Is(err, ErrFrameTooLarge), errors.Is(err, ErrInvalidPayload):
		return CloseProtocolError, err
	}
	var closeErr websocket.CloseError
	if errors.As(err, &closeErr) {
		code, known := closeStatusForReason(closeErr.Reason)
		if known && (closeErr.Code == code || code == websocket.StatusGoingAway && closeErr.Code == websocket.StatusPolicyViolation) {
			return closeErr.Reason, err
		}
		if closeErr.Reason != "" {
			err = websocket.CloseError{Code: closeErr.Code}
		}
		if closeErr.Code == websocket.StatusNormalClosure || closeErr.Code == websocket.StatusGoingAway {
			return "normal_close", err
		}
	}
	return "read_error", err
}

func (c *Channel) stopping() bool {
	select {
	case <-c.Ctx.Done():
		return true
	case <-c.closing:
		return true
	default:
		return false
	}
}

func (c *Channel) writeLoop() {
	defer c.Close()
	var pendingData, pendingProgress Outbound
	haveData, haveProgress := false, false
	for !c.stopping() {
		var item Outbound
		// Recheck higher-priority queues after waking for data or progress.
		select {
		case item = <-c.Control:
		default:
			if haveData {
				item, pendingData, haveData = pendingData, Outbound{}, false
				break
			}
			select {
			case pendingData = <-c.Outgoing:
				haveData = true
				continue
			default:
			}
			if haveProgress {
				item, pendingProgress, haveProgress = pendingProgress, Outbound{}, false
				break
			}
			select {
			case <-c.Ctx.Done():
				return
			case <-c.closing:
				return
			case item = <-c.Control:
			case pendingData = <-c.Outgoing:
				haveData = true
				continue
			case pendingProgress = <-c.Progress:
				haveProgress = true
				continue
			}
		}
		if c.stopping() {
			return
		}
		if item.Valid != nil && !item.Valid() {
			continue
		}
		if item.FrameSource != nil {
			item.Frame = item.FrameSource()
			if len(item.Frame) == 0 {
				continue
			}
		}
		if item.Call != nil {
			item.Call.mu.Lock()
			skip := item.Call.canceled
			item.Frame = item.Call.frame
			item.Call.frame = nil
			afterSkip := item.Call.onSkipped
			item.Call.onSkipped = nil
			item.Call.mu.Unlock()
			if skip {
				if afterSkip != nil {
					afterSkip()
				}
				continue
			}
		}
		if err := c.write(item); err != nil {
			c.setCloseReason("write_error", err)
			return
		}
	}
}

// Bound total transfer time with a base allowance plus 128 KiB/s of payload.
func writeTimeoutForSize(size int) time.Duration {
	return WriteTimeout + time.Duration(min(size, MaxAgentMessage))*time.Second/writeBytesPerSec
}

// MaxResultWriteTime is the largest Agent result's absolute write budget.
func MaxResultWriteTime() time.Duration {
	return writeTimeoutForSize(MaxResultMessage)
}

func (c *Channel) write(item Outbound) error {
	err := c.writeFrame(item.Frame)
	if item.Done != nil {
		item.Done <- err
	}
	if item.AfterWrite != nil {
		item.AfterWrite(err)
	}
	if err != nil || item.Call == nil {
		return err
	}
	item.Call.mu.Lock()
	item.Call.sent = true
	cancelFrame := item.Call.cancelFrame
	item.Call.cancelFrame = nil
	item.Call.mu.Unlock()
	if cancelFrame != nil {
		return c.writeFrame(cancelFrame)
	}
	return nil
}

func (c *Channel) writeFrame(frame []byte) error {
	timeout := writeTimeoutForSize(len(frame))
	return c.writeFrameWithLimits(frame, timeout, writeStallTimeout)
}

func (c *Channel) writeFrameWithLimits(frame []byte, timeout, stallTimeout time.Duration) error {
	longWrite := writeTimeoutForSize(len(frame)) >= HeartbeatInterval
	c.beginWrite()
	ctx, cancel := context.WithTimeout(c.Ctx, timeout)
	var err error
	if !longWrite {
		err = c.Conn.Write(ctx, websocket.MessageText, frame)
		if ctxErr := ctx.Err(); err != nil && ctxErr != nil && errors.Is(err, net.ErrClosed) {
			err = ctxErr
		}
	} else {
		// A message remains contiguous on the wire. Fragmenting it lets us
		// bound a stalled socket separately from the total transfer time.
		stall := time.AfterFunc(stallTimeout, cancel)
		var writer io.WriteCloser
		writer, err = c.Conn.Writer(ctx, websocket.MessageText)
		if err == nil {
			err = writeFrameChunks(writer, frame, func() { stall.Reset(stallTimeout) })
			ctxErr := ctx.Err()
			if err != nil {
				cancel()
			}
			if closeErr := writer.Close(); err == nil {
				err = closeErr
				if ctxErr == nil {
					ctxErr = ctx.Err()
				}
			}
			// When timeout or stall cancels ctx while a chunk write is in flight,
			// websocket's context watcher closes net.Conn concurrently and Write
			// can surface net.ErrClosed ahead of ctx.Err().
			if err != nil && ctxErr != nil && errors.Is(err, net.ErrClosed) {
				err = ctxErr
			}
		}
		stall.Stop()
	}
	cancel()
	c.endWrite()
	return err
}

func writeFrameChunks(writer io.Writer, frame []byte, progress func()) error {
	for len(frame) > 0 {
		chunk := min(len(frame), writeChunkBytes)
		n, err := writer.Write(frame[:chunk])
		if err != nil {
			return err
		}
		if n != chunk {
			return io.ErrShortWrite
		}
		frame = frame[chunk:]
		progress()
	}
	return nil
}

func (c *Channel) beginWrite() {
	c.heartbeatMu.Lock()
	c.writing = true
	c.writeStarted = time.Now().UnixNano()
	c.heartbeatMu.Unlock()
}

func (c *Channel) endWrite() {
	c.heartbeatMu.Lock()
	c.observeHeartbeatActivity(0)
	if c.heartbeatWaitSince != 0 {
		c.heartbeatDelay += time.Duration(max(time.Now().UnixNano()-c.heartbeatWaitSince, 0))
		c.heartbeatWaitSince = 0
	}
	c.writing = false
	c.writeStarted = 0
	c.heartbeatMu.Unlock()
}

// observeHeartbeatActivity runs with heartbeatMu held. A new incoming frame or
// heartbeat starts a new timeout window, including while a write is blocked.
func (c *Channel) observeHeartbeatActivity(lastHeartbeat int64) {
	lastRead := c.lastRead.Load()
	if lastRead <= c.heartbeatActivity {
		// A ping or pong is recorded just after Read has already recorded its
		// bytes. Do not treat that timestamp as a second incoming frame: doing
		// so would discard time the write blocked after the same heartbeat.
		return
	}
	last := max(lastHeartbeat, lastRead)
	c.heartbeatActivity = last
	c.heartbeatDelay = 0
	if c.heartbeatWaitSince != 0 {
		c.heartbeatWaitSince = max(c.heartbeatWaitSince, last)
	}
}

type progressReader struct {
	r    io.Reader
	c    *Channel
	read int
}

func (r *progressReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		now := time.Now()
		r.c.lastRead.Store(now.UnixNano())
		r.read += n
		if r.read > maxHeartbeatFrame {
			r.c.recordLargeRead(now)
		}
	}
	return n, err
}

var readBuffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func releaseReadBuffer(pool interface{ Put(any) }, buffer *bytes.Buffer) {
	if buffer.Cap() <= maxPooledReadBuffer {
		buffer.Reset()
		pool.Put(buffer)
	}
}

func (c *Channel) Read() (Envelope, int, error) {
	if c.stopping() {
		return Envelope{}, 0, net.ErrClosed
	}
	// Read progress avoids mistaking a slow large frame for a missed heartbeat;
	// the absolute bound prevents a peer keeping a frame open indefinitely.
	ctx, cancel := context.WithTimeout(c.Ctx, writeTimeoutForSize(MaxAgentMessage)+heartbeatTimeout)
	defer cancel()
	return c.readWithContext(ctx)
}

func (c *Channel) readWithContext(ctx context.Context) (Envelope, int, error) {
	messageType, reader, err := c.Conn.Reader(ctx)
	if err != nil {
		return Envelope{}, 0, err
	}
	if messageType != websocket.MessageText {
		return Envelope{}, 0, ErrInvalidEnvelope
	}
	buffer := readBuffers.Get().(*bytes.Buffer)
	defer releaseReadBuffer(&readBuffers, buffer)
	reader = io.LimitReader(reader, MaxAgentMessage+1)
	if _, err := buffer.ReadFrom(&progressReader{r: reader, c: c}); err != nil {
		if errors.Is(err, websocket.ErrMessageTooBig) {
			err = errors.Join(ErrFrameTooLarge, err)
		}
		return Envelope{}, 0, err
	}
	if buffer.Len() > MaxAgentMessage {
		return Envelope{}, buffer.Len(), ErrFrameTooLarge
	}
	if c.stopping() {
		return Envelope{}, buffer.Len(), net.ErrClosed
	}
	envelope, err := decodeEnvelope(buffer.Bytes())
	return envelope, buffer.Len(), err
}

func (c *Channel) recordLargeRead(now time.Time) {
	c.largeReadMu.Lock()
	defer c.largeReadMu.Unlock()
	if !now.Before(c.largeReadLast.Add(ControlReplyGrace)) {
		c.largeReadSince = now
	}
	c.largeReadLast = now
}

// LargeReadDelaysControlReply reports whether sustained incoming progress
// started before the reply deadline and is still recent.
func (c *Channel) LargeReadDelaysControlReply(now, deadline time.Time) bool {
	c.largeReadMu.Lock()
	defer c.largeReadMu.Unlock()
	return c.largeReadSince.Before(deadline) && now.Before(c.largeReadLast.Add(ControlReplyGrace))
}

// HeartbeatExpired treats the decoded heartbeat and its Read progress as one
// incoming event. lastHeartbeat must come from a frame read by this Channel.
func (c *Channel) HeartbeatExpired(now time.Time, lastHeartbeat int64) bool {
	c.heartbeatMu.Lock()
	defer c.heartbeatMu.Unlock()
	c.observeHeartbeatActivity(lastHeartbeat)
	if c.writing && c.heartbeatWaitSince == 0 {
		// Only the time after a heartbeat check overlaps a write delays the
		// heartbeat. A fast large frame alone is not incoming activity.
		c.heartbeatWaitSince = max(now.UnixNano(), c.heartbeatActivity, c.writeStarted)
	}
	delay := c.heartbeatDelay
	if c.heartbeatWaitSince != 0 {
		delay += time.Duration(max(now.UnixNano()-c.heartbeatWaitSince, 0))
	}
	return now.Sub(time.Unix(0, c.heartbeatActivity))-delay >= heartbeatTimeout
}

// Send queues heartbeat and other control messages ahead of data.
func (c *Channel) Send(ctx context.Context, frame []byte) bool {
	if len(frame) == 0 || ctx.Err() != nil || c.stopping() {
		return false
	}
	select {
	case <-ctx.Done():
		return false
	case <-c.Ctx.Done():
		return false
	case <-c.closing:
		return false
	case c.Control <- Outbound{Frame: frame}:
		return true
	}
}

// SendCall never waits behind queued traffic. The final result reports a full
// queue separately from cancellation or a closed channel.
func (c *Channel) SendCall(ctx context.Context, frame []byte, onSkipped func()) (*OutboundCall, bool, bool) {
	if len(frame) == 0 || ctx.Err() != nil || c.stopping() {
		return nil, false, false
	}
	call := &OutboundCall{frame: frame, onSkipped: onSkipped}
	select {
	case <-ctx.Done():
		return nil, false, false
	case <-c.Ctx.Done():
		return nil, false, false
	case <-c.closing:
		return nil, false, false
	case c.Outgoing <- Outbound{Call: call}:
		return call, true, false
	default:
		return nil, false, ctx.Err() == nil && !c.stopping()
	}
}

// SendFrame never blocks after an execution has released its slot. A full
// queue means the writer cannot keep up, so cancel the connection rather than
// accumulate result goroutines or silently drop a result. If done is non-nil,
// it must have room for one value so the writer can report the write outcome.
func (c *Channel) SendFrame(frame []byte, done chan<- error) bool {
	return c.trySend(c.Outgoing, Outbound{Frame: frame, Done: done})
}

// SendFrameSource lets result eviction release frames that are still queued.
// A nil frame returned by source means the queued result is no longer needed.
func (c *Channel) SendFrameSource(source func() []byte) bool {
	return c.trySend(c.Outgoing, Outbound{FrameSource: source})
}

// Only progress may be dropped. Other non-blocking sends must disconnect
// on overflow so the peer can reconcile any missing replies.
func (c *Channel) trySend(queue chan<- Outbound, item Outbound) bool {
	if len(item.Frame) == 0 && item.FrameSource == nil || c.stopping() {
		return false
	}
	select {
	case <-c.Ctx.Done():
		return false
	case <-c.closing:
		return false
	case queue <- item:
		return true
	default:
		if queue != c.Progress {
			c.CancelWithReason(CloseQueueFull, nil)
		}
		return false
	}
}

// SendProgress never blocks or disconnects a slow peer. Progress may be lost.
func (c *Channel) SendProgress(frame []byte, valid func() bool, afterWrite func(error)) bool {
	return c.trySend(c.Progress, Outbound{Frame: frame, Valid: valid, AfterWrite: afterWrite})
}

// SendProgressFrameSource builds a preencoded frame at write time, after valid
// has accepted it. The source can incorporate progress dropped since the last
// frame was sent. Returning an empty frame skips the write.
func (c *Channel) SendProgressFrameSource(source func() []byte, valid func() bool, afterWrite func(error)) bool {
	return c.trySend(c.Progress, Outbound{FrameSource: source, Valid: valid, AfterWrite: afterWrite})
}

// Cancellation cannot be dropped: if the writer has stalled and its queue is
// full, closing the channel also cancels every execution on the agent.
// Repeated cancellations report whether the first prevented the writer taking the frame.
func (c *Channel) CancelCall(id string, call *OutboundCall) bool {
	frame, err := Encode(KindToolCancel, id, nil)
	if err != nil {
		c.CancelWithReason(CloseProtocolError, err)
		return false
	}
	if call != nil {
		call.mu.Lock()
		if call.canceled {
			skipped := call.skipped
			call.mu.Unlock()
			return skipped
		}
		call.canceled = true
		if call.frame != nil {
			call.skipped = true
			call.frame = nil
			call.mu.Unlock()
			return true
		}
		if !call.sent {
			// The writer owns the frame and sends the cancel immediately afterwards.
			call.cancelFrame = frame
			call.mu.Unlock()
			return false
		}
		call.mu.Unlock()
	}
	c.trySend(c.Control, Outbound{Frame: frame})
	return false
}
