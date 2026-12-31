package proto

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest/ws"
	"github.com/coder/websocket"
)

type writeListener struct {
	net.Listener
	beforeWrite func(int)
}

func (l *writeListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &writeConn{Conn: conn, beforeWrite: l.beforeWrite}, nil
}

type writeConn struct {
	net.Conn
	beforeWrite func(int)
}

func (c *writeConn) Write(p []byte) (int, error) {
	c.beforeWrite(len(p))
	return c.Conn.Write(p)
}

func tcpChannel(t *testing.T, ctx context.Context, beforeWrite func(int)) (*Channel, *websocket.Conn) {
	t.Helper()
	accepted := make(chan *websocket.Conn, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conn, err := websocket.Accept(w, r, nil); err == nil {
			accepted <- conn
		}
	}))
	if beforeWrite != nil {
		srv.Listener = &writeListener{srv.Listener, beforeWrite}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + ConnectPath
	client, _, err := websocket.Dial(ctx, url, nil)
	testutil.NoError(t, err)
	c := NewChannel(t.Context(), <-accepted)
	t.Cleanup(func() {
		client.CloseNow()
		c.Close()
	})
	return c, client
}

func TestHeartbeatTracksLargeTransfers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewChannel(t.Context(), nil)
		defer c.Cancel()
		last := c.lastRead.Load()
		time.Sleep(HeartbeatInterval)
		c.beginWrite()
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "connection expired before the heartbeat timeout")
		// Only the interval during which the write delays a heartbeat is
		// excluded from the timeout, even when the write lasts over 45s.
		time.Sleep(2 * time.Minute)
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "a write delaying a heartbeat should not expire in flight")
		c.endWrite()
		time.Sleep(heartbeatTimeout - HeartbeatInterval - time.Second)
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "connection expired before the remaining heartbeat window")
		time.Sleep(time.Second)
		testutil.Require(t, c.HeartbeatExpired(time.Now(), last), "connection should expire after the remaining heartbeat window")
	})
}

func TestHeartbeatCountsOnlyActualWriteDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewChannel(t.Context(), nil)
		defer c.Cancel()
		last := c.lastRead.Load()
		for i := 0; i < 3; i++ {
			if i == 0 {
				time.Sleep(HeartbeatInterval)
			} else {
				time.Sleep(HeartbeatInterval - 100*time.Millisecond)
			}
			c.beginWrite()
			testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "connection expired before accounting for blocked time")
			if i < 2 {
				time.Sleep(100 * time.Millisecond)
			}
			c.endWrite()
		}
		time.Sleep(200 * time.Millisecond)
		testutil.Require(t, c.HeartbeatExpired(time.Now(), last), "brief writes must not repeatedly grant a full heartbeat window")
	})
}

func TestIncomingProgressResetsHeartbeatDuringWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewChannel(t.Context(), nil)
		defer c.Cancel()
		last := c.lastRead.Load()
		time.Sleep(HeartbeatInterval)
		c.beginWrite()
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "connection expired before a write")
		time.Sleep(10 * time.Second)
		reader := progressReader{r: strings.NewReader("data"), c: c}
		if _, err := reader.Read(make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Second)
		c.endWrite()
		time.Sleep(heartbeatTimeout - time.Second)
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "incoming progress did not reset the timeout")
		time.Sleep(time.Second)
		testutil.Require(t, c.HeartbeatExpired(time.Now(), last), "connection should expire after the renewed window")
	})
}

func TestDecodedHeartbeatDoesNotDiscardWriteDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewChannel(t.Context(), nil)
		defer c.Cancel()
		last := c.lastRead.Load()
		time.Sleep(HeartbeatInterval)
		c.beginWrite()
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "connection expired before a write")
		time.Sleep(10 * time.Second)
		reader := progressReader{r: strings.NewReader(`{"type":"pong"}`), c: c}
		if _, err := reader.Read(make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
		// The caller records the decoded pong just after Read's last bytes.
		time.Sleep(time.Nanosecond)
		last = time.Now().UnixNano()
		time.Sleep(20 * time.Second)
		c.endWrite()
		time.Sleep(heartbeatTimeout - time.Second)
		testutil.Require(t, !c.HeartbeatExpired(time.Now(), last), "the same heartbeat discarded the blocked time after it was read")
		time.Sleep(time.Second)
		testutil.Require(t, c.HeartbeatExpired(time.Now(), last), "connection should expire after the remaining window")
	})
}

func TestLateHeartbeatCheckCountsOnlyTimeAfterWriteStarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := NewChannel(t.Context(), nil)
		defer c.Cancel()
		last := c.lastRead.Load()
		time.Sleep(20 * time.Second)
		c.beginWrite()
		testutil.Require(t, !c.HeartbeatExpired(time.Now().Add(-5*time.Second), last), "late check expired too early")
		time.Sleep(10 * time.Second)
		c.endWrite()
		time.Sleep(25 * time.Second)
		testutil.Require(t, c.HeartbeatExpired(time.Now(), last), "time before the write started was counted as blocked")
	})
}

type writerFunc func([]byte) (int, error)

func (w writerFunc) Write(p []byte) (int, error) { return w(p) }

func TestWriteFrameChunksHandlesShortWrites(t *testing.T) {
	frame := bytes.Repeat([]byte("x"), writeChunkBytes+10)
	progress, writes := 0, 0
	err := writeFrameChunks(writerFunc(func(p []byte) (int, error) {
		writes++
		if writes == 2 {
			return len(p) - 1, nil
		}
		return len(p), nil
	}), frame, func() { progress++ })
	testutil.Requiref(t, errors.Is(err, io.ErrShortWrite) && writes == 2 && progress == 1, "short write: err=%v writes=%d progress=%d", err, writes, progress)

	want := errors.New("write failed")
	err = writeFrameChunks(writerFunc(func(p []byte) (int, error) { return 1, want }), frame, func() {
		t.Error("failed write counted as progress")
	})
	testutil.Requiref(t, errors.Is(err, want), "write error = %v, want %v", err, want)
}

func TestQueuedCancellationReleasesFrame(t *testing.T) {
	c := NewChannel(t.Context(), nil)
	defer c.Close()
	frame := []byte(`{"type":"tool.call","id":"1","payload":{"name":"read_file","args":{"path":"a.txt"},"trace":{"request_id":"req","grant_id":"grant"}}}`)
	call, ok, full := c.SendCall(t.Context(), frame, func() {})
	testutil.Require(t, ok && !full, "call was not queued")
	if !bytes.Equal(call.frame, frame) {
		t.Fatalf("unexpected queued frame: %s", call.frame)
	}
	c.CancelCall("1", call)
	call.mu.Lock()
	retained := len(call.frame)
	canceled := call.canceled
	call.mu.Unlock()
	queued := <-c.Outgoing
	if retained != 0 || !canceled || len(queued.Frame) != 0 {
		t.Fatalf("canceled queued call retained frame: state=%d queue=%d canceled=%v", retained, len(queued.Frame), canceled)
	}
}

func TestSendCallReportsFullQueueSeparatelyFromCancellation(t *testing.T) {
	c := NewChannel(context.Background(), nil)
	defer c.Cancel()
	for i := 0; i < cap(c.Outgoing); i++ {
		c.Outgoing <- Outbound{}
	}
	frame := []byte(`{"type":"tool.call","id":"1","payload":{"name":"read_file","args":{"path":"a.txt"},"trace":{"request_id":"req","grant_id":"grant"}}}`)
	if call, sent, full := c.SendCall(context.Background(), frame, nil); call != nil || sent || !full {
		t.Fatal("full queue did not reject the call as busy")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if call, sent, full := c.SendCall(ctx, frame, nil); call != nil || sent || full {
		t.Fatal("cancelled call was reported as a full queue")
	}
	c.Cancel()
	if call, sent, full := c.SendCall(context.Background(), frame, nil); call != nil || sent || full {
		t.Fatal("closed channel was reported as a full queue")
	}
}

func TestReadDeadlineBoundsContinuousFrameProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, conn := tcpChannel(t, ctx, nil)
	c.Conn.SetReadLimit(MaxAgentMessage)
	initial := c.lastRead.Load()
	result := make(chan error, 1)
	go func() {
		defer c.Close()
		readCtx, stop := context.WithTimeout(c.Ctx, 500*time.Millisecond)
		defer stop()
		_, _, err := c.readWithContext(readCtx)
		result <- err
	}()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		writer, err := conn.Writer(ctx, websocket.MessageText)
		if err != nil {
			return
		}
		defer writer.Close()
		chunk := []byte(strings.Repeat(" ", 8<<10))
		for {
			if _, err := writer.Write(chunk); err != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	select {
	case err := <-result:
		progress := c.lastRead.Load() > initial
		if !errors.Is(err, context.DeadlineExceeded) || !progress {
			t.Fatalf("slow frame should make progress but reach the absolute deadline: err=%v progress=%t", err, progress)
		}
	case <-ctx.Done():
		t.Fatal("continuous frame progress was not bounded")
	}
	_ = conn.CloseNow()
	select {
	case <-writerDone:
	case <-ctx.Done():
		t.Fatal("frame writer did not stop")
	}
}

func TestWriteTimeoutScalesAndIsBounded(t *testing.T) {
	for _, tc := range []struct {
		size int
		want time.Duration
	}{{0, 5 * time.Second}, {8 << 20, 69 * time.Second}, {10 << 20, 85 * time.Second}, {64 << 20, 517 * time.Second}, {128 << 20, 517 * time.Second}} {
		if got := writeTimeoutForSize(tc.size); got != tc.want {
			t.Fatalf("timeout for %d bytes: got %v, want %v", tc.size, got, tc.want)
		}
	}
}

func pipeChannel(t *testing.T) (*Channel, *websocket.Conn) {
	t.Helper()
	server, client := ws.Pipe(t)
	c := NewChannel(t.Context(), server)
	t.Cleanup(func() {
		c.Close()
		client.CloseNow()
	})
	return c, client
}

func TestFastLargeWritesDoNotRenewHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, client := pipeChannel(t)
		frame := bytes.Repeat([]byte("x"), 2<<20)
		client.SetReadLimit(int64(len(frame)))
		last := c.lastRead.Load()
		for i := 0; i < 3; i++ {
			readDone := make(chan error, 1)
			go func() {
				_, got, err := client.Read(t.Context())
				if err == nil && !bytes.Equal(got, frame) {
					err = errors.New("frame content changed")
				}
				readDone <- err
			}()
			testutil.NoError(t, c.writeFrame(frame))
			if err := <-readDone; err != nil {
				t.Fatal(err)
			}
			time.Sleep(HeartbeatInterval)
			if got, want := c.HeartbeatExpired(time.Now(), last), i == 2; got != want {
				t.Fatalf("heartbeat expired after %d large writes = %t, want %t", i+1, got, want)
			}
		}
	})
}

func TestReadDecodesFrameAndTracksProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, client := pipeChannel(t)
		initial := c.lastRead.Load()
		time.Sleep(time.Second)
		frame := []byte(`{"type":"job.progress","id":"test","payload":{"stream":"stdout","chunk":"ok"}}`)
		writeDone := make(chan error, 1)
		go func() { writeDone <- client.Write(t.Context(), websocket.MessageText, frame) }()
		envelope, size, err := c.Read()
		if err != nil || size != len(frame) || envelope.Type != "job.progress" || envelope.ID != "test" ||
			string(envelope.Payload) != `{"stream":"stdout","chunk":"ok"}` {
			t.Fatalf("read: envelope=%+v size=%d err=%v", envelope, size, err)
		}
		if c.lastRead.Load() <= initial {
			t.Fatal("read progress did not update the heartbeat")
		}
		if err := <-writeDone; err != nil {
			t.Fatal(err)
		}
	})
}

func TestChannelReadRejectsBinaryMessages(t *testing.T) {
	c, client := pipeChannel(t)
	done := make(chan error, 1)
	go func() { done <- client.Write(t.Context(), websocket.MessageBinary, []byte(`{"type":"pong"}`)) }()
	_, _, err := c.Read()
	reason, _ := ClassifyReadDisconnect(c, nil, "", err)
	testutil.Requiref(t, errors.Is(err, ErrInvalidEnvelope) && reason == "protocol_error", "binary message = %v (%q), want a protocol error", err, reason)
	c.Close()
	<-done
}

func TestWriteLoopPrioritizesAndCompletesQueuedItems(t *testing.T) {
	c, client := pipeChannel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	skipped := make(chan struct{}, 1)
	call, ok, full := c.SendCall(ctx, []byte(`{"type":"tool.call","id":"cancelled","payload":{"name":"read_file","args":{"path":"a.txt"},"trace":{"request_id":"req","grant_id":"grant"}}}`), func() {
		skipped <- struct{}{}
	})
	testutil.Require(t, ok && !full, "call was not queued")
	c.CancelCall("cancelled", call)
	testutil.Require(t, c.SendFrameSource(func() []byte { return nil }), "frame source was not queued")
	done := make(chan error, 1)
	resultFrame := `{"type":"job.result","id":"result","payload":{"result":{"value":null}}}`
	pingFrame := `{"type":"ping"}`
	testutil.Require(t, c.SendFrame([]byte(resultFrame), done) && c.Send(ctx, []byte(pingFrame)), "control or result was not queued")
	if !c.SendProgressFrameSource(func() []byte {
		t.Error("source called for invalid progress")
		return nil
	}, func() bool { return false }, func(error) { t.Error("invalid progress was written") }) {
		t.Fatal("invalid progress was not queued")
	}
	progressWritten := make(chan error, 1)
	progressFrame := `{"type":"job.progress","id":"current","payload":{"stream":"stdout","chunk":"test","dropped_chunks":2}}`
	if !c.SendProgressFrameSource(func() []byte { return []byte(progressFrame) }, nil, func(err error) { progressWritten <- err }) {
		t.Fatal("progress was not queued")
	}
	c.StartLoops(func() { <-c.Ctx.Done() })
	defer c.Wait()
	defer c.Close()
	for _, want := range []string{pingFrame, resultFrame, progressFrame} {
		_, frame, err := client.Read(ctx)
		testutil.Requiref(t, err == nil && string(frame) == want, "read frame = %q (%v), want %q", frame, err, want)
	}
	select {
	case <-skipped:
	case <-ctx.Done():
		t.Fatal("cancelled call was not skipped")
	}
	for _, result := range []<-chan error{done, progressWritten} {
		select {
		case err := <-result:
			testutil.NoError(t, err)
		case <-ctx.Done():
			t.Fatal("write callback did not complete")
		}
	}
}

func TestWriteLoopReportsWriteFailure(t *testing.T) {
	c, client := pipeChannel(t)
	testutil.NoError(t, client.CloseNow())
	done := make(chan error, 1)
	if !c.SendFrame([]byte(`{"type":"job.result","id":"test","payload":{"result":{"value":null}}}`), done) {
		t.Fatal("result was not queued")
	}
	c.StartLoops(func() { <-c.Ctx.Done() })
	c.Wait()
	testutil.Require(t, <-done != nil, "write failure was not reported to the sender")
	if reason, err := ClassifyReadDisconnect(c, nil, "", nil); reason != "write_error" || err == nil {
		t.Fatalf("disconnect = %q (%v), want write_error", reason, err)
	}
}

func TestWriteLoopCancelsAfterInFlightCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, client := pipeChannel(t)
		current := `{"type":"tool.call","id":"current","payload":{"name":"read_file","args":{"path":"a.txt"},"trace":{"request_id":"req","grant_id":"grant"}}}`
		call, ok, full := c.SendCall(t.Context(), []byte(current), func() {
			t.Error("in-flight call was skipped")
		})
		testutil.Require(t, ok && !full, "call was not queued")
		c.StartLoops(func() { <-c.Ctx.Done() })
		defer c.Wait()
		defer c.Close()
		synctest.Wait()
		call.mu.Lock()
		started := call.frame == nil && !call.sent
		call.mu.Unlock()
		testutil.Require(t, started, "call did not block in the writer")
		for range 2 {
			testutil.Require(t, !c.CancelCall("current", call), "writer-owned frame was reported as unsent")
		}
		for _, want := range []string{current, `{"type":"tool.cancel","id":"current"}`} {
			_, frame, err := client.Read(t.Context())
			testutil.Requiref(t, err == nil && string(frame) == want, "read frame = %q (%v), want %q", frame, err, want)
		}
	})
}

func TestCloseWithReasonDeliversStatus(t *testing.T) {
	for _, tc := range []struct {
		reason     string
		wireReason string
		code       websocket.StatusCode
	}{
		{"replaced", "replaced", websocket.StatusPolicyViolation},
		{"user_disabled", "user_disabled", websocket.StatusPolicyViolation},
		{"queue_full", "queue_full", websocket.StatusGoingAway},
		{"internal detail", "", websocket.StatusGoingAway},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, client := pipeChannel(t)
				c.StartLoops(func() { <-c.Ctx.Done() })
				local := make(chan error, 1)
				remote := make(chan error, 1)
				go func() {
					_, _, err := c.Read()
					local <- err
				}()
				go func() {
					_, _, err := client.Read(t.Context())
					remote <- err
				}()
				synctest.Wait()
				cause := errors.New("local detail")
				c.CloseWithReason(tc.reason, cause)
				c.Wait()
				testutil.Require(t, <-local != nil, "local reader was not closed")
				wireErr := <-remote
				var closure websocket.CloseError
				if !errors.As(wireErr, &closure) || closure.Code != tc.code || closure.Reason != tc.wireReason {
					t.Fatalf("peer close = %v, want %d %q", wireErr, tc.code, tc.wireReason)
				}
				if reason, err := ClassifyReadDisconnect(c, nil, "", nil); reason != tc.reason || !errors.Is(err, cause) {
					t.Fatalf("local disconnect = %q (%v), want %q (%v)", reason, err, tc.reason, cause)
				}
				peer := NewChannel(t.Context(), nil)
				defer peer.Close()
				want := tc.wireReason
				if want == "" {
					want = "normal_close"
				}
				if reason, _ := ClassifyReadDisconnect(peer, nil, "", wireErr); reason != want {
					t.Fatalf("peer disconnect = %q, want %q", reason, want)
				}
			})
		})
	}
}

func TestClassifyReadDisconnectKeepsOnlyKnownReasons(t *testing.T) {
	c := NewChannel(t.Context(), nil)
	defer c.Close()
	reason, err := ClassifyReadDisconnect(c, nil, "", websocket.CloseError{
		Code:   websocket.StatusGoingAway,
		Reason: "peer detail",
	})
	var got websocket.CloseError
	if reason != "normal_close" || !errors.As(err, &got) || got.Code != websocket.StatusGoingAway || got.Reason != "" {
		t.Fatalf("unexpected disconnect reason or detail: %q (%v)", reason, err)
	}
	c.setCloseReason("write_error", net.ErrClosed)
	revoked := websocket.CloseError{Code: websocket.StatusPolicyViolation, Reason: "user_disabled"}
	if reason, _ := ClassifyReadDisconnect(c, nil, "", revoked); reason != revoked.Reason {
		t.Fatalf("revocation hidden by concurrent result write: %q", reason)
	}
}

func TestCloseWithReasonBoundsBlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, client := pipeChannel(t)
		start := time.Now()
		// The other endpoint has not started reading the close frame.
		c.CloseWithReason("manager_closed", nil)
		if elapsed := time.Since(start); elapsed != 2*time.Second {
			t.Fatalf("blocked closure took %v, want 2s", elapsed)
		}
		testutil.Require(t, c.Ctx.Err() != nil, "channel remained active after the close deadline")
		if _, _, err := client.Read(t.Context()); err == nil {
			t.Fatal("the blocked close left the WebSocket open")
		}
	})
}

func TestCancelWithReasonStopsQueuingWithoutWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _ := pipeChannel(t)
		start := time.Now()
		c.CancelWithReason("device_revoked", nil)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("CancelWithReason waited for %v", elapsed)
		}
		ping := []byte(`{"type":"ping"}`)
		testutil.Require(t, !c.Send(t.Context(), ping) && !c.SendFrame(ping, nil) && !c.SendProgress(ping, nil, nil), "queued a frame after shutdown began")
		if _, _, err := c.Read(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after shutdown began = %v, want a closed connection", err)
		}
		c.Close()
	})
}

func TestLargeWriteSurvivesOriginalDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, client := pipeChannel(t)
		frame := bytes.Repeat([]byte("x"), 2<<20)
		done := make(chan error, 1)
		go func() { done <- c.writeFrame(frame) }()
		synctest.Wait()
		c.heartbeatMu.Lock()
		writing := c.writing
		c.heartbeatMu.Unlock()
		testutil.Require(t, writing, "large write did not start")

		// The unbuffered peer keeps the actual WebSocket write blocked while
		// virtual time passes beyond the original fixed five-second deadline.
		time.Sleep(WriteTimeout + time.Second)
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("large write ended before the peer resumed: %v", err)
		default:
		}
		client.SetReadLimit(int64(len(frame)))
		_, got, err := client.Read(t.Context())
		if err != nil || !bytes.Equal(got, frame) {
			t.Fatalf("large frame did not survive the original deadline: bytes=%d err=%v", len(got), err)
		}
		if err := <-done; err != nil {
			t.Fatalf("large write failed after the peer resumed: %v", err)
		}
	})
}

func delayLargeWrites(size int) {
	if size >= 32<<10 {
		time.Sleep(30 * time.Millisecond)
	}
}

func (c *Channel) startWrite(frame []byte, timeout, stall time.Duration) <-chan error {
	result := make(chan error, 1)
	go func() {
		defer c.Close()
		result <- c.writeFrameWithLimits(frame, timeout, stall)
	}()
	return result
}

func TestLargeWriteContinuesWithProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	c, conn := tcpChannel(t, ctx, delayLargeWrites)
	frame := bytes.Repeat([]byte("x"), 2<<20)
	conn.SetReadLimit(int64(len(frame)))
	result := c.startWrite(frame, 8*time.Second, 300*time.Millisecond)
	started := time.Now()
	_, got, err := conn.Read(ctx)
	if err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("slow frame was not delivered intact: bytes=%d err=%v", len(got), err)
	}
	if elapsed := time.Since(started); elapsed <= 300*time.Millisecond {
		t.Fatalf("fixture did not exceed the stall timeout: %v", elapsed)
	}
	if err := <-result; err != nil {
		t.Fatalf("progressing write failed: %v", err)
	}
}

func TestLargeWriteAbsoluteDeadlineBoundsProgress(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, conn := tcpChannel(t, ctx, delayLargeWrites)
	conn.SetReadLimit(2 << 20)
	result := c.startWrite(bytes.Repeat([]byte("x"), 2<<20), 400*time.Millisecond, 300*time.Millisecond)
	_, _, _ = conn.Read(ctx)
	select {
	case err := <-result:
		testutil.Requiref(t, errors.Is(err, context.DeadlineExceeded), "progressing write error = %v, want deadline exceeded", err)
	case <-ctx.Done():
		t.Fatal("progressing write exceeded its absolute deadline")
	}
}

func TestLargeWriteClosesWhenSocketStalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	started, held := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	defer release()
	block := sync.OnceFunc(func() {
		close(started)
		<-held
	})
	var written atomic.Int64
	c, _ := tcpChannel(t, ctx, func(size int) {
		// Block after the first progress chunk so platforms with 128 KiB loopback
		// TCP buffers (e.g. macOS XNU) reach block() without filling the unread window.
		if written.Add(int64(size)) > writeChunkBytes {
			block()
		}
	})
	result := c.startWrite(bytes.Repeat([]byte("x"), 2<<20), 5*time.Second, 100*time.Millisecond)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("write did not reach the blocked socket")
	}
	c.heartbeatMu.Lock()
	writing := c.writing
	c.heartbeatMu.Unlock()
	testutil.Require(t, writing, "large write did not suppress the heartbeat while in flight")
	timer := time.NewTimer(200 * time.Millisecond)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		t.Fatal("timed out before the stall deadline")
	}
	release()
	select {
	case err := <-result:
		testutil.Requiref(t, errors.Is(err, context.Canceled), "stalled write error = %v, want context cancellation", err)
	case <-ctx.Done():
		t.Fatal("stalled write did not stop")
	}
}

type recordingBufferPool struct{ buffers []*bytes.Buffer }

func (p *recordingBufferPool) Put(v any) {
	p.buffers = append(p.buffers, v.(*bytes.Buffer))
}

func TestReadBufferPoolReleasesLargeBuffers(t *testing.T) {
	var pool recordingBufferPool
	var small, large bytes.Buffer
	small.Grow(1024)
	small.WriteString("data")
	large.Grow(maxPooledReadBuffer + 1)
	releaseReadBuffer(&pool, &small)
	releaseReadBuffer(&pool, &large)
	if len(pool.buffers) != 1 || pool.buffers[0] != &small || pool.buffers[0].Len() != 0 {
		t.Fatal("pool must retain only reset buffers within the capacity limit")
	}
}
