package agent

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentupdate"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestAgentLocalRegistrationOverflowStopsRetries(t *testing.T) {
	hooks := testUpdateHooks("pc")
	hooks.Runtime.Current = func() (proto.RuntimeBoot, []string) {
		paths := make([]string, 512)
		for i := range paths {
			paths[i] = "/" + strings.Repeat("&", 750) + string(rune(0x400+i))
		}
		return proto.RuntimeBoot{RuntimeState: proto.RuntimeState{LogOutput: "stdout"}}, paths
	}
	h := startPipeAgent(t, hooks, noToolResult, nil, RunOptions{})
	waitSignal(t, h.ctx, h.done)
	if !errors.Is(h.err, proto.ErrFrameTooLarge) {
		t.Fatalf("oversized local registration retried or returned another error: %v", h.err)
	}
}

func TestAgentReconnectsWhileReceiptWriteIsStalled(t *testing.T) {
	store, err := agentconfig.Open(filepath.Join(t.TempDir(), "state", "config.json"), func(string) bool { return false }, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	start := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	boot, err := store.InitStatus(t.Context(), "pc", pipeAgentURL, strings.Repeat("1", 64), start)
	testutil.NoError(t, err)
	hooks := testUpdateHooks("pc")
	hooks.Confirm = nil
	hooks.HostEnv.InstanceID = boot.InstanceID
	writing, held := make(chan struct{}), make(chan struct{})
	releaseWrite := sync.OnceFunc(func() { close(held) })
	defer releaseWrite()
	const connections = 8
	lastAckAt := start.Add(connections * time.Second).Format(time.RFC3339)
	latest := make(chan struct{})
	var receipts []agentconfig.AgentLocalStatus
	var stallFirstWrite sync.Once
	hooks.UpdateStatus = func(ctx context.Context, stamp time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
		receipt, err := store.UpdateStatus(ctx, boot.BootID, stamp, func(status *agentconfig.AgentLocalStatus) error {
			stallFirstWrite.Do(func() {
				close(writing)
				<-held
			})
			return change(status)
		})
		if err != nil {
			return err
		}
		receipts = append(receipts, *receipt)
		if receipt.UpdatedAt == lastAckAt && receipt.State == agentconfig.StatusConnected {
			close(latest)
		}
		return nil
	}
	var elapsed atomic.Int64
	attempts := 0
	h := startPipeAgent(t, hooks, noToolResult, nil, RunOptions{
		now: func() time.Time { return start.Add(time.Duration(elapsed.Load()) * time.Second) },
		ReconnectWait: func(context.Context, time.Duration) error {
			attempts++
			if attempts == connections {
				return context.Canceled
			}
			return nil
		},
	})
	for connection := int64(1); connection <= connections; connection++ {
		h.accept()
		elapsed.Store(connection)
		// A restarted Hub can reuse its initial connection ID.
		h.ack(1)
		if connection == 1 {
			waitSignal(t, h.ctx, writing)
		}
		h.ping()
		if connection == connections {
			releaseWrite()
			waitSignal(t, h.ctx, latest)
			elapsed.Store(connections + 1)
		}
		_ = h.peer.Close(websocket.StatusGoingAway, "manager_closed")
	}
	h.wait()
	if len(receipts) < 3 || len(receipts) > 4 || receipts[0].State != agentconfig.StatusConnected ||
		receipts[len(receipts)-1].State != agentconfig.StatusDisconnected {
		t.Fatalf("receipt writes grew with connection churn or lost the latest state: %v", receipts)
	}
	status, err := store.ReadStatus()
	firstAckAt := start.Add(time.Second).Format(time.RFC3339)
	disconnectedAt := start.Add((connections + 1) * time.Second).Format(time.RFC3339)
	if err != nil || status == nil || status.FirstAckAt != firstAckAt ||
		status.LastAckAt != lastAckAt || status.UpdatedAt != disconnectedAt {
		t.Fatalf("persisted receipt did not preserve the first and latest ACK: %+v, %v", status, err)
	}
}

func TestAgentServesWhenPendingUpdateCannotBeConfirmed(t *testing.T) {
	for _, failure := range []string{"receipt", "confirmation"} {
		t.Run(failure, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				hooks := onlineUpdateTestHooks()
				writeStatus := hooks.UpdateStatus
				ioFailure := errors.New("simulated disk failure")
				var recovered atomic.Bool
				confirming, held := make(chan struct{}), make(chan struct{})
				startConfirm := sync.OnceFunc(func() { close(confirming) })
				releaseConfirm := sync.OnceFunc(func() { close(held) })
				defer releaseConfirm()
				if failure == "receipt" {
					hooks.UpdateStatus = func(ctx context.Context, now time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
						return writeStatus(ctx, now, func(status *agentconfig.AgentLocalStatus) error {
							if err := change(status); err != nil {
								return err
							}
							if status.State == agentconfig.StatusConnected && !recovered.Load() {
								return ioFailure
							}
							return nil
						})
					}
				}
				hooks.Confirm = func(context.Context) error {
					startConfirm()
					<-held
					if recovered.Load() {
						return nil
					}
					return ioFailure
				}
				prepared := make(chan struct{}, 1)
				hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
					prepared <- struct{}{}
					return func() error { return errors.New("unexpected activation") }, func() {}, nil
				}
				h := startPipeAgent(t, hooks, noToolResult, nil, RunOptions{})
				h.accept()
				h.ackUpdate(hooks.Info, "v2.0.0")
				if failure == "confirmation" {
					waitSignal(t, h.ctx, confirming)
					h.ping()
				}
				releaseConfirm()
				h.readAbort(1, "prepare", string(agentupdate.ReasonIOError))
				h.ping()
				if failure == "receipt" {
					select {
					case <-confirming:
						t.Fatal("an unpersisted connection receipt triggered update confirmation")
					default:
					}
				}
				select {
				case <-prepared:
					t.Fatal("new preparation ran without confirming the pending update")
				default:
				}
				recovered.Store(true)
				h.write(proto.KindUpdateOffer, "", proto.UpdateOffer{
					Revision: 2, Offer: onlineUpdateTestOffer(hooks.Info, "v2.0.0"),
				})
				h.readPrepared(2)
				_ = h.peer.Close(websocket.StatusGoingAway, "manager_closed")
				h.wait()
			})
		})
	}
}

func TestAgentRecordsHTTPFailureWhenRetryStops(t *testing.T) {
	for _, tc := range []struct {
		code int
		want agentconfig.StatusState
	}{
		{http.StatusUnauthorized, agentconfig.StatusAuthRejected},
		{http.StatusBadGateway, agentconfig.StatusHandshakeError},
	} {
		t.Run(http.StatusText(tc.code), func(t *testing.T) {
			hooks := testUpdateHooks("pc")
			var status agentconfig.AgentLocalStatus
			hooks.UpdateStatus = func(_ context.Context, _ time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
				return change(&status)
			}
			options := RunOptions{
				httpClient: &http.Client{Transport: testTransport(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(""))}, nil
				})},
				ReconnectWait: func(_ context.Context, delay time.Duration) error {
					if delay < time.Second || delay > 1250*time.Millisecond {
						t.Fatalf("expected standard backoff, got %v", delay)
					}
					return context.Canceled
				},
			}
			if err := RunWithOptions(t.Context(), pipeAgentURL, "pc", testAgentToken, testHostFacts("/home/pc", "/bin/sh"),
				noToolResult, nil, hooks, options); !errors.Is(err, context.Canceled) {
				t.Fatalf("agent returned %v", err)
			}
			testutil.Requiref(t, status.State == tc.want && status.ConnID == 0 && status.LastError != "", "status after retry stops: %+v", status)
		})
	}
}

func TestAgentClassifiesWebSocketCloses(t *testing.T) {
	for _, tc := range []struct {
		reason     string
		code       websocket.StatusCode
		registered bool
		state      agentconfig.StatusState
		delay      time.Duration
	}{
		{"device_revoked", websocket.StatusPolicyViolation, true, agentconfig.StatusAuthRejected, 5 * time.Minute},
		{"user_disabled", websocket.StatusPolicyViolation, false, agentconfig.StatusAuthRejected, 5 * time.Minute},
		{"replaced", websocket.StatusPolicyViolation, true, agentconfig.StatusDisconnected, 5 * time.Minute},
		{"proto_mismatch", websocket.StatusPolicyViolation, false, agentconfig.StatusProtoMismatch, 5 * time.Minute},
		{"device_revoked", websocket.StatusGoingAway, true, agentconfig.StatusDisconnected, 0},
		{"manager_closed", websocket.StatusGoingAway, true, agentconfig.StatusDisconnected, 0},
	} {
		t.Run(tc.reason+"/"+tc.code.String(), func(t *testing.T) {
			hooks := testUpdateHooks("pc")
			var status agentconfig.AgentLocalStatus
			hooks.UpdateStatus = func(_ context.Context, _ time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
				return change(&status)
			}
			var delay time.Duration
			h := startPipeAgent(t, hooks, noToolResult, nil, RunOptions{
				ReconnectWait: func(_ context.Context, got time.Duration) error {
					delay = got
					return context.Canceled
				},
			})
			h.accept()
			if tc.registered {
				h.ack(42)
				h.ping()
			}
			_ = h.peer.Close(tc.code, tc.reason)
			h.wait()
			if status.State != tc.state || status.ConnID != 0 {
				t.Fatalf("disconnected status: %+v, want %s", status, tc.state)
			}
			if tc.delay == 0 {
				if delay < time.Second || delay > 1250*time.Millisecond {
					t.Fatalf("expected standard backoff, got %v", delay)
				}
			} else if delay != tc.delay || status.LastError != tc.reason {
				t.Fatalf("policy backoff/status error = %v / %q, want %v / %q", delay, status.LastError, tc.delay, tc.reason)
			}
		})
	}
}

func TestAgentReportsProtocolMismatchWithoutPreparingUpdate(t *testing.T) {
	hooks := onlineUpdateTestHooks()
	var status agentconfig.AgentLocalStatus
	hooks.UpdateStatus = func(_ context.Context, _ time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
		return change(&status)
	}
	hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
		t.Error("an incompatible Hub triggered an update")
		return nil, nil, errors.New("unexpected preparation")
	}
	var delay time.Duration
	h := startPipeAgent(t, hooks, noToolResult, nil, RunOptions{
		ReconnectWait: func(_ context.Context, got time.Duration) error { delay = got; return context.Canceled },
	})
	h.accept()
	ack := proto.RegisterAck{Proto: proto.Version + 1, Error: &proto.WireError{Code: "proto_mismatch"}}
	frame, err := proto.Encode(proto.KindRegisterAck, "", ack)
	testutil.NoError(t, err)
	frame = bytes.Replace(frame, []byte(`"payload":{`), []byte(`"payload":{"future":true,`), 1)
	testutil.NoError(t, h.peer.Write(h.ctx, websocket.MessageText, frame))
	h.wait()
	if delay != 5*time.Minute || status.State != agentconfig.StatusProtoMismatch || status.ConnID != 0 || status.LastError != "proto_mismatch" {
		t.Fatalf("unexpected protocol rejection: retry=%v, status=%+v", delay, status)
	}
}
