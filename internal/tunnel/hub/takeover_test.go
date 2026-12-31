package hub

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestFailedTakeoverReportsOfflineAndAllowsReconnect(t *testing.T) {
	for _, failure := range []string{"reconciliation", "register_ack"} {
		t.Run(failure, func(t *testing.T) {
			type notice struct{ owner, id, kind string }
			notices := make(chan notice, 8)
			cp := testControlPlaneWithOptions(t, Options{
				Logger: jobTestLogger(),
				OnDeviceEvent: func(owner, id, kind string) {
					notices <- notice{owner, id, kind}
				},
			}, "pc")
			type lifecycleEvent struct {
				kind  string
				epoch uint64
			}
			jobs := make(chan lifecycleEvent, 8)
			cp.JobBridge().SetJobHandler(&testJobHandler{
				connected: func(_ context.Context, _, _ string, epoch uint64, _ device.Info, active, _ []string) ([]string, []string, error) {
					jobs <- lifecycleEvent{"reconcile", epoch}
					if failure == "reconciliation" && len(active) > 0 {
						return nil, nil, errors.New("simulated job reconciliation failure")
					}
					return nil, nil, nil
				},
				disconnected: func(_ context.Context, _ string, epoch uint64) {
					jobs <- lifecycleEvent{"disconnect", epoch}
				},
			})
			server := httptest.NewUnstartedServer(cp.Handler())
			ackFailed := make(chan struct{})
			if failure == "register_ack" {
				server.Listener = &failReplacementAckListener{Listener: server.Listener, failed: ackFailed}
			}
			server.Start()
			t.Cleanup(server.Close)

			owner := cp.identity.OwnerUserID
			first := connectTestAgent(t, cp, server.URL, "pc", cp.tokens["pc"])
			original := cp.LiveSnapshot()["pc"]
			if got := awaitJobEvent(t, notices); got != (notice{owner, "pc", "online"}) {
				t.Fatalf("initial notice: %+v", got)
			}
			if got := awaitJobEvent(t, jobs); got != (lifecycleEvent{"reconcile", original.Epoch}) {
				t.Fatalf("initial reconciliation: %+v", got)
			}

			reg := testRegistration("pc")
			reg.HostEnv = testHostEnv("replacement")
			reg.Jobs.Active = []string{"job_active"}
			candidate := dialTestAgent(t, server.URL, "pc", cp.tokens["pc"])
			writeTestFrame(t, candidate, proto.KindRegister, "", reg)
			assertRegistrationRejected(t, candidate)
			if failure == "register_ack" {
				awaitJobEvent(t, ackFailed)
			}
			assertTunnelClose(t, first, websocket.StatusPolicyViolation, "instance_replaced")
			if got := cp.LiveSnapshot()["pc"]; got.Online || got.OfflineSince == nil || got.InstanceConflict != nil {
				t.Fatalf("failed candidate changed the device generation: %+v", got)
			}
			if got := awaitJobEvent(t, jobs); got != (lifecycleEvent{"disconnect", original.Epoch}) {
				t.Fatalf("old jobs were not disconnected before reconciliation: %+v", got)
			}
			reconcile := awaitJobEvent(t, jobs)
			if reconcile.kind != "reconcile" || reconcile.epoch <= original.Epoch {
				t.Fatalf("candidate reconciliation: %+v", reconcile)
			}
			if got := awaitJobEvent(t, jobs); got != (lifecycleEvent{"disconnect", reconcile.epoch}) {
				t.Fatalf("partially reconciled jobs were not disconnected: %+v", got)
			}
			if got := awaitJobEvent(t, notices); got != (notice{owner, "pc", "offline"}) {
				t.Fatalf("failed takeover notice: %+v", got)
			}
			select {
			case got := <-notices:
				t.Fatalf("failed candidate emitted an extra device notice: %+v", got)
			default:
			}

			_ = connectTestAgent(t, cp, server.URL, "pc", cp.tokens["pc"])
			if got := awaitJobEvent(t, notices); got != (notice{owner, "pc", "online"}) {
				t.Fatalf("recovery notice: %+v", got)
			}
			if got := awaitJobEvent(t, jobs); got.kind != "reconcile" || got.epoch <= reconcile.epoch {
				t.Fatalf("recovery reconciliation: %+v", got)
			}
		})
	}
}

// Fail the second connection's first WebSocket text write after HTTP upgrade.
type failReplacementAckListener struct {
	net.Listener
	accepted int
	failed   chan struct{}
}

func (l *failReplacementAckListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted++
	if l.accepted == 2 {
		return &failRegisterAckConn{Conn: conn, failed: l.failed}, nil
	}
	return conn, nil
}

type failRegisterAckConn struct {
	net.Conn
	failed chan struct{}
	once   sync.Once
}

func (c *failRegisterAckConn) Write(data []byte) (int, error) {
	const finalTextFrame = 0x81
	if len(data) > 0 && data[0] == finalTextFrame {
		c.once.Do(func() { close(c.failed) })
		return 0, io.ErrClosedPipe
	}
	return c.Conn.Write(data)
}
