package hub

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type pausedDeviceRead struct {
	query, device string
	armed         atomic.Bool
	started       chan struct{}
	resume        <-chan struct{}
	ended         chan error
}

func (p *pausedDeviceRead) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, p.query) && len(data.Args) != 0 &&
		data.Args[len(data.Args)-1] == p.device && p.armed.CompareAndSwap(true, false) {
		return context.WithValue(ctx, p, true)
	}
	return ctx
}

func (p *pausedDeviceRead) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(p) != true || data.Err != nil {
		return
	}
	close(p.started)
	select {
	case <-p.resume:
	case <-ctx.Done():
	}
	p.ended <- ctx.Err()
}

func postgresWithPausedRead(t *testing.T, query, device string, resume <-chan struct{}) (*store.Store, *pausedDeviceRead) {
	t.Helper()
	pause := &pausedDeviceRead{
		query: query, device: device, started: make(chan struct{}), resume: resume, ended: make(chan error, 1),
	}
	pg, err := pgx.ParseConfig(storetest.PostgresDSN(t))
	if err != nil {
		t.Fatal(store.SanitizeDBError("configure tunnel test PostgreSQL pool", err))
	}
	pg.Tracer = pause
	dsn := stdlib.RegisterConnConfig(pg)
	t.Cleanup(func() { stdlib.UnregisterConnConfig(dsn) })
	return openConfigTestDatabase(t, dsn), pause
}

func TestReconcileSweepDeliversWhileAnotherDeviceWaitsOnPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	resume := make(chan struct{})
	defer close(resume)
	db, pause := postgresWithPausedRead(t, "FROM device_config_state WHERE device_id = $1", "slow", resume)
	metrics, awaitReconcile := observeUpdateReconciliation(t)
	cp := testControlPlaneWithOptions(t, Options{DB: db, Logger: jobTestLogger(), Metrics: metrics}, "slow", "ready")
	info := updateTestAgent("amd64")
	slow, _ := cp.registerUpdateAgent(t, "slow", info)
	awaitReconcile(reconcileNoop)
	ready, _ := cp.registerUpdateAgent(t, "ready", info)
	awaitReconcile(reconcileNoop)

	// Persist a target without an enqueue notification so only the sweep can
	// deliver it. The first device holds its gate while the read is paused.
	target := updateTestOffer(info, "v1.1.0")
	testutil.NoError(t, db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"ready": target}, testGenerations(t, db), cp.actor))
	pause.armed.Store(true)
	cp.reconciler.Enqueue("slow")
	receiveBefore(t, ctx, pause.started, "first device did not reach its PostgreSQL read")
	cp.reconciler.enqueueOnline()
	cp.reconciler.signal()
	readCtx, cancelRead := context.WithTimeout(ctx, 3*time.Second)
	defer cancelRead()
	envelope, payload, err := readHubFrame(readCtx, ready)
	testutil.Requiref(t, err == nil, "second device did not receive a sweep offer during the first device's read: %v", err)
	if envelope.Type != proto.KindUpdateOffer || !sameUpdate(payload.(*proto.UpdateOffer).Offer, target) {
		t.Fatalf("second device received %s: %+v", envelope.Type, payload)
	}
	select {
	case err := <-pause.ended:
		t.Fatalf("first device's read ended before the second device reconciled: %v", err)
	default:
	}

	slow.CloseRead(ctx)
	ready.CloseRead(ctx)
	closeCtx, cancelClose := context.WithTimeout(ctx, 3*time.Second)
	defer cancelClose()
	if err := cp.Close(closeCtx); err != nil {
		t.Fatalf("closing with reconciliation in flight: %v", err)
	}
	select {
	case err := <-pause.ended:
		testutil.Requiref(t, errors.Is(err, context.Canceled), "closing did not cancel the active database work: %v", err)
	default:
		t.Fatal("closing returned before the active database work finished")
	}
}
