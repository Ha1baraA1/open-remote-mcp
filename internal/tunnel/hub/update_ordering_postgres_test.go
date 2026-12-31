package hub

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestUpdateTargetWriteWaitsForReadyReadAndEnqueuePostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	readCtx, resumeRead := context.WithCancel(ctx)
	defer resumeRead()
	db, pause := postgresWithPausedRead(t, "agent_update_json FROM devices WHERE id = $1 AND EXISTS", "pc", readCtx.Done())
	metrics, awaitReconcile := observeUpdateReconciliation(t)
	cp := testControlPlaneWithOptions(t, Options{DB: db, Logger: jobTestLogger(), Metrics: metrics}, "pc")
	info := updateTestAgent("amd64")
	conn, _ := cp.registerUpdateAgent(t, "pc", info)
	awaitReconcile(reconcileNoop)
	updates := cp.UpdateService()
	target := updateTestOffer(info, "v1.1.0")
	if err := updates.SetTargets(ctx, map[string]*agentrelease.Offer{"pc": target}, testGenerations(t, db), cp.actor); err != nil {
		t.Fatal(err)
	}
	awaitReconcile(reconcileDelivered)
	offer := readUpdateTestFrame(t, conn, proto.KindUpdateOffer).(*proto.UpdateOffer)
	step := proto.UpdateStep{Revision: offer.Revision}
	writeTestFrame(t, conn, proto.KindUpdatePrepared, "", step)
	readUpdateTestFrame(t, conn, proto.KindUpdateDrain)
	// Pause after PostgreSQL returned the ready handler's final target read,
	// so the clear competes with commit admission and has its own connection.
	pause.armed.Store(true)
	writeTestFrame(t, conn, proto.KindUpdateReady, "", step)
	receiveBefore(t, ctx, pause.started, "ready handler did not read the target")
	clearCtx, cancelClear := context.WithTimeout(ctx, time.Second)
	defer cancelClear()
	if err := updates.SetTargets(clearCtx, map[string]*agentrelease.Offer{"pc": nil}, testGenerations(t, db), cp.actor); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("target clear completed before commit admission: %v", err)
	}
	row, err := db.Device(ctx, "pc")
	if err != nil || !sameUpdate(row.AgentUpdate, target) {
		t.Fatalf("target changed while the ready handler held its read: %+v, %v", row.AgentUpdate, err)
	}
	resumeRead()
	commit := readUpdateTestFrame(t, conn, proto.KindUpdateCommit).(*proto.UpdateStep)
	if *commit != step {
		t.Fatalf("committed activation differs from ready: revision %d, want %d", commit.Revision, step.Revision)
	}
}
