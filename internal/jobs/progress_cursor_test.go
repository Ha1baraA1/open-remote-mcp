package jobs

import (
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestPersonalProgressDistinguishesEvictionFromServiceRestart(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	before, transport, ctx := fixtureWithDB(t, db)
	submitKey := func(s *Service) View {
		t.Helper()
		view, err := s.SubmitWithOptions(ctx, fixtureTarget(ctx), "read_file", nil, SubmitOptions{TimeoutSeconds: 30, IdempotencyKey: "evicted"})
		testutil.NoError(t, err)
		return view
	}
	created := submitKey(before)
	job := created.Job
	testutil.NoError(t, before.dispatchQueued(ctx))
	read := func(s *Service, cursor ProgressCursor) View {
		t.Helper()
		view, err := s.UserGet(ctx, job.OwnerUserID, job.ID, cursor, true)
		testutil.NoError(t, err)
		return view
	}
	before.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stdout", Chunk: "first"})
	before.JobProgress(job.DeviceID, job.OwnerUserID, 1, job.ID, proto.JobProgress{Stream: "stderr", Chunk: "before restart"})
	first := read(before, ProgressCursor{})
	wantBefore := []Event{
		{Seq: 1, Stream: "stdout", Chunk: "first"},
		{Seq: 2, Stream: "stderr", Chunk: "before restart"},
	}
	if first.StreamGeneration == "" || first.StreamGeneration != created.StreamGeneration ||
		created.LastSeq != 0 || first.LastSeq != 2 || !slices.Equal(first.Events, wantBefore) {
		t.Fatalf("initial progress: created=%d view=%+v", created.LastSeq, first)
	}
	if delta := read(before, ProgressCursor{Generation: first.StreamGeneration, Seq: 1}); delta.EventsTruncated ||
		delta.LastSeq != 2 || !slices.Equal(delta.Events, wantBefore[1:]) {
		t.Fatalf("incremental progress: %+v", delta)
	}
	testutil.NoError(t, before.Close())

	after := NewService(db, transport, before.cfg)
	testutil.NoError(t, after.Recover(ctx))
	info := device.Info{ID: job.DeviceID, OwnerUserID: job.OwnerUserID}
	cancel, ack, err := after.JobConnected(ctx, job.DeviceID, transport.hash, 2, info, []string{job.ID}, nil)
	testutil.Requiref(t, err == nil && len(cancel) == 0 && len(ack) == 0, "reconnect: cancel=%v ack=%v err=%v", cancel, ack, err)
	after.JobProgress(job.DeviceID, job.OwnerUserID, 2, job.ID, proto.JobProgress{Stream: "stderr", Chunk: "after restart"})
	current := read(after, ProgressCursor{})
	// Recover, orphan transition, and reconnect each allocate one gap sequence (1..3)
	// in the new Service instance before the first post-restart chunk receives seq 4.
	if current.StreamGeneration == "" || current.StreamGeneration == first.StreamGeneration ||
		current.LastSeq != 4 || !slices.Equal(current.Events, []Event{{Seq: 4, Stream: "stderr", Chunk: "after restart"}}) {
		t.Fatalf("restart did not start a fresh compact sequence and generation: %+v", current)
	}
	// Sequence numbers start at 1 per Service instance and overlap across restarts.
	oldCursor := ProgressCursor{Generation: first.StreamGeneration, Seq: current.LastSeq}
	stale := read(after, oldCursor)
	if !stale.EventsTruncated || !slices.Equal(stale.Events, current.Events) {
		t.Fatalf("obsolete cursor skipped available progress: %+v", stale)
	}
	cursor := ProgressCursor{Generation: current.StreamGeneration, Seq: current.LastSeq}
	if matched := read(after, cursor); matched.EventsTruncated || len(matched.Events) != 0 {
		t.Fatalf("current cursor repeated already delivered progress: %+v", matched)
	}
	after.JobProgress(job.DeviceID, job.OwnerUserID, 2, job.ID, proto.JobProgress{Stream: "stderr", Chunk: "later"})
	wantAfter := []Event{
		{Seq: 4, Stream: "stderr", Chunk: "after restart"},
		{Seq: 5, Stream: "stderr", Chunk: "later"},
	}
	start := time.Now()
	mcp, err := after.GetForMCP(ctx, job.ID, GetOptions{Cursor: oldCursor, WaitSeconds: 2}, func(string) bool { return false })
	if err != nil || time.Since(start) >= time.Second || !mcp.EventsTruncated ||
		mcp.LastSeq != 5 || !slices.Equal(mcp.Events, wantAfter) || mcp.StreamGeneration != current.StreamGeneration {
		t.Fatalf("obsolete MCP cursor skipped available progress or blocked: elapsed=%s view=%+v err=%v", time.Since(start), mcp, err)
	}
	// Omitting stream_generation still resets an ahead-of-stream cursor without waiting.
	aheadCursor := ProgressCursor{Seq: mcp.LastSeq + 1}
	if ahead := read(after, aheadCursor); !ahead.EventsTruncated || ahead.LastSeq != 5 || !slices.Equal(ahead.Events, wantAfter) {
		t.Fatalf("ahead personal cursor without generation did not reset: %+v", ahead)
	}
	start = time.Now()
	aheadMCP, err := after.GetForMCP(ctx, job.ID, GetOptions{Cursor: aheadCursor, WaitSeconds: 2}, func(string) bool { return false })
	if err != nil || time.Since(start) >= time.Second || !aheadMCP.EventsTruncated ||
		aheadMCP.LastSeq != 5 || !slices.Equal(aheadMCP.Events, wantAfter) || aheadMCP.StreamGeneration != current.StreamGeneration {
		t.Fatalf("ahead MCP cursor without generation did not reset immediately: elapsed=%s view=%+v err=%v", time.Since(start), aheadMCP, err)
	}
	if row, err := after.UserCancel(ctx, job.OwnerUserID, job.ID); err != nil || row.Status != store.JobCancelled {
		t.Fatalf("cancel: status=%s err=%v", row.Status, err)
	}
	after.streams.cleanup(time.Now().Add(streamRetention))
	evicted := read(after, cursor)
	if evicted.StreamGeneration != cursor.Generation || !evicted.EventsTruncated || evicted.LastSeq != 0 || len(evicted.Events) != 0 ||
		evicted.Job.Status != store.JobCancelled || len(evicted.Job.ResultJSON) != 0 {
		t.Fatalf("evicted stream: %+v", evicted)
	}
	if retry := submitKey(after); retry.Job.ID != job.ID || !retry.EventsTruncated || after.streams.done(job.ID) != nil {
		t.Fatalf("idempotent retry recreated evicted progress for %s", job.ID)
	}
}
