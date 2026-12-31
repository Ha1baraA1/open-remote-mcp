package jobs

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestCoalescedJobNotificationsStillInvalidateApprovals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		release := make(chan struct{})
		var events []JobEvent
		service := &Service{ctx: ctx, cfg: Config{OnJobEvent: func(event JobEvent) {
			if event.JobID == "blocker" {
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			events = append(events, event)
		}}}
		service.startJobHooks()
		defer func() {
			cancel()
			service.wg.Wait()
		}()
		service.publishJob(store.Job{ID: "blocker", DeviceID: "pc", OwnerUserID: "alice", Status: store.JobQueued})
		synctest.Wait()

		job := store.Job{ID: "job", DeviceID: "other-pc", OwnerUserID: "bob", Status: store.JobPendingApproval, ApprovalExpiresAt: new(time.Now().Add(time.Minute))}
		service.publishJob(job)
		job.Status = store.JobCancelled
		job.Revision++
		service.publishJob(job)
		close(release)
		synctest.Wait()

		want := JobEvent{JobID: job.ID, OwnerUserID: job.OwnerUserID, Status: job.Status, ApprovalChanged: true}
		testutil.Requiref(t, len(events) == 2 && events[1] == want, "coalesced terminal hint: got %+v, want %+v after the blocker", events, want)
	})
}

func TestJobNotificationsConvergeAfterSlowConsumer(t *testing.T) {
	db := openFlowStore(t)
	seedJobStore(t, db)
	service, _, alice := fixtureWithDB(t, db)
	bob := anotherUser(t, db)
	bobCall := testGrantForUser(t, db, bob, "bob-grant")
	if _, err := db.CreateDeviceOwned(t.Context(), "bob-pc", "private", bob.ID); err != nil {
		t.Fatal(err)
	}
	bobCall = context.WithValue(bobCall, testTargetKey{}, resolveTarget(t, db, bobCall, "bob-pc"))
	owners := []context.Context{alice, bobCall}
	testutil.NoError(t, db.SetToolPolicies(t.Context(), "*", map[string]string{"write_file": "ask"}))
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	entered, release := make(chan struct{}), make(chan struct{})
	const burst = limits.JobActiveCount + 16
	var calls, resyncs atomic.Int32
	counts := make(chan ActiveJobCounts, 16)
	service.cfg.OnJobEvent = func(event JobEvent) {
		if event == (JobEvent{Resync: true}) {
			resyncs.Add(1)
		}
		if calls.Add(1) == 1 {
			close(entered)
			select {
			case <-ctx.Done():
			case <-release:
			}
		}
	}
	service.cfg.OnActiveJobs = func(snapshot ActiveJobCounts) { counts <- snapshot }
	observer := &recordingJobObserver{}
	service.cfg.Observer = observer
	if err := service.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	submit(t, service, alice, "write_file")
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("notification consumer did not enter the first event")
	}
	var finished [2]string
	for i := range burst {
		index := i % len(owners)
		job := submit(t, service, owners[index], "write_file").Job
		cancelled, err := service.Cancel(owners[index], job.ID)
		if err != nil || cancelled.Status != store.JobCancelled {
			t.Fatalf("cancel job: status=%s, err=%v", cancelled.Status, err)
		}
		finished[index] = job.ID
	}
	submit(t, service, bobCall, "write_file")
	close(release)

	for got := (ActiveJobCounts{}); got != (ActiveJobCounts{PendingApproval: 2, PendingHuman: 2}); {
		select {
		case got = <-counts:
		case <-ctx.Done():
			t.Fatal("active counts did not converge")
		}
	}
	if got := calls.Load(); got > limits.JobActiveCount+2 {
		t.Errorf("slow hook received %d calls for %d completed jobs", got, burst)
	}
	if got := resyncs.Load(); got != 1 {
		t.Errorf("slow hook received %d generic resyncs, want 1", got)
	}
	if got := len(observer.jobs); got != burst {
		t.Errorf("observed %d terminal jobs, want %d", got, burst)
	}
	for i, owner := range owners {
		job, err := service.Get(owner, finished[i], 0, false)
		if err != nil || job.Job.Status != store.JobCancelled {
			t.Fatalf("owner %d terminal outcome: status=%s, err=%v", i, job.Job.Status, err)
		}
		if _, err := service.Get(owner, finished[1-i], 0, false); !errors.Is(err, ErrNotFound) {
			t.Fatalf("owner %d obtained another user's job: %v", i, err)
		}
		count, err := service.PendingCountForUser(ctx, device.CallInfoFrom(owner).OwnerUserID)
		testutil.Requiref(t, err == nil && count == 1, "owner %d pending count: %d, err=%v", i, count, err)
	}
}
