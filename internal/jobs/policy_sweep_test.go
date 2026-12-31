package jobs

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type sweepGateTransport struct {
	Transport
	wait func(context.Context) error
}

func (t *sweepGateTransport) CancelJob(ctx context.Context, deviceID, owner, id string, prepare func(context.Context) (bool, error)) error {
	if err := t.wait(ctx); err != nil {
		return err
	}
	return t.Transport.CancelJob(ctx, deviceID, owner, id, prepare)
}

func TestSweepRechecksPolicyAtTerminalWrite(t *testing.T) {
	for _, scenario := range []struct {
		name  string
		retry bool
	}{{name: "device gate"}, {name: "new revision", retry: true}} {
		t.Run(scenario.name, func(t *testing.T) {
			db := openFlowStore(t)
			seedJobStore(t, db)
			service, transport, callCtx := fixtureWithDB(t, db)
			ctx, cancel := context.WithTimeout(callCtx, 5*time.Second)
			var workers sync.WaitGroup
			defer func() {
				cancel()
				workers.Wait()
			}()
			job := submit(t, service, ctx, "read_file").Job
			testutil.NoError(t, service.dispatchQueued(ctx))
			running, err := db.GetJob(ctx, job.ID, false)
			testutil.Requiref(t, err == nil && running.Status == store.JobRunning, "before sweep: %+v, %v", running, err)
			deny := map[string]string{"read_file": "deny"}
			allow := map[string]string{"read_file": "allow"}
			testutil.NoError(t, db.SetToolPolicies(ctx, job.DeviceID, deny))
			reached, release := make(chan struct{}), make(chan struct{})
			service.transport = &sweepGateTransport{Transport: transport, wait: func(ctx context.Context) error {
				close(reached)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-release:
					return nil
				}
			}}
			wantStatus := store.JobRunning
			if scenario.retry {
				wantStatus = store.JobOrphaned
				// Restore the policy after the failed CAS sees a newer revision.
				restored := false
				service.db = &hookStore{jobStore: db, getJob: func(ctx context.Context, id string, includeResult bool) (store.Job, error) {
					current, err := db.GetJob(ctx, id, includeResult)
					if err == nil && !restored && id == job.ID && current.Status == store.JobOrphaned {
						err = db.SetToolPolicies(ctx, job.DeviceID, allow)
						restored = err == nil
					}
					return current, err
				}}
			}
			done := make(chan error, 1)
			workers.Go(func() { done <- service.scan(ctx) })
			select {
			case <-reached:
			case err := <-done:
				t.Fatalf("scan bypassed the cancellation gate: %v", err)
			case <-ctx.Done():
				t.Fatal("scan did not reach the cancellation gate")
			}
			if scenario.retry {
				if changed, err := db.MarkJobOrphaned(ctx, job.ID, running.Revision); err != nil || !changed {
					t.Fatalf("advance job revision: changed=%t, err=%v", changed, err)
				}
			} else if err := db.SetToolPolicies(ctx, job.DeviceID, allow); err != nil {
				t.Fatal(err)
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			service.db, service.transport = db, transport
			view, err := service.Get(ctx, job.ID, 0, false)
			if err != nil || view.Job.Status != wantStatus {
				t.Fatalf("restored policy: status=%s, code=%s, err=%v, want %s", view.Job.Status, view.Job.ErrorCode, err, wantStatus)
			}
			if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + job.ID}) {
				t.Fatalf("restored policy sent a cancel: %v", got)
			}

			testutil.NoError(t, db.SetToolPolicies(ctx, job.DeviceID, deny))
			testutil.NoError(t, service.RecheckPolicies(ctx, job.DeviceID, deny))
			view, err = service.Get(ctx, job.ID, 0, false)
			if err != nil || view.Job.Status != store.JobCancelled || view.Job.ErrorCode != "policy_changed" {
				t.Fatalf("persisting denial: status=%s, code=%s, err=%v", view.Job.Status, view.Job.ErrorCode, err)
			}
			if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + job.ID, "cancel:" + job.ID}) {
				t.Fatalf("persisting denial did not send a cancel: %v", got)
			}
		})
	}
}
