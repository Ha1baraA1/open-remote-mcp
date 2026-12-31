package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestCancelRecoversLostCommitReply(t *testing.T) {
	s, db, transport, base, _ := fixture(t)
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	job := submitAndDispatch(t, s, ctx, "read_file")
	observer := &recordingJobObserver{}
	s.cfg.Observer = observer
	failure := errors.New("injected termination commit reply loss")
	var wrote bool
	var reads int
	s.db = &hookStore{jobStore: db,
		terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
			candidate, changed, err := db.TerminateJob(ctx, id, change)
			testutil.Requiref(t, err == nil && changed, "terminate: changed=%t err=%v", changed, err)
			wrote = true
			cancel()
			return candidate, false, failure
		},
		getJob: func(ctx context.Context, id string, result bool) (store.Job, error) {
			if wrote {
				reads++
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > proto.WriteTimeout || ctx.Err() != nil || result {
					t.Errorf("recovery context: deadline=%v present=%t err=%v result=%t", deadline, ok, ctx.Err(), result)
				}
			}
			return db.GetJob(ctx, id, result)
		},
	}
	result, err := s.Cancel(ctx, job.ID)
	if err != nil || result.Status != store.JobCancelled || reads != 1 || len(observer.jobs) != 1 {
		t.Fatalf("cancelled=%+v reads=%d observations=%+v err=%v", result, reads, observer.jobs, err)
	}
	select {
	case <-s.streams.done(job.ID):
	default:
		t.Fatal("terminal recovery did not wake waiters")
	}
	if frames := transport.snapshot(); !reflect.DeepEqual(frames, []string{"start:" + job.ID, "cancel:" + job.ID}) {
		t.Fatalf("start and cancel ordering: %v", frames)
	}
}

func TestCancelDoesNotRecoverRollbackOrInvalidActor(t *testing.T) {
	for _, scenario := range []string{"rollback", "invalid_actor"} {
		t.Run(scenario, func(t *testing.T) {
			s, db, _, ctx, _ := fixture(t)
			job := submit(t, s, ctx, "read_file").Job
			failure := errors.New("injected termination commit failure")
			observer := &recordingJobObserver{}
			s.cfg.Observer = observer
			s.db = &hookStore{jobStore: db, terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
				if scenario == "rollback" {
					candidate, err := db.GetJob(ctx, id, false)
					testutil.NoError(t, err)
					now := time.Now()
					candidate.Status, candidate.ErrorCode, candidate.FinishedAt = change.Status, change.ErrorCode, &now
					candidate.Revision++
					return candidate, false, failure
				}
				candidate, _, err := db.TerminateJob(ctx, id, change)
				testutil.Requiref(t, errors.Is(err, store.ErrInvalid) && candidate.ID == "", "invalid actor: candidate=%+v err=%v", candidate, err)
				change.Actor = nil
				if _, changed, err := db.TerminateJob(ctx, id, change); err != nil || !changed {
					t.Fatalf("concurrent cancellation: changed=%t err=%v", changed, err)
				}
				return candidate, false, err
			}}
			var err error
			if scenario == "rollback" {
				_, err = s.Cancel(ctx, job.ID)
			} else {
				_, err = s.UserCancelForActor(ctx, store.Actor{UserID: job.OwnerUserID, SessionHash: "invalid", SessionEpoch: 1}, job.ID)
				failure = store.ErrInvalid
			}
			if !errors.Is(err, failure) || len(observer.jobs) != 0 {
				t.Fatalf("unconfirmed cancellation err=%v observations=%+v", err, observer.jobs)
			}
		})
	}
}

func TestSubmitRecoversLostCommitReply(t *testing.T) {
	for _, scenario := range []string{"queued", "finished", "missing", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			s, db, _, ctx, _ := fixture(t)
			s.cfg.OnActiveJobs = func(ActiveJobCounts) {}
			failure := errors.New("injected creation commit reply loss")
			var candidate store.Job
			var writes, reads int
			s.db = &hookStore{jobStore: db,
				createJob: func(ctx context.Context, job store.Job, opts store.JobCreateOptions) (store.Job, device.PolicyDecision, error) {
					writes++
					created, decision, err := db.CreateJob(ctx, job, opts)
					testutil.NoError(t, err)
					candidate = created
					if scenario == "finished" || scenario == "revoked" {
						if _, err := db.StartJob(ctx, created.ID, created.DeviceID, 1); err != nil {
							t.Fatal(err)
						}
						raw := json.RawMessage(`{"secret":"private result"}`)
						_, changed, err := db.CompleteJob(ctx, created.ID, store.JobCompletion{OwnerUserID: created.OwnerUserID,
							DeviceID: created.DeviceID, DeviceTokenHash: created.DeviceTokenHash, Status: store.JobSucceeded,
							ResultJSON: raw, ResultBytes: int64(len(raw))})
						testutil.Requiref(t, err == nil && changed, "complete: changed=%t err=%v", changed, err)
					}
					if scenario == "revoked" {
						revokeTestGrant(t, db, ctx)
					}
					return created, decision, failure
				},
				getJob: func(ctx context.Context, id string, result bool) (store.Job, error) {
					reads++
					if scenario == "missing" {
						return store.Job{}, store.ErrNotFound
					}
					return db.GetJob(ctx, id, result)
				},
			}
			wait := 0
			if scenario == "revoked" {
				wait = 1
			}
			view, err := s.Submit(ctx, fixtureTarget(ctx), "read_file", json.RawMessage(`{}`), 30, wait)
			if scenario == "missing" || scenario == "revoked" {
				want := failure
				if scenario == "revoked" {
					want = ErrUnauthorized
				}
				testutil.Requiref(t, errors.Is(err, want) && len(view.Job.ResultJSON) == 0, "creation err=%v view=%+v", err, view)
				return
			}
			want := store.JobQueued
			if scenario == "finished" {
				want = store.JobSucceeded
			}
			if err != nil || view.Job.ID != candidate.ID || view.Job.Status != want || writes != 1 || reads != 1 || len(view.Job.ResultJSON) != 0 {
				t.Fatalf("creation result=%+v writes=%d reads=%d err=%v", view.Job, writes, reads, err)
			}
			if scenario == "finished" {
				select {
				case <-s.streams.done(candidate.ID):
				default:
					t.Fatal("finished creation did not close the stream")
				}
				if len(s.streams.activeJobs) != 0 {
					t.Fatalf("finished creation activated stream: %+v", s.streams.activeJobs)
				}
			}
		})
	}
}
