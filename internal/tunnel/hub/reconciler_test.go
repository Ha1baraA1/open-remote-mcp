package hub

import (
	"context"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func reconcileTestSession(ctx context.Context, id string, epoch uint64) *Session {
	return &Session{Channel: &proto.Channel{Ctx: ctx}, Device: DeviceRef{ID: id}, Epoch: epoch}
}

func TestReconcilerCoalescesNotificationsAndSweeps(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		registry := newRegistry()
		registry.live["sweep"] = reconcileTestSession(ctx, "sweep", 1)
		retired, retire := context.WithCancel(ctx)
		retire()
		registry.live["retired"] = reconcileTestSession(retired, "retired", 2)
		r := newReconciler(registry, nil, nil, nil, MetricsHooks{})
		type visit struct {
			id    string
			sweep bool
		}
		seen := make(chan visit, 10)

		r.Enqueue("first")
		r.Enqueue("first")
		go r.runLoop(ctx, r.enqueueOnline, func(_ context.Context, id string, trigger reconcileTrigger) {
			seen <- visit{id, trigger.sweep}
			if id == "first" {
				r.Enqueue("next")
			}
		})
		synctest.Wait()
		for _, want := range []string{"first", "next"} {
			select {
			case got := <-seen:
				testutil.Requiref(t, got.id == want && !got.sweep, "reconciled %+v, want an ordinary visit for %q", got, want)
			default:
				t.Fatalf("missing reconciliation for %q", want)
			}
		}
		testutil.Require(t, len(seen) == 0, "duplicate notification was not coalesced")

		time.Sleep(59 * time.Second)
		synctest.Wait()
		testutil.Require(t, len(seen) == 0, "full reconciliation ran before 60 seconds")
		time.Sleep(time.Second)
		synctest.Wait()
		testutil.Require(t, len(seen) == 1 && <-seen == (visit{"sweep", true}), "full reconciliation did not visit exactly the live device at 60 seconds")
	})
}

func TestReconcilerCoalescesWhileDeviceInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		registry := newRegistry()
		registry.live["slow"] = reconcileTestSession(ctx, "slow", 1)
		r := newReconciler(registry, nil, nil, nil, MetricsHooks{})
		seen := make(chan reconcileWork, 10)
		release := make(chan struct{})
		canceled, stopped := make(chan struct{}), make(chan struct{})
		finish := make(chan struct{}, 1)
		defer close(finish)
		r.Enqueue("slow")
		go func() {
			defer close(stopped)
			r.runLoop(ctx, r.enqueueOnline, func(ctx context.Context, id string, trigger reconcileTrigger) {
				seen <- reconcileWork{id, trigger}
				if id != "slow" {
					return
				}
				if trigger.sweep {
					<-ctx.Done()
					close(canceled)
					<-finish
					return
				}
				select {
				case <-release:
				case <-ctx.Done():
				}
			})
		}()
		expect := func(want reconcileWork) {
			t.Helper()
			synctest.Wait()
			if len(seen) != 1 {
				t.Fatalf("got %d visits, want one for %+v", len(seen), want)
			}
			if got := <-seen; got != want {
				t.Fatalf("got visit %+v, want %+v", got, want)
			}
		}
		expect(reconcileWork{id: "slow"})
		r.Enqueue("slow")
		r.enqueueOnline()
		r.Enqueue("slow")
		r.Enqueue("ready")
		expect(reconcileWork{id: "ready"})
		close(release)
		expect(reconcileWork{id: "slow", trigger: reconcileTrigger{sweep: true}})
		cancel()
		synctest.Wait()
		select {
		case <-canceled:
		default:
			t.Fatal("worker did not receive cancellation")
		}
		select {
		case <-stopped:
			t.Fatal("reconciler returned before its worker")
		default:
		}
		finish <- struct{}{}
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("reconciler did not stop")
		}
	})
}

func TestReconcilerBoundsConcurrentGateWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		registry := newRegistry()
		gates := &deviceLocker{}
		r := newReconciler(registry, gates, nil, nil, MetricsHooks{})
		for i := range reconcileWorkers {
			id := "busy-" + strconv.Itoa(i)
			registry.live[id] = reconcileTestSession(ctx, id, 1)
			unlock, err := gates.Lock(ctx, id)
			testutil.NoError(t, err)
			t.Cleanup(unlock)
			r.retryConfig(id, 1, reconcileBusy)
		}
		started := make(chan string, 2*reconcileWorkers)
		ended := make(chan string, 2*reconcileWorkers)
		ready := make(chan struct{})
		go r.runLoop(ctx, r.enqueueOnline, func(ctx context.Context, id string, trigger reconcileTrigger) {
			if id == "ready" {
				close(ready)
				return
			}
			started <- id
			r.reconcile(ctx, id, trigger)
			ended <- id
		})
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if len(started) != reconcileWorkers {
			t.Fatalf("started %d gate waits, want %d", len(started), reconcileWorkers)
		}
		r.Enqueue("ready")
		time.Sleep(reconcileGateTimeout - time.Nanosecond)
		synctest.Wait()
		select {
		case <-ready:
			t.Fatal("started work while every slot was waiting for a gate")
		default:
		}
		testutil.Require(t, len(ended) == 0, "gate wait expired before its deadline")
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		select {
		case <-ready:
		default:
			t.Fatal("gate wait did not give up a slot at its deadline")
		}
		if len(ended) != reconcileWorkers {
			t.Fatalf("ended %d gate waits, want %d", len(ended), reconcileWorkers)
		}
		time.Sleep(2 * reconcileGateTimeout)
		synctest.Wait()
		testutil.Require(t, len(started) == reconcileWorkers, "expired gate wait started another timer-only visit")
	})
}

func TestReconcilerKeepsConfigurationBackoffAcrossOtherTriggers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const id, epoch = "agent", 1
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		registry := newRegistry()
		registry.live[id] = reconcileTestSession(ctx, id, epoch)
		retries := make(chan string, 10)
		r := newReconciler(registry, nil, nil, nil, MetricsHooks{
			OnReconcileRetry: func(kind, reason string) { retries <- kind + "/" + reason },
		})
		type visit struct {
			sweep       bool
			retryEpoch  uint64
			configReady bool
		}
		seen := make(chan visit, 10)
		r.retryConfig(id, epoch, reconcileBusy)
		r.retryConfig(id, epoch, reconcileBusy)
		r.Enqueue(id)
		go r.runLoop(ctx, r.enqueueOnline, func(_ context.Context, deviceID string, trigger reconcileTrigger) {
			ready := r.configReady(deviceID, epoch, trigger.sweep, time.Now())
			seen <- visit{trigger.sweep, trigger.retryEpoch, ready}
			if ready && !trigger.sweep {
				r.retryConfig(deviceID, epoch, reconcileUnavailable)
			}
		})

		expect := func(want visit) {
			t.Helper()
			synctest.Wait()
			select {
			case got := <-seen:
				testutil.Requiref(t, got == want, "got visit %+v, want %+v", got, want)
			default:
				t.Fatalf("missing visit %+v", want)
			}
			testutil.Require(t, len(seen) == 0, "unexpected extra reconciliation")
		}

		expect(visit{})
		time.Sleep(4 * time.Second)
		synctest.Wait()
		testutil.Require(t, len(seen) == 0, "retry ran before the initial backoff expired")
		time.Sleep(time.Second) // 5s: first retry.
		expect(visit{retryEpoch: epoch, configReady: true})
		time.Sleep(15 * time.Second) // 20s: second retry.
		expect(visit{retryEpoch: epoch, configReady: true})
		time.Sleep(40 * time.Second) // 60s: sweep still observes the pending retry.
		expect(visit{sweep: true})
		time.Sleep(5 * time.Second) // 65s: third retry exhausts the short backoff.
		expect(visit{retryEpoch: epoch, configReady: true})
		r.Enqueue(id)
		expect(visit{})
		time.Sleep(55 * time.Second) // 120s: full reconciliation resumes delivery.
		expect(visit{sweep: true, configReady: true})
		for _, want := range []string{"config/busy", "config/unavailable", "config/unavailable"} {
			select {
			case got := <-retries:
				testutil.Requiref(t, got == want, "retry metric %q, want %q", got, want)
			default:
				t.Fatalf("missing retry metric %q", want)
			}
		}
		testutil.Require(t, len(retries) == 0, "reported more than three scheduled retries")
	})
}

func TestReconcilerRetryStateStaysWithConnection(t *testing.T) {
	ctx := t.Context()
	registry := newRegistry()
	registry.live["agent"] = reconcileTestSession(ctx, "agent", 1)
	r := newReconciler(registry, &deviceLocker{}, nil, nil, MetricsHooks{})
	r.retryConfig("agent", 1, reconcileBusy)
	registry.live["agent"] = reconcileTestSession(ctx, "agent", 2)
	testutil.Require(t, r.configReady("agent", 2, false, time.Now()), "old retry delay blocked a replacement connection")
	old, _ := r.take(time.Now().Add(time.Minute), nil, 1)
	testutil.Requiref(t, len(old) == 1 && old[0].id == "agent" && old[0].trigger.retryEpoch == 1, "missing timer work from the first connection: %+v", old)
	r.retryConfig("agent", 2, reconcileUnavailable)
	r.retryConfig("agent", 1, reconcileBusy)
	// This must discard the timer work before calling either controller.
	r.reconcile(ctx, "agent", old[0].trigger)

	work, _ := r.take(time.Now().Add(time.Minute), nil, 1)
	if len(work) != 1 || work[0].id != "agent" || work[0].trigger.retryEpoch != 2 {
		t.Fatalf("stale retry or disconnect replaced the active retry: %+v", work)
	}
	r.Forget("agent", 2)
	work, deadline := r.take(time.Now().Add(time.Minute), nil, 1)
	testutil.Requiref(t, len(work) == 0 && deadline.IsZero(), "disconnect left work for the retired connection: %+v %s", work, deadline)
}

func TestReconcilerVisitsUpdateWhileConfigurationBacksOff(t *testing.T) {
	ctx := t.Context()
	registry := newRegistry()
	registry.live["agent"] = reconcileTestSession(ctx, "agent", 1)
	var outcomes []string
	r := newReconciler(registry, &deviceLocker{}, &ConfigController{}, &UpdateController{}, MetricsHooks{
		OnReconcile: func(kind, outcome string) { outcomes = append(outcomes, kind+"/"+outcome) },
	})
	r.retryConfig("agent", 1, reconcileBusy)
	r.reconcile(ctx, "agent", reconcileTrigger{})
	testutil.Requiref(t, len(outcomes) == 1 && outcomes[0] == "update/noop", "reconciliation during configuration backoff = %v, want update/noop", outcomes)
}
