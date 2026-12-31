package authlimit_test

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/authlimit"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func fixedClock(now time.Time) func() time.Time {
	return func() time.Time { return now }
}

func TestLimiterSamplesClockInChargeOrder(t *testing.T) {
	limiter := authlimit.New(authlimit.Dimension{Limit: 1, Window: time.Minute})
	start := time.Now()
	firstSampling, unblockFirst := make(chan struct{}), make(chan struct{})
	first, second := make(chan authlimit.Decision, 1), make(chan authlimit.Decision, 1)
	go func() {
		first <- limiter.Allow(func() time.Time {
			close(firstSampling)
			<-unblockFirst
			return start
		})
	}()
	<-firstSampling
	secondSampling := make(chan struct{})
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		second <- limiter.Allow(func() time.Time {
			close(secondSampling)
			return start.Add(time.Millisecond)
		})
	}()
	<-secondStarted
	select {
	case <-secondSampling:
		t.Error("a concurrent request sampled the clock before the earlier charge")
	case <-time.After(25 * time.Millisecond):
	}
	close(unblockFirst)
	if a, b := <-first, <-second; !a.Allowed || b.Allowed {
		t.Fatalf("decisions in sampling order = %+v, %+v", a, b)
	}
}

func TestLimiterChargesAllDimensionsAtomically(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(
		authlimit.Dimension{Limit: 3, Window: 3 * time.Second},
		authlimit.Dimension{Name: "ip", Limit: 1, Window: 3 * time.Second},
		authlimit.Dimension{Name: "account", Limit: 1, Window: 3 * time.Second},
	)
	for _, step := range []struct {
		ip, account, rejectedBy string
	}{
		{ip: "ip-1", account: "account-1"},
		{ip: "ip-1", account: "account-2", rejectedBy: "ip"},
		{ip: "ip-2", account: "account-1", rejectedBy: "account"},
		{ip: "ip-2", account: "account-2"},
		{ip: "ip-3", account: "account-3"},
		{ip: "ip-4", account: "account-4", rejectedBy: "global"},
	} {
		decision := limiter.Allow(fixedClock(now), step.ip, step.account)
		if decision.Allowed != (step.rejectedBy == "") || decision.Dimension != step.rejectedBy {
			t.Fatalf("Allow(%q, %q) = %+v, want rejecting dimension %q", step.ip, step.account, decision, step.rejectedBy)
		}
	}
}

func TestLimiterRetryAfterCoversEveryDimension(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(
		authlimit.Dimension{Limit: 1, Window: 500 * time.Millisecond},
		authlimit.Dimension{Name: "ip", Limit: 1, Window: 3500 * time.Millisecond},
	)
	testutil.Require(t, limiter.Allow(fixedClock(now), "ip-1").Allowed, "first request rejected")
	if decision := limiter.Allow(fixedClock(now), "ip-1"); decision.Allowed || decision.RetryAfter != 4*time.Second {
		t.Fatalf("repeated request = %+v, want a 4s retry", decision)
	}
	if decision := limiter.Allow(fixedClock(now), "ip-2"); decision.Allowed || decision.RetryAfter != time.Second {
		t.Fatalf("different IP request = %+v, want a 1s retry", decision)
	}
	testutil.Require(t, limiter.Allow(fixedClock(now.Add(3500*time.Millisecond)), "ip-1").Allowed, "recovered dimension rejected the request")
}

func TestLimiterClockRollback(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(authlimit.Dimension{Limit: 2, Window: 2 * time.Second})
	for _, at := range []time.Time{now, now.Add(-time.Second)} {
		testutil.Requiref(t, limiter.Allow(fixedClock(at)).Allowed && limiter.Allow(fixedClock(at)).Allowed, "burst prematurely exhausted at %v", at)
		testutil.Requiref(t, !limiter.Allow(fixedClock(at)).Allowed, "burst limit bypassed at %v", at)
	}
}

func TestLimiterSharesOverflowAndThrottlesSweeps(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(authlimit.Dimension{Limit: 100},
		authlimit.Dimension{Name: "ip", Limit: 1, Window: 2 * time.Second, MaxBuckets: 1})
	var rejected string
	limiter.SetOnReject(func(dimension string) { rejected = dimension })
	for _, step := range []struct {
		at         time.Duration
		key        string
		rejectedBy string
	}{
		{key: "kept"},
		{key: "overflow-1", at: time.Second},
		{key: "kept", at: time.Second, rejectedBy: "ip"},
		{key: "overflow-2", at: 2 * time.Second, rejectedBy: "overflow"},
		{key: "reclaimed", at: 6 * time.Second},
		{key: "reclaimed", at: 6 * time.Second, rejectedBy: "ip"},
	} {
		rejected = ""
		decision := limiter.Allow(fixedClock(now.Add(step.at)), step.key)
		if decision.Allowed != (step.rejectedBy == "") || decision.Dimension != step.rejectedBy || rejected != step.rejectedBy {
			t.Fatalf("Allow(%v, %q) = %+v, callback %q, want rejecting dimension %q", step.at, step.key, decision, rejected, step.rejectedBy)
		}
	}
}

func TestLimiterReportsOverflowEvenWithGlobalRejection(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(authlimit.Dimension{Limit: 2, Window: 2 * time.Second},
		authlimit.Dimension{Name: "ip", Limit: 1, Window: 2 * time.Second, MaxBuckets: 1})
	if !limiter.Allow(fixedClock(now), "kept").Allowed || !limiter.Allow(fixedClock(now), "overflow-1").Allowed {
		t.Fatal("initial allowances rejected")
	}
	if decision := limiter.Allow(fixedClock(now), "overflow-2"); decision.Allowed || decision.Dimension != "overflow" || decision.RetryAfter != 2*time.Second {
		t.Fatalf("decision = %+v, want overflow with a 2s retry", decision)
	}
}

func TestLimiterDoesNotRemoveRecoveredBucketsOnRejection(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(authlimit.Dimension{Limit: 100},
		authlimit.Dimension{Name: "ip", Limit: 1, Window: 9 * time.Second, MaxBuckets: 1},
		authlimit.Dimension{Name: "account", Limit: 1, Window: 20 * time.Second})
	if !limiter.Allow(fixedClock(now), "kept", "account-1").Allowed ||
		!limiter.Allow(fixedClock(now.Add(time.Second)), "overflow", "account-2").Allowed {
		t.Fatal("initial allowances rejected")
	}
	if decision := limiter.Allow(fixedClock(now.Add(9*time.Second)), "new", "account-2"); decision.Allowed || decision.Dimension != "account" {
		t.Fatalf("decision = %+v, want account rejection after checking recovered IP buckets", decision)
	}
	if decision := limiter.Allow(fixedClock(now.Add(8*time.Second)), "kept", "account-3"); decision.Allowed || decision.Dimension != "ip" {
		t.Fatalf("decision = %+v, want the original IP allowance after clock rollback", decision)
	}
}

func TestLimiterNormalizesKeys(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(authlimit.Dimension{Limit: 100},
		authlimit.Dimension{Name: "account", Limit: 1, MaxKeyLen: 4, FoldASCII: true})
	for _, step := range []struct {
		key     string
		allowed bool
	}{
		{key: "AbÉ", allowed: true},
		{key: "aBÉ", allowed: false},
		{key: "abé", allowed: true},
		{key: "", allowed: true},
		{key: "longer", allowed: false},
	} {
		if decision := limiter.Allow(fixedClock(now), step.key); decision.Allowed != step.allowed {
			t.Fatalf("Allow(%q) = %+v, want Allowed %t", step.key, decision, step.allowed)
		}
	}
}

func TestLimiterConcurrentRequestsShareAllowance(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	limiter := authlimit.New(authlimit.Dimension{Limit: 100},
		authlimit.Dimension{Name: "ip", Limit: 5},
		authlimit.Dimension{Name: "account", Limit: 1})
	var wg sync.WaitGroup
	var allowed atomic.Int32
	for i := range 100 {
		wg.Go(func() {
			if limiter.Allow(fixedClock(now), "same-ip", strconv.Itoa(i)).Allowed {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Fatalf("concurrent allowance = %d, want 5", got)
	}
}
