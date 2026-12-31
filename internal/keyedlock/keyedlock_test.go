package keyedlock

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type waitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *waitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func waitForSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	testutil.Receive(t, signal, time.Second, "timed out waiting for lock acquisition")
}

func TestLockerSerializesByKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var locker Locker[string]
		ctx := context.Background()
		unlock, err := locker.Lock(ctx, "a")
		testutil.NoError(t, err)
		unlock = sync.OnceFunc(unlock)
		defer unlock()

		acquire := func(key string, done chan<- error) {
			release, err := locker.Lock(ctx, key)
			if err == nil {
				release()
			}
			done <- err
		}
		same := make(chan error, 1)
		different := make(chan error, 1)
		go acquire("a", same)
		go acquire("b", different)
		synctest.Wait()
		select {
		case err := <-same:
			t.Fatalf("same-key acquisition returned before release: %v", err)
		default:
		}
		select {
		case err := <-different:
			testutil.NoError(t, err)
		default:
			t.Fatal("different-key acquisition blocked")
		}

		unlock()
		synctest.Wait()
		select {
		case err := <-same:
			testutil.NoError(t, err)
		default:
			t.Fatal("same-key acquisition remained blocked after release")
		}
	})
}

func TestLockerCancellationAndCleanup(t *testing.T) {
	var locker Locker[string]
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := locker.Lock(canceled, "a"); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled context: %v", err)
	}
	testutil.Require(t, len(locker.entries) == 0, "pre-canceled acquisition created an entry")

	unlockA, err := locker.Lock(context.Background(), "a")
	testutil.NoError(t, err)

	ctx, cancelWait := context.WithCancel(context.Background())
	defer cancelWait()
	waiting := &waitContext{Context: ctx, waiting: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		unlock, err := locker.Lock(waiting, "a")
		if err == nil {
			unlock()
		}
		done <- err
	}()
	waitForSignal(t, waiting.waiting)
	locker.mu.Lock()
	refs := locker.entries["a"].refs
	locker.mu.Unlock()
	if refs != 2 {
		unlockA()
		t.Fatalf("holder and waiter references = %d, want 2", refs)
	}
	cancelWait()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			unlockA()
			t.Fatalf("canceled waiter: %v", err)
		}
	case <-time.After(time.Second):
		unlockA()
		t.Fatal("canceled waiter remained blocked")
	}
	locker.mu.Lock()
	refs = locker.entries["a"].refs
	locker.mu.Unlock()
	if refs != 1 {
		unlockA()
		t.Fatalf("holder references after cancellation = %d, want 1", refs)
	}
	unlockA()
	locker.mu.Lock()
	remaining := len(locker.entries)
	locker.mu.Unlock()
	testutil.Requiref(t, remaining == 0, "locker leaked %d entries", remaining)
}

// cancelAfterAcquireContext cancels at the second Err check, after the token
// has been acquired, to exercise the cancellation check following acquisition.
type cancelAfterAcquireContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *cancelAfterAcquireContext) Err() error {
	c.checks++
	if c.checks == 2 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestLockerCancellationAfterAcquire(t *testing.T) {
	var locker Locker[int]
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	postAcquireCancel := &cancelAfterAcquireContext{Context: ctx, cancel: cancel}
	if unlock, err := locker.Lock(postAcquireCancel, 1); !errors.Is(err, context.Canceled) {
		if unlock != nil {
			unlock()
		}
		t.Fatalf("cancellation after acquisition: %v", err)
	}
	if len(locker.entries) != 0 {
		t.Fatalf("canceled acquisition leaked %d entries", len(locker.entries))
	}
	unlock, err := locker.Lock(context.Background(), 1)
	testutil.NoError(t, err)
	unlock()
}
