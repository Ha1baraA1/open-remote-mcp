package secrets

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestOneTimeSecretPerUserQuotaIncludesReservations(t *testing.T) {
	var secrets Store[string]
	clock := time.Unix(100, 0)
	now := func() time.Time { return clock }
	type result struct {
		id, key string
		err     error
	}
	started := make(chan struct{}, maxEntriesPerUser)
	release := make(chan struct{})
	finished := make(chan result, maxEntriesPerUser)
	for i := 0; i < maxEntriesPerUser; i++ {
		id := fmt.Sprintf("alice-%d", i)
		go func() {
			key, err := secrets.Issue("", "alice", now, func() (string, string, error) {
				started <- struct{}{}
				<-release
				return id, "secret", nil
			})
			finished <- result{id, key, err}
		}()
	}
	for range maxEntriesPerUser {
		<-started
	}
	var wg sync.WaitGroup
	errs := make(chan error, maxEntriesPerUser*2)
	for i := 0; i < cap(errs); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := secrets.Issue("", "alice", now, func() (string, string, error) {
				return "unexpected", "secret", nil
			})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("concurrent issue exceeded owner's quota: %v", err)
		}
	}
	if _, err := secrets.Issue("", "bob", now, func() (string, string, error) { return "bob", "secret", nil }); err != nil {
		t.Fatalf("another owner was blocked: %v", err)
	}
	close(release)
	var alice result
	for range maxEntriesPerUser {
		got := <-finished
		if got.err != nil {
			t.Fatal(got.err)
		}
		alice = got
	}
	if _, err := secrets.Issue("", "alice", now, func() (string, string, error) { return "overflow", "secret", nil }); !errors.Is(err, ErrBusy) {
		t.Fatalf("stored entries did not count toward owner's quota: %v", err)
	}
	if _, ok := secrets.Claim(alice.key, "alice", now); !ok {
		t.Fatal("owner could not claim secret")
	}
	failed := errors.New("issuance failed")
	if _, err := secrets.Issue("", "alice", now, func() (string, string, error) { return "", "", failed }); !errors.Is(err, failed) {
		t.Fatalf("issue failure was not returned: %v", err)
	}
	if _, err := secrets.Issue("", "alice", now, func() (string, string, error) { return "replacement", "secret", nil }); err != nil {
		t.Fatalf("claim and failed issue did not free capacity: %v", err)
	}
	clock = clock.Add(ttl)
	if _, err := secrets.Issue("", "alice", now, func() (string, string, error) { return "after-expiry", "secret", nil }); err != nil {
		t.Fatalf("expiry did not free capacity: %v", err)
	}
}
