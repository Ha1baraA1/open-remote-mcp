package secrets

import (
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type issueResult struct {
	key string
	err error
}

// beginIssue signals when the database callback starts, then waits for resume
// (if supplied) before returning the new credential for publication.
func beginIssue(s *Store[string], now func() time.Time, existingID, owner, id, value string, resume <-chan struct{}) (<-chan struct{}, <-chan issueResult) {
	started, done := make(chan struct{}), make(chan issueResult, 1)
	go func() {
		key, err := s.Issue(existingID, owner, now, func() (string, string, error) {
			close(started)
			if resume != nil {
				<-resume
			}
			return id, value, nil
		})
		done <- issueResult{key, err}
	}()
	return started, done
}

func TestOneTimeSecretClearUserInvalidatesInFlightOnlyForOwner(t *testing.T) {
	var secrets Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	issue := func(owner, id string) string {
		t.Helper()
		key, err := secrets.Issue("", owner, now, func() (string, string, error) { return id, "secret-" + id, nil })
		testutil.NoError(t, err)
		return key
	}
	alice := issue("alice-id", "alice-old")
	bob := issue("bob-id", "bob-old")

	finish := make(chan struct{})
	aliceStarted, aliceDone := beginIssue(&secrets, now, "", "alice-id", "alice-id-pending", "secret-alice-id", finish)
	bobStarted, bobDone := beginIssue(&secrets, now, "", "bob-id", "bob-id-pending", "secret-bob-id", finish)
	<-aliceStarted
	<-bobStarted
	secrets.ClearUser("alice-id")
	// An issuance started after the revocation must not inherit it.
	aliceNew := issue("alice-id", "alice-new")
	close(finish)
	if err := (<-aliceDone).err; !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("cleared user's issuance completed: %v", err)
	}
	result := <-bobDone
	if result.err != nil {
		t.Fatal(result.err)
	}
	if value, ok := secrets.Claim(result.key, "bob-id", now); !ok || value != "secret-bob-id" {
		t.Fatalf("other user's in-flight secret unavailable: %q, %v", value, ok)
	}
	if _, ok := secrets.Claim(alice, "alice-id", now); ok {
		t.Fatal("cleared user's existing secret remains available")
	}
	if _, ok := secrets.Claim(bob, "bob-id", now); !ok {
		t.Fatal("ClearUser removed another user's existing secret")
	}
	if _, ok := secrets.Claim(aliceNew, "alice-id", now); !ok {
		t.Fatal("issue started after ClearUser was invalidated")
	}
}

func TestOneTimeSecretOwnedRevocationWithReusedID(t *testing.T) {
	for _, existingID := range []string{"", "same-device"} {
		t.Run("existing="+existingID, func(t *testing.T) {
			var secrets Store[string]
			now := func() time.Time { return time.Unix(100, 0) }
			issue := func(owner string) string {
				t.Helper()
				key, err := secrets.Issue(existingID, owner, now, func() (string, string, error) { return "same-device", owner, nil })
				testutil.NoError(t, err)
				return key
			}
			aliceKey, bobKey := issue("alice"), issue("bob")
			finish := make(chan struct{})
			aliceStarted, aliceDone := beginIssue(&secrets, now, existingID, "alice", "same-device", "alice-new", finish)
			bobStarted, bobDone := beginIssue(&secrets, now, existingID, "bob", "same-device", "bob-new", finish)
			<-aliceStarted
			<-bobStarted
			secrets.RevokeOwned("same-device", "alice")
			if _, ok := secrets.Claim(aliceKey, "alice", now); ok {
				t.Fatal("revoked owner's old secret remains")
			}
			if value, ok := secrets.Claim(bobKey, "bob", now); !ok || value != "bob" {
				t.Fatal("revocation removed the new owner's secret")
			}
			close(finish)
			if err := (<-aliceDone).err; !errors.Is(err, store.ErrInvalid) {
				t.Fatalf("revoked issuance completed: %v", err)
			}
			got := <-bobDone
			if got.err != nil {
				t.Fatalf("other owner's issuance failed: %v", got.err)
			}
			if value, ok := secrets.Claim(got.key, "bob", now); !ok || value != "bob-new" {
				t.Fatal("other owner's in-flight secret unavailable")
			}
		})
	}
}

func TestOneTimeSecretSerializesSameOwnedID(t *testing.T) {
	var secrets Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	releaseFirst := make(chan struct{})
	firstStarted, firstDone := beginIssue(&secrets, now, "id", "alice", "id", "first", releaseFirst)
	<-firstStarted
	secondStarted, secondDone := beginIssue(&secrets, now, "id", "alice", "id", "second", nil)
	deadline := time.Now().Add(5 * time.Second)
	for {
		secrets.mu.Lock()
		gate := secrets.issueGates[ownedID{id: "id", ownerUserID: "alice"}]
		waiting := gate != nil && gate.refs == 2
		secrets.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			close(releaseFirst)
			t.Fatal("second issuance did not wait on the same key")
		}
		runtime.Gosched()
	}
	select {
	case <-secondStarted:
		close(releaseFirst)
		t.Fatal("second issuance ran before first was published")
	default:
	}
	_, otherDone := beginIssue(&secrets, now, "id", "bob", "id", "bob", nil)
	select {
	case got := <-otherDone:
		if got.err != nil {
			close(releaseFirst)
			t.Fatal(got.err)
		}
	case <-time.After(5 * time.Second):
		close(releaseFirst)
		t.Fatal("unrelated user's issuance was blocked")
	}
	close(releaseFirst)
	first, second := <-firstDone, <-secondDone
	if first.err != nil || second.err != nil {
		t.Fatalf("issuance failed: first=%v second=%v", first.err, second.err)
	}
	if _, ok := secrets.Claim(first.key, "alice", now); ok {
		t.Fatal("older rotation replaced the latest secret")
	}
	if value, ok := secrets.Claim(second.key, "alice", now); !ok || value != "second" {
		t.Fatalf("latest secret unavailable: %q, %v", value, ok)
	}
	secrets.mu.Lock()
	remainingGates := len(secrets.issueGates)
	secrets.mu.Unlock()
	testutil.Requiref(t, remainingGates == 0, "issue gates leaked: %d", remainingGates)
}

func TestOneTimeSecretUnknownIDCannotOverwriteLaterRotation(t *testing.T) {
	issueErr := errors.New("rotation failed")
	for _, tc := range []struct {
		name, rotationOwner string
		rotationErr         error
		wantCreateInvalid   bool
	}{
		{"same owner rotates", "alice", nil, true},
		{"rotation fails", "alice", issueErr, false},
		{"other owner rotates", "bob", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var secrets Store[string]
			now := func() time.Time { return time.Unix(100, 0) }
			finishCreate := make(chan struct{})
			created, done := beginIssue(&secrets, now, "", "alice", "pat-id", "created", finishCreate)
			<-created // The database row is now visible to a rotation.
			rotatedKey, err := secrets.Issue("pat-id", tc.rotationOwner, now, func() (string, string, error) {
				return "pat-id", "rotated", tc.rotationErr
			})
			if !errors.Is(err, tc.rotationErr) {
				close(finishCreate)
				t.Fatalf("rotation error=%v, want %v", err, tc.rotationErr)
			}
			close(finishCreate)
			createdResult := <-done
			if tc.wantCreateInvalid {
				if !errors.Is(createdResult.err, store.ErrInvalid) {
					t.Fatalf("stale creation was published: %v", createdResult.err)
				}
			} else {
				if createdResult.err != nil {
					t.Fatalf("independent creation failed: %v", createdResult.err)
				}
				if value, ok := secrets.Claim(createdResult.key, "alice", now); !ok || value != "created" {
					t.Fatal("creation secret unavailable")
				}
			}
			if tc.rotationErr == nil {
				if value, ok := secrets.Claim(rotatedKey, tc.rotationOwner, now); !ok || value != "rotated" {
					t.Fatal("later rotation secret was overwritten")
				}
			}
		})
	}
}

func TestOneTimeSecretReservationAndExpiry(t *testing.T) {
	var secrets Store[string]
	clock := time.Unix(100, 0)
	now := func() time.Time { return clock }
	issue := func(id, owner string) (string, error) {
		return secrets.Issue(id, owner, now, func() (string, string, error) { return id, "secret-" + id, nil })
	}
	for i := 0; i < 127; i++ {
		if _, err := issue(fmt.Sprint(i), fmt.Sprintf("user-%d", i/maxEntriesPerUser)); err != nil {
			t.Fatal(err)
		}
	}
	finish := make(chan struct{})
	started, done := beginIssue(&secrets, now, "pending", "alice", "pending", "secret-pending", finish)
	<-started
	called := false
	_, err := secrets.Issue("overflow", "alice", now, func() (string, string, error) {
		called = true
		return "overflow", "secret-overflow", nil
	})
	if !errors.Is(err, ErrBusy) || called {
		t.Errorf("full cache must reject before issuing: err=%v, issued=%v", err, called)
	}
	close(finish)
	pending := <-done
	if pending.err != nil {
		t.Fatal(pending.err)
	}
	if _, err := issue("overflow", "alice"); !errors.Is(err, ErrBusy) {
		t.Fatalf("128 pending reveals must fill the cache: %v", err)
	}
	clock = clock.Add(ttl)
	if _, ok := secrets.Claim(pending.key, "alice", now); ok {
		t.Fatal("secret was available at its expiration time")
	}
	if _, err := issue("after-expiry", "alice"); err != nil {
		t.Fatalf("expired entries must release capacity: %v", err)
	}
}

func TestOneTimeSecretReplacementAndRevocation(t *testing.T) {
	var secrets Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	issue := func(id, value string) string {
		t.Helper()
		key, err := secrets.Issue(id, "alice", now, func() (string, string, error) { return id, value, nil })
		testutil.NoError(t, err)
		return key
	}
	claim := func(key string) bool {
		_, ok := secrets.Claim(key, "alice", now)
		return ok
	}
	old, other := issue("id", "old"), issue("other", "other")
	rotated := issue("id", "new")
	testutil.Require(t, !claim(old) && claim(rotated), "replacement must discard only the previous secret for the same ID")
	revoked := issue("id", "revoked")
	secrets.revoke(ownedID{id: "id"})
	testutil.Require(t, !claim(revoked) && claim(other), "revocation must discard only secrets for the revoked ID")
}

func TestOneTimeSecretRevocationDuringIssue(t *testing.T) {
	for _, tc := range []struct {
		name, pendingID, revokedID string
		clearAll                   bool
		wantInvalid                bool
	}{
		{"same ID", "id", "id", false, true},
		{"different ID", "id", "other", false, false},
		{"new ID revoked", "", "new-id", false, true},
		{"new ID unrelated revocation", "", "other", false, false},
		{"revoke all with unknown new ID", "", "", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var secrets Store[string]
			now := func() time.Time { return time.Unix(100, 0) }
			oldKey, err := secrets.Issue("old", "alice", now, func() (string, string, error) { return "old", "old-secret", nil })
			testutil.NoError(t, err)
			finish := make(chan struct{})
			firstStarted, firstDone := beginIssue(&secrets, now, tc.pendingID, "alice", "new-id", "new-secret", finish)
			<-firstStarted
			secondStarted, secondDone := beginIssue(&secrets, now, tc.pendingID, "alice", "new-id", "new-secret", finish)
			if tc.pendingID == "" {
				<-secondStarted
			} else {
				deadline := time.Now().Add(5 * time.Second)
				for {
					secrets.mu.Lock()
					reserved := secrets.reserved
					secrets.mu.Unlock()
					if reserved == 2 {
						break
					}
					if time.Now().After(deadline) {
						close(finish)
						t.Fatal("second issuance did not reserve capacity")
					}
					runtime.Gosched()
				}
			}
			if tc.clearAll {
				secrets.ClearRevoked(store.TokenRevocation{Epoch: 1})
			} else {
				secrets.revoke(ownedID{id: tc.revokedID})
			}
			close(finish)
			for _, result := range []issueResult{<-firstDone, <-secondDone} {
				err := result.err
				testutil.Requiref(t, (!tc.wantInvalid || errors.Is(err, store.ErrInvalid)) && (tc.wantInvalid || err == nil), "unexpected issue result: %v", err)
			}
			if tc.wantInvalid {
				for _, entry := range secrets.entries {
					testutil.Require(t, entry.id != "new-id", "invalidated secret was stored")
				}
			}
			_, ok := secrets.Claim(oldKey, "alice", now)
			if ok == tc.clearAll {
				t.Fatalf("old reveal available=%v after clear=%v", ok, tc.clearAll)
			}
			if _, err := secrets.IssueWithEpochs(tc.pendingID, "alice", now, func() (string, string, Epochs, error) {
				return "after", "new", Epochs{Global: 1}, nil
			}); err != nil {
				t.Fatalf("subsequent issue must not inherit old revocation: %v", err)
			}
		})
	}
}

func TestOneTimeSecretIssueFailureReleasesReservation(t *testing.T) {
	var secrets Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	issueErr := errors.New("issue failed")
	_, err := secrets.Issue("id", "alice", now, func() (string, string, error) {
		secrets.revoke(ownedID{id: "id"})
		return "", "", issueErr
	})
	testutil.Requiref(t, errors.Is(err, issueErr), "issue error must take precedence: %v", err)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected issue panic")
			}
		}()
		_, _ = secrets.Issue("id", "alice", now, func() (string, string, error) { panic("issue panic") })
	}()
	for i := 0; i < 128; i++ {
		id := fmt.Sprint(i)
		owner := "alice"
		if i >= maxEntriesPerUser {
			owner = fmt.Sprintf("user-%d", i/maxEntriesPerUser)
		}
		if _, err := secrets.Issue(id, owner, now, func() (string, string, error) { return id, "secret", nil }); err != nil {
			t.Fatalf("reservation leaked after failure at %d: %v", i, err)
		}
	}
}

func TestOneTimeSecretIgnoresRevocationBeforeNewIssue(t *testing.T) {
	var secrets Store[string]
	now := func() time.Time { return time.Unix(100, 0) }
	finish := make(chan struct{})
	started, done := beginIssue(&secrets, now, "other", "alice", "other", "secret", finish)
	<-started
	secrets.revoke(ownedID{id: "new-id"})
	key, err := secrets.Issue("", "alice", now, func() (string, string, error) {
		return "new-id", "new-secret", nil
	})
	close(finish)
	testutil.Requiref(t, err == nil, "previous revocation invalidated a new issue: %v", err)
	if err := (<-done).err; err != nil {
		t.Fatal(err)
	}
	if value, ok := secrets.Claim(key, "alice", now); !ok || value != "new-secret" {
		t.Fatalf("new secret unavailable: %q, %v", value, ok)
	}
}
