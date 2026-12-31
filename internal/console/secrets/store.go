// Package secrets manages short-lived, single-use credentials for the Console.
package secrets

import (
	"crypto/rand"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

const (
	maxEntries        = 128
	maxEntriesPerUser = 16
	ttl               = 5 * time.Minute
)

var ErrBusy = errors.New("too many unclaimed device tokens")

type entry[T any] struct {
	id, ownerUserID string
	value           T
	epochs          Epochs
	expires         time.Time
}

// Epochs records the global and user token epochs at issuance.
type Epochs struct{ Global, User int64 }

type ownedID struct{ id, ownerUserID string }

type issueGate struct {
	mu   sync.Mutex
	refs int
}

// Store holds pending credentials for one-time claims by their owners.
// The zero value is ready to use.
type Store[T any] struct {
	mu           sync.Mutex
	entries      map[string]entry[T]
	issueGates   map[ownedID]*issueGate
	reserved     int
	reservedUser map[string]int
	revoked      map[ownedID]uint64 // An empty owner covers every owner of this ID.
	issuedOwned  map[ownedID]uint64
	revokedUsers map[string]uint64
	revokeSeq    uint64
	globalEpoch  int64
	userEpochs   map[string]int64
}

// Issue reserves capacity before calling issue. An empty existingID means the
// credential ID is unknown until the callback returns.
func (s *Store[T]) Issue(existingID, ownerUserID string, now func() time.Time, issue func() (string, T, error)) (string, error) {
	return s.IssueWithEpochs(existingID, ownerUserID, now, func() (string, T, Epochs, error) {
		id, value, err := issue()
		return id, value, Epochs{}, err
	})
}

// IssueWithEpochs runs issue outside the store lock and checks committed epochs
// before publication. An in-flight issue survives a bulk revocation only if its
// credential was issued after the cut.
func (s *Store[T]) IssueWithEpochs(existingID, ownerUserID string, now func() time.Time, issue func() (string, T, Epochs, error)) (string, error) {
	if ownerUserID == "" {
		return "", store.ErrInvalid
	}
	ownerID := ownedID{id: existingID, ownerUserID: ownerUserID}
	s.mu.Lock()
	s.pruneLocked(now())
	userEntries := 0
	for _, entry := range s.entries {
		if entry.ownerUserID == ownerUserID {
			userEntries++
		}
	}
	if len(s.entries)+s.reserved >= maxEntries || userEntries+s.reservedUser[ownerUserID] >= maxEntriesPerUser {
		s.mu.Unlock()
		return "", ErrBusy
	}
	if s.reservedUser == nil {
		s.reservedUser = make(map[string]int)
	}
	s.reserved++
	s.reservedUser[ownerUserID]++
	// A new credential's ID is unknown until issue returns, so compare its
	// revocation sequence with the sequence at reservation time.
	startSeq := s.revokeSeq
	s.mu.Unlock()

	reserved := true
	defer func() {
		if reserved {
			s.mu.Lock()
			s.releaseLocked(ownerUserID)
			s.mu.Unlock()
		}
	}()
	if existingID != "" {
		unlock := s.lockIssue(ownerID)
		defer unlock()
		// A revocation may have occurred while this issuance waited for the
		// previous rotation. Reject it before invoking the database callback.
		s.mu.Lock()
		invalidated := s.revokedSince(ownerID, startSeq)
		s.mu.Unlock()
		if invalidated {
			return "", store.ErrInvalid
		}
	}

	id, value, epochs, err := issue()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.releaseLocked(ownerUserID)
	reserved = false
	if err != nil {
		return "", err
	}
	resultOwnerID := ownedID{id: id, ownerUserID: ownerUserID}
	if existingID == "" {
		ownerID = resultOwnerID
	}
	if s.revokedSince(ownerID, startSeq) || epochs.Global < s.globalEpoch || epochs.User < s.userEpochs[ownerUserID] ||
		existingID == "" && id != "" && s.issuedOwned[resultOwnerID] > startSeq {
		return "", store.ErrInvalid
	}
	// An issuance with an initially unknown ID may still be in flight after a
	// later rotation has committed. Record the newer publication until all
	// outstanding reservations finish, so that it cannot publish stale data.
	if existingID != "" {
		if s.issuedOwned == nil {
			s.issuedOwned = make(map[ownedID]uint64)
		}
		s.revokeSeq++
		s.issuedOwned[resultOwnerID] = s.revokeSeq
	}
	key := rand.Text()
	s.forgetLocked(resultOwnerID)
	if s.entries == nil {
		s.entries = make(map[string]entry[T])
	}
	s.entries[key] = entry[T]{id: id, ownerUserID: ownerUserID, value: value, epochs: epochs, expires: now().Add(ttl)}
	return key, nil
}

func (s *Store[T]) revokedSince(key ownedID, seq uint64) bool {
	return s.revokedUsers[key.ownerUserID] > seq ||
		key.id != "" && (s.revoked[key] > seq || s.revoked[ownedID{id: key.id}] > seq)
}

// Keep rotations of the same owned credential ordered through publication so
// a slower request cannot replace a newer one-time reveal with an older token.
func (s *Store[T]) lockIssue(ownerID ownedID) func() {
	s.mu.Lock()
	if s.issueGates == nil {
		s.issueGates = make(map[ownedID]*issueGate)
	}
	gate := s.issueGates[ownerID]
	if gate == nil {
		gate = &issueGate{}
		s.issueGates[ownerID] = gate
	}
	gate.refs++
	s.mu.Unlock()
	gate.mu.Lock()
	return func() {
		gate.mu.Unlock()
		s.mu.Lock()
		gate.refs--
		if gate.refs == 0 {
			delete(s.issueGates, ownerID)
		}
		s.mu.Unlock()
	}
}

func (s *Store[T]) releaseLocked(ownerUserID string) {
	s.reserved--
	s.reservedUser[ownerUserID]--
	if s.reservedUser[ownerUserID] == 0 {
		delete(s.reservedUser, ownerUserID)
		delete(s.userEpochs, ownerUserID)
	}
	if s.reserved == 0 {
		clear(s.revoked)
		clear(s.issuedOwned)
		clear(s.revokedUsers)
	}
}

// ClearRevoked invalidates pending claims covered by a committed revocation.
func (s *Store[T]) ClearRevoked(impact store.TokenRevocation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	owner := impact.OwnerUserID
	if owner == "" {
		s.globalEpoch = max(s.globalEpoch, impact.Epoch)
	} else if s.reservedUser[owner] != 0 {
		if s.userEpochs == nil {
			s.userEpochs = make(map[string]int64)
		}
		s.userEpochs[owner] = max(s.userEpochs[owner], impact.Epoch)
	}
	maps.DeleteFunc(s.entries, func(_ string, secret entry[T]) bool {
		return impact.Includes(secret.ownerUserID, secret.epochs.Global, secret.epochs.User)
	})
}

func (s *Store[T]) pruneLocked(now time.Time) {
	maps.DeleteFunc(s.entries, func(_ string, secret entry[T]) bool { return !now.Before(secret.expires) })
}

func (s *Store[T]) forgetLocked(key ownedID) {
	maps.DeleteFunc(s.entries, func(_ string, secret entry[T]) bool {
		return secret.id == key.id && (key.ownerUserID == "" || secret.ownerUserID == key.ownerUserID)
	})
}

// RevokeOwned invalidates only this owner's credential when IDs are reused.
func (s *Store[T]) RevokeOwned(id, ownerUserID string) {
	if ownerUserID != "" {
		s.revoke(ownedID{id: id, ownerUserID: ownerUserID})
	}
}

func (s *Store[T]) revoke(key ownedID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reserved > 0 {
		if s.revoked == nil {
			s.revoked = make(map[ownedID]uint64)
		}
		s.revokeSeq++
		s.revoked[key] = s.revokeSeq
	}
	s.forgetLocked(key)
}

// ClearUser invalidates both stored secrets and issues already in flight for
// that account without affecting credentials being issued to other users.
func (s *Store[T]) ClearUser(ownerUserID string) {
	if ownerUserID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reserved > 0 {
		if s.revokedUsers == nil {
			s.revokedUsers = make(map[string]uint64)
		}
		s.revokeSeq++
		s.revokedUsers[ownerUserID] = s.revokeSeq
	}
	maps.DeleteFunc(s.entries, func(_ string, secret entry[T]) bool { return secret.ownerUserID == ownerUserID })
}

// Claim consumes the secret only when it still belongs to the requesting user.
func (s *Store[T]) Claim(key, ownerUserID string, now func() time.Time) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now())
	secret, exists := s.entries[key]
	if ownerUserID == "" || !exists || secret.ownerUserID != ownerUserID {
		var zero T
		return zero, false
	}
	delete(s.entries, key)
	return secret.value, true
}
