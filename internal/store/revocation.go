package store

import (
	"context"
	"database/sql"
	"time"
)

// TokenRevocation identifies the epochs affected by a committed user or global
// token revocation, and the active jobs captured under the authorization gate.
type TokenRevocation struct {
	OwnerUserID string
	Epoch       int64
	Jobs        []Job
}

func (r TokenRevocation) Includes(owner string, globalEpoch, userEpoch int64) bool {
	if r.OwnerUserID == "" {
		return globalEpoch < r.Epoch
	}
	return owner == r.OwnerUserID && userEpoch < r.Epoch
}

func tokenRevocationTx(ctx context.Context, tx readTx, userID string, epoch int64) (TokenRevocation, error) {
	jobs, err := listJobSummaries(ctx, tx, JobFilter{OwnerUserID: userID}, true)
	return TokenRevocation{OwnerUserID: userID, Epoch: epoch, Jobs: jobs}, err
}

// UserRevocation is populated when an active account is disabled.
type UserRevocation struct {
	SessionEpoch int64
	Tokens       TokenRevocation
}

func (s *Store) updateSessionEpoch(ctx context.Context, actor *Actor, revoke func(*sql.Tx, time.Time) (int64, error)) (int64, error) {
	var epoch int64
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		var err error
		epoch, err = revoke(tx, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	return epoch, nil
}
