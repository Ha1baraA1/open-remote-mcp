package jobs

import (
	"context"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// sameJobIdentity compares fields that do not change as the job progresses.
func sameJobIdentity(a, b store.Job) bool {
	return a.ID == b.ID && a.OwnerUserID == b.OwnerUserID && a.DeviceID == b.DeviceID &&
		a.GrantID == b.GrantID && sameHash(a.DeviceTokenHash, b.DeviceTokenHash) && a.CreatedAt.Equal(b.CreatedAt)
}

func (s *Service) recoverCreatedJob(ctx context.Context, input, candidate store.Job) (store.Job, bool) {
	if !store.ValidJobID(candidate.ID) || candidate.CreatedAt.IsZero() || candidate.Revision != 0 ||
		(candidate.Status != store.JobQueued && candidate.Status != store.JobPendingApproval) ||
		candidate.DeviceID != input.DeviceID || candidate.OwnerUserID != input.OwnerUserID ||
		candidate.GrantID != input.GrantID || !sameHash(candidate.DeviceTokenHash, input.DeviceTokenHash) {
		return store.Job{}, false
	}
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
	defer cancel()
	current, err := s.db.GetJob(readCtx, candidate.ID, false)
	if err != nil || !sameJobIdentity(candidate, current) || !current.Status.Valid() ||
		current.Revision < candidate.Revision || current.Revision == candidate.Revision && current.Status != candidate.Status {
		return store.Job{}, false
	}
	current.ReviewRequired = candidate.ReviewRequired && current.Revision == candidate.Revision
	return current, true
}

func (s *Service) recoverTermination(ctx context.Context, before, candidate store.Job, change store.JobTermination) (store.Job, bool) {
	if !sameJobIdentity(before, candidate) || candidate.Status != change.Status || candidate.ErrorCode != change.ErrorCode ||
		candidate.Revision != before.Revision+1 || candidate.FinishedAt == nil {
		return store.Job{}, false
	}
	return s.confirmTerminal(ctx, candidate)
}

func (s *Service) recoverJobCompletion(ctx context.Context, id string, completion store.JobCompletion, candidate store.Job) (store.Job, bool) {
	if candidate.ID != id || !store.ValidJobID(candidate.ID) || candidate.OwnerUserID != completion.OwnerUserID ||
		candidate.DeviceID != completion.DeviceID || !sameHash(candidate.DeviceTokenHash, completion.DeviceTokenHash) ||
		!candidate.Status.Terminal() || candidate.FinishedAt == nil || candidate.CreatedAt.IsZero() {
		return store.Job{}, false
	}
	return s.confirmTerminal(ctx, candidate)
}

// A terminal write may have committed just before the caller cancelled.
func (s *Service) confirmTerminal(ctx context.Context, candidate store.Job) (store.Job, bool) {
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
	defer cancel()
	current, err := s.db.GetJob(readCtx, candidate.ID, false)
	if err != nil || !sameJobIdentity(candidate, current) || current.Status != candidate.Status || current.ErrorCode != candidate.ErrorCode ||
		current.Revision != candidate.Revision || current.FinishedAt == nil || !current.FinishedAt.Equal(*candidate.FinishedAt) {
		return store.Job{}, false
	}
	return current, true
}
