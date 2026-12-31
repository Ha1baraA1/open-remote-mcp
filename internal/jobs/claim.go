package jobs

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type unsentClaim struct {
	jobID    string
	revision int64
	claimID  string
	deviceID string
}

func claimFor(job store.Job) unsentClaim {
	return unsentClaim{jobID: job.ID, revision: job.Revision, claimID: job.DispatchClaimID, deviceID: job.DeviceID}
}

// claimJob never starts execution after an uncertain commit. The caller holds
// the device gate until the claim is confirmed or marked for recovery.
func (s *Service) claimJob(ctx context.Context, job store.Job) (store.Job, bool, error) {
	started, err := s.db.StartJob(ctx, job.ID, job.DeviceID, s.cfg.MaxJobsPerDevice)
	if err == nil {
		s.streams.activate(started.ID, started.DeviceID, started.OwnerUserID, false)
		return started, false, nil
	}
	if started.DispatchClaimID == "" {
		// A successful policy-denial commit returns its terminal row and
		// ErrDenied. There is no running claim to recover.
		if started.Status.Terminal() {
			s.finished(ctx, started, false)
		}
		return started, false, err
	}
	if started.ID != job.ID || started.DeviceID != job.DeviceID || started.Revision < 0 {
		return store.Job{}, true, errors.Join(err, errors.New("invalid uncertain job claim"))
	}
	claim := claimFor(started)
	s.pendingMu.Lock()
	if s.pending == nil {
		s.pending = make(map[unsentClaim]struct{})
	}
	s.pending[claim] = struct{}{}
	s.pendingMu.Unlock()
	restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
	restoreErr := s.requeueClaim(restoreCtx, claim)
	cancel()
	return store.Job{}, true, errors.Join(err, restoreErr)
}

// Only a successful CAS or a confirmed stale claim can clear a pending retry.
func (s *Service) requeueClaim(ctx context.Context, claim unsentClaim) error {
	queued, changed, err := s.db.RequeueUnsentJob(ctx, claim.jobID, claim.revision, claim.claimID)
	if err != nil {
		return err
	}
	s.pendingMu.Lock()
	delete(s.pending, claim)
	s.pendingMu.Unlock()
	if changed {
		s.publishJob(queued)
	}
	return nil
}

func (s *Service) pendingClaim(job store.Job) bool {
	if job.Status != store.JobRunning || job.DispatchClaimID == "" {
		return false
	}
	s.pendingMu.Lock()
	_, ok := s.pending[claimFor(job)]
	s.pendingMu.Unlock()
	return ok
}

func (s *Service) pendingClaimRevisions(deviceID, jobID string) map[string]int64 {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	var revisions map[string]int64
	for claim := range s.pending {
		if claim.jobID == jobID && claim.deviceID == deviceID {
			if revisions == nil {
				revisions = make(map[string]int64)
			}
			revisions[claim.claimID] = claim.revision
		}
	}
	return revisions
}

func (s *Service) pendingDevice(deviceID string) bool {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	for claim := range s.pending {
		if claim.deviceID == deviceID {
			return true
		}
	}
	return false
}

func (s *Service) pendingSnapshot() []unsentClaim {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	return slices.Collect(maps.Keys(s.pending))
}

// retryClaims runs even when no jobs are queued. It never holds the pending
// mutex while waiting for a device gate or the database.
func (s *Service) retryClaims(ctx context.Context, claims []unsentClaim) error {
	groups := groupByDevice(claims, func(claim unsentClaim) string { return claim.deviceID })
	return processDeviceGroups(ctx, groups, func(ctx context.Context, claim unsentClaim) (bool, error) {
		err := s.withJobDevice(ctx, claim.deviceID, func(ctx context.Context, _ device.Info, _ string, _ bool) error {
			return s.requeueClaim(ctx, claim)
		})
		if err != nil {
			return true, fmt.Errorf("recover job %s device %s: %w", claim.jobID, claim.deviceID, err)
		}
		s.signal()
		return false, nil
	})
}
