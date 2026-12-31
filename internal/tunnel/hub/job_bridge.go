package hub

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

var (
	ErrJobOffline           = errors.New("job device is offline")
	ErrJobCredentialChanged = errors.New("job device credentials changed")
	ErrJobSendFailed        = errors.New("job frame could not be queued")
	ErrJobCompensation      = errors.New("job dispatch compensation failed")
	ErrJobToolDenied        = errors.New("job tool is unavailable on the device")
	ErrJobApprovalChanged   = errors.New("job approval does not match the device execution context")
	ErrJobBusy              = errors.New("job device is busy")
)

const jobCancelGrace = 30 * time.Second

// JobStart describes the job returned by a successful claim.
type JobStart struct {
	ID             string
	Name           string
	Args           json.RawMessage
	TimeoutSeconds int
	Trace          proto.CallTrace
	ApprovalSource device.ApprovalSource
}

// JobStartFailure distinguishes a definite pre-enqueue failure from a frame
// that may have reached the Agent. The caller uses it to recover the claim.
type JobStartFailure int

const (
	JobStartRetryUnsent JobStartFailure = iota
	JobStartDeniedUnsent
	JobStartApprovalChangedUnsent
	JobStartInvalidUnsent
	JobStartDeliveryUnknown
)

// JobHandler owns job persistence and stream state. Lifecycle and result
// callbacks run under the per-device gate and must not acquire it again.
// JobProgress runs directly on the socket reader and must remain nonblocking.
type JobHandler interface {
	JobConnected(ctx context.Context, deviceID, tokenHash string, connID uint64, info device.Info, active, pending []string) (cancel, ack []string, err error)
	JobDisconnected(ctx context.Context, deviceID, ownerUserID string, connID uint64)
	JobProgress(deviceID, ownerUserID string, connID uint64, id string, progress proto.JobProgress)
	JobResult(ctx context.Context, deviceID, ownerUserID, tokenHash string, connID uint64, id string, result device.Result, stats *proto.ExecStats) bool
	JobCredentialsChanged(ctx context.Context, deviceID, connectionOwnerUserID string) ([]string, error)
}

type JobBridge struct {
	registry *Registry
	gates    *deviceLocker
	handler  atomic.Pointer[JobHandler]
}

// SetJobHandler installs the callbacks before the Hub starts serving.
func (b *JobBridge) SetJobHandler(handler JobHandler) {
	if handler == nil {
		b.handler.Store(nil)
		return
	}
	b.handler.Store(&handler)
}

// IsOnline is a scheduling hint. Recovery rechecks under WithJobDevice.
func (b *JobBridge) IsOnline(deviceID string) bool {
	return b.registry.session(deviceID) != nil
}

// WithJobDevice serializes a job recovery action with the live generation.
// Its callback must not acquire the same device gate again.
func (b *JobBridge) WithJobDevice(ctx context.Context, deviceID string, fn func(context.Context, device.Info, string, bool) error) error {
	unlock, err := b.gates.Lock(ctx, deviceID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s := b.registry.session(deviceID); s != nil {
		return fn(ctx, s.routingInfo(), s.Device.TokenHash, true)
	}
	return fn(ctx, device.Info{ID: deviceID}, "", false)
}

// StartJob checks the connection before prepare claims the job. The callback
// owns the transition and recovery for a commit whose outcome is unknown.
func (b *JobBridge) StartJob(ctx context.Context, target device.ResolvedTarget, tool string, maxPerDevice int, prepare func(context.Context) (JobStart, error), onSendFailure func(context.Context, JobStartFailure) error) error {
	if maxPerDevice < 1 || maxPerDevice > limits.JobSlots {
		return errors.New("invalid per-device job limit")
	}
	if prepare == nil || !device.ValidDeviceID(target.DeviceID) || !device.ValidToolNameSyntax(tool) {
		return errors.New("invalid job preparation")
	}
	unlock, err := b.gates.Lock(ctx, target.DeviceID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	s := b.registry.session(target.DeviceID)
	if s == nil {
		return ErrJobOffline
	}
	if target.OwnerUserID == "" || s.Device.Owner != target.OwnerUserID || !sameTokenHash(s.Device.TokenHash, target.TokenHash) ||
		target.Generation != 0 && target.Generation != s.Epoch {
		return ErrJobCredentialChanged
	}
	s.pruneJobReservations(time.Now())
	if !s.route.CanDispatch() || len(s.jobSlots) >= maxPerDevice || len(s.Outgoing) == cap(s.Outgoing) {
		return ErrJobBusy
	}
	info := s.routingInfo()
	if target.ApprovalFingerprint != "" && info.ApprovalScope().Fingerprint() != target.ApprovalFingerprint {
		return ErrJobApprovalChanged
	}
	ask := slices.Contains(info.Ask, tool)
	if slices.Contains(info.Deny, tool) || ask && target.ApprovalSource != device.ApprovalHuman {
		return ErrJobToolDenied
	}

	start, err := prepare(ctx)
	if err != nil {
		return err
	}
	fail := func(err error, failure JobStartFailure) error {
		if onSendFailure != nil {
			failureCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
			defer cancel()
			if failureErr := onSendFailure(failureCtx, failure); failureErr != nil {
				return errors.Join(err, ErrJobCompensation, failureErr)
			}
		}
		return err
	}
	if start.Name != tool {
		return fail(errors.New("claimed job tool changed"), JobStartInvalidUnsent)
	}
	// A legacy transaction can commit after the startup scan. Check the exact claim before enqueue.
	if device.IsConditionalFileTool(tool) && !device.ValidFileWriteCondition(tool, start.Args) {
		return fail(errors.New("invalid file write condition in claimed job"), JobStartInvalidUnsent)
	}
	if ask && start.ApprovalSource != device.ApprovalHuman {
		return fail(ErrJobToolDenied, JobStartDeniedUnsent)
	}
	if err := device.VerifyCapabilityExecution(info.CapabilityManifests, tool, start.Args, true, start.ApprovalSource); err != nil {
		if errors.Is(err, device.ErrCapabilityHumanRequired) {
			return fail(ErrJobToolDenied, JobStartDeniedUnsent)
		}
		return fail(ErrJobApprovalChanged, JobStartApprovalChangedUnsent)
	}
	frame, err := proto.Encode(proto.KindJobStart, start.ID, proto.JobStart{
		Name: start.Name, Args: start.Args, TimeoutSeconds: start.TimeoutSeconds, Trace: start.Trace,
		ApprovalFingerprint: target.ApprovalFingerprint,
	})
	if err != nil {
		return fail(err, JobStartInvalidUnsent)
	}

	queued := s.route.TryQueue(func() bool {
		if ctx.Err() != nil || s.Ctx.Err() != nil || len(s.Outgoing) == cap(s.Outgoing) {
			return false
		}
		if !s.SendFrame(frame, nil) {
			return false
		}
		s.recordDispatchLocked(start.Trace.GrantID, start.Name, b.registry.now())
		return true
	})
	live := b.registry.session(target.DeviceID) == s && s.Ctx.Err() == nil
	if !queued {
		if ctx.Err() != nil || !live {
			return fail(ErrJobSendFailed, JobStartRetryUnsent)
		}
		return fail(ErrJobBusy, JobStartRetryUnsent)
	}
	if !live {
		return fail(ErrJobSendFailed, JobStartDeliveryUnknown)
	}
	if s.jobSlots == nil {
		s.jobSlots = make(map[string]time.Time)
	}
	s.jobSlots[start.ID] = time.Now().Add(time.Duration(start.TimeoutSeconds)*time.Second + jobCancelGrace)
	return nil
}

// CancelJob commits the cancellation even while offline. When connected,
// placing the cancel on the same FIFO preserves ordering with a queued start.
func (b *JobBridge) CancelJob(ctx context.Context, deviceID, ownerUserID, jobID string, prepare func(context.Context) (bool, error)) error {
	if prepare == nil || !proto.ValidHeaderValue(jobID, 128) {
		return errors.New("invalid job cancellation")
	}
	unlock, err := b.gates.Lock(ctx, deviceID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	send, err := prepare(ctx)
	if err != nil || !send {
		return err
	}
	s := b.registry.session(deviceID)
	if s == nil || ownerUserID == "" || s.Device.Owner != ownerUserID {
		return nil
	}
	if !s.queueJobCancel(jobID) {
		return ErrJobSendFailed
	}
	return nil
}

func (b *JobBridge) onConnectedLocked(ctx context.Context, s *Session, inventory proto.JobInventory) error {
	handler := b.handler.Load()
	if handler == nil {
		return nil
	}
	cancel, ack, err := (*handler).JobConnected(ctx, s.Device.ID, s.Device.TokenHash, s.Epoch,
		s.routingInfo(), inventory.Active, inventory.PendingResult)
	if err != nil {
		return err
	}
	for _, ids := range [][]string{cancel, ack} {
		if len(ids) > 32 {
			return errors.New("job reconciliation returned too many IDs")
		}
		for _, id := range ids {
			if !proto.ValidHeaderValue(id, 128) {
				return errors.New("job reconciliation returned an invalid ID")
			}
		}
	}
	for _, id := range cancel {
		if !s.queueJobCancel(id) {
			return errors.New("could not queue job inventory")
		}
	}
	for _, id := range ack {
		frame, err := proto.Encode(proto.KindJobResultAck, id, nil)
		if err != nil || !s.SendFrame(frame, nil) {
			return errors.New("could not queue job inventory")
		}
	}
	return nil
}

func (b *JobBridge) onDisconnectedLocked(ctx context.Context, s *Session) {
	if handler := b.handler.Load(); handler != nil {
		(*handler).JobDisconnected(ctx, s.Device.ID, s.Device.Owner, s.Epoch)
	}
}

func (b *JobBridge) onProgress(s *Session, id string, progress proto.JobProgress) {
	if b.registry.session(s.Device.ID) != s {
		return
	}
	if handler := b.handler.Load(); handler != nil {
		(*handler).JobProgress(s.Device.ID, s.Device.Owner, s.Epoch, id, progress)
	}
}

func (b *JobBridge) onResultLocked(s *Session, id string, result proto.ToolResult) bool {
	handler := b.handler.Load()
	if handler == nil || !(*handler).JobResult(s.Ctx, s.Device.ID, s.Device.Owner,
		s.Device.TokenHash, s.Epoch, id, result.Result, boundedExecStats(result.Stats)) {
		return false
	}
	delete(s.jobSlots, id)
	frame, err := proto.Encode(proto.KindJobResultAck, id, nil)
	return err == nil && s.queueControl(proto.Outbound{Frame: frame})
}

func boundedExecStats(stats *proto.ExecStats) *proto.ExecStats {
	if stats != nil && (stats.ExecMs < 0 || stats.ExecMs > int64(limits.JobMaxTimeoutSeconds+30)*1000 ||
		stats.DroppedProgress < 0 || stats.ProcessMs != nil && (*stats.ProcessMs < 0 || *stats.ProcessMs > stats.ExecMs)) {
		return nil
	}
	return stats
}

func (b *JobBridge) credentialsChangedLocked(ctx context.Context, id, owner string, retired *Session) error {
	var ids []string
	var err error
	if handler := b.handler.Load(); handler != nil {
		ids, err = (*handler).JobCredentialsChanged(ctx, id, owner)
	}
	if retired != nil {
		// The invalidation may have exhausted its own database budget.
		flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
		retired.cancelKnownJobs(flush, ids)
		cancel()
	}
	return err
}

func (s *Session) queueJobCancel(id string) bool {
	frame, err := proto.Encode(proto.KindJobCancel, id, nil)
	if err != nil || !s.SendFrame(frame, nil) {
		return false
	}
	s.jobCancelQueued = true
	graceDeadline := time.Now().Add(jobCancelGrace)
	if deadline, ok := s.jobSlots[id]; ok && graceDeadline.Before(deadline) {
		s.jobSlots[id] = graceDeadline
	}
	return true
}

func (s *Session) pruneJobReservations(now time.Time) {
	maps.DeleteFunc(s.jobSlots, func(_ string, deadline time.Time) bool { return !now.Before(deadline) })
}

// cancelKnownJobs gives the retiring writer one bounded chance to flush
// cancellations in FIFO order before closing its socket.
func (s *Session) cancelKnownJobs(ctx context.Context, ids []string) bool {
	seen := make(map[string]struct{}, len(ids)+len(s.jobSlots))
	for id := range s.jobSlots {
		seen[id] = struct{}{}
	}
	for _, id := range ids {
		if proto.ValidHeaderValue(id, 128) {
			seen[id] = struct{}{}
		}
	}
	write := func(kind proto.Kind, id string) bool {
		frame, err := proto.Encode(kind, id, nil)
		if err != nil || s.Ctx.Err() != nil || ctx.Err() != nil {
			return false
		}
		done := make(chan error, 1)
		select {
		case <-s.Ctx.Done():
			return false
		case <-ctx.Done():
			return false
		case s.Outgoing <- proto.Outbound{Frame: frame, Done: done}:
		}
		select {
		case <-s.Ctx.Done():
			return false
		case <-ctx.Done():
			return false
		case err := <-done:
			return err == nil
		}
	}
	for id := range seen {
		if !write(proto.KindJobCancel, id) {
			return false
		}
	}
	if len(seen) == 0 && s.jobCancelQueued {
		// A result can release the reservation while a cancel is still queued.
		return write(proto.KindPing, "")
	}
	return true
}
