package toolpolicy

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
)

type policyStore interface {
	AuthenticateCallScope(ctx context.Context, call device.CallInfo) (device.DeviceScope, error)
	EvaluateToolCall(ctx context.Context, target device.ResolvedTarget, tool string, call device.CallInfo) (PolicyDecision, error)
	CreateSyncApproval(context.Context, store.Approval) error
	UpdateSyncApproval(context.Context, store.Approval, device.ResolvedTarget, device.CallInfo) (store.Approval, error)
}

type Router struct {
	db     policyStore
	next   device.Caller
	queue  *HumanQueue
	review ReviewFunc
}

func NewRouter(db *store.Store, next device.Caller, queue *HumanQueue, review ReviewFunc) *Router {
	return &Router{db: db, next: next, queue: queue, review: review}
}

type routedCall struct {
	target               device.ResolvedTarget
	request              device.ExecRequest
	identity             device.CallInfo
	id                   string
	cancel               context.CancelCauseFunc
	dispatched           bool // Guarded by HumanQueue.mu.
	agentLocalAsk        bool // First policy decision, guarded by HumanQueue.mu.
	policy, approvalWait time.Duration
}

// Call authorizes and dispatches a synchronous tool request with an already
// resolved target. Synchronous execution uses the tool's default limits.
func (r *Router) Call(ctx context.Context, target device.ResolvedTarget, req device.ExecRequest) (result device.CallResult) {
	identity := device.CallInfoFrom(ctx)
	if identity.OwnerUserID == "" || target.OwnerUserID != identity.OwnerUserID || !device.ValidDeviceID(target.DeviceID) {
		return device.CallResult{Result: device.StatusFailure(device.StatusDenied, "request has no authorized device target")}
	}
	call := routedCall{target: target, request: req, identity: identity}
	defer func() {
		result.Policy, result.ApprovalWait, result.ApprovalSource = call.policy, call.approvalWait, call.target.ApprovalSource
		if !result.Dispatched && result.Meta != nil && result.Meta.Status == device.StatusCancelled && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			result.Result = device.StatusFailure(device.StatusTimeout, "tool call timed out")
		}
		value, err := result.RoutedValue(target.DeviceID)
		if err != nil {
			result.Result = device.WithDevice(device.StatusFailure(device.StatusInternalError, "tool result could not be encoded"), target.DeviceID)
			result.ReceivedReply = false
			return
		}
		result.Value = value
	}()
	if !device.ValidDeviceOperation(req.Name) {
		return device.CallResult{Result: device.StatusFailure(device.StatusDenied, "unknown device tool")}
	}
	if r.queue == nil {
		return device.CallResult{Result: device.StatusFailure(device.StatusUnavailable, "approval queue is unavailable")}
	}

	callCtx := r.queue.track(ctx, &call)
	defer r.queue.finish(&call)
	if failure := r.authorize(callCtx, &call); failure != nil {
		return device.CallResult{Result: *failure}
	}
	return r.dispatch(callCtx, call.target, call.request)
}

func (r *Router) authorize(ctx context.Context, call *routedCall) (failure *device.Result) {
	policyCtx, span := telemetry.Start(ctx, "policy.evaluate")
	defer span.End()
	defer func() {
		outcome := telemetry.OutcomeOK
		if failure != nil {
			outcome = telemetry.Outcome(failure.Meta.Status)
		}
		span.Set(telemetry.Attributes{Outcome: outcome})
	}()
	span.Set(telemetry.Attributes{
		DeviceID: call.target.DeviceID, ToolName: call.request.Name,
		GrantID: call.identity.GrantID, RequestID: call.identity.RequestID,
	})

	started := time.Now()
	decision, failure := r.evaluate(policyCtx, call)
	call.policy = time.Since(started)
	if failure != nil {
		return failure
	}
	// Until the first decision is known, policy writes must assume no host
	// restriction masks a Hub policy change.
	if decision.AgentLocalAsk {
		r.queue.mu.Lock()
		call.agentLocalAsk = true
		r.queue.mu.Unlock()
	}
	span.Set(telemetry.Attributes{PolicyMode: string(decision.Mode)})

	if decision.Mode == ModeAsk || decision.Mode == ModeAuto {
		// Own one immutable argument snapshot through review, preview and dispatch.
		call.request.Args = bytes.Clone(call.request.Args)
		call.target.ApprovalFingerprint = call.target.Info.ApprovalScope().Fingerprint()
		started = time.Now()
		failure = r.approve(policyCtx, call, decision)
		call.approvalWait = time.Since(started)
		span.Set(telemetry.Attributes{ApprovalSource: string(call.target.ApprovalSource)})
		if failure != nil {
			return failure
		}

		started = time.Now()
		failure = r.refreshApprovedTarget(policyCtx, call, decision)
		call.policy += time.Since(started)
		if failure != nil {
			return failure
		}
	}
	started = time.Now()
	status := r.queue.admitDispatch(ctx, call)
	call.policy += time.Since(started)
	if status != "" {
		return approvalFailure(status)
	}
	return nil
}

func (r *Router) evaluate(ctx context.Context, call *routedCall) (PolicyDecision, *device.Result) {
	if status := cancellationStatus(ctx); status != "" {
		return PolicyDecision{}, approvalFailure(status)
	}
	decision, err := r.db.EvaluateToolCall(ctx, call.target, call.request.Name, call.identity)
	if status := cancellationStatus(ctx); status != "" {
		return PolicyDecision{}, approvalFailure(status)
	}
	if err == nil {
		switch decision.Mode {
		case ModeAllow, ModeAsk, ModeAuto:
			return decision, nil
		case ModeDeny:
			return decision, decisionFailure(decision.DenyReason)
		}
	}
	return PolicyDecision{}, callFailure(device.StatusUnavailable, "tool policy is temporarily unavailable")
}

func decisionFailure(reason string) *device.Result {
	switch reason {
	case device.StatusPaused:
		return callFailure(device.StatusPaused, "tool execution is paused for maintenance")
	case device.StatusRevoked:
		return callFailure(device.StatusDenied, "request authorization was revoked")
	case "device_disabled":
		return callFailure(device.StatusDenied, "device is disabled")
	case "device_changed":
		return callFailure(device.StatusDenied, "device credentials or ownership changed")
	case "pat_scope":
		return callFailure(device.StatusDenied, "tool or device is not permitted for this access token")
	case "agent_disabled":
		return new(device.StatusFailureWithApproval(device.StatusDenied, "tool is unavailable on the device", "policy"))
	case "policy_deny":
		return new(device.StatusFailureWithApproval(device.StatusDenied, "tool is denied by policy", "policy"))
	default:
		return callFailure(device.StatusDenied, "tool is denied")
	}
}

func (r *Router) refreshApprovedTarget(ctx context.Context, call *routedCall, original PolicyDecision) *device.Result {
	ctx, span := telemetry.Start(ctx, "policy.recheck")
	defer span.End()
	target := &call.target
	record, found, err := r.next.GetDevice(ctx, call.identity.OwnerUserID, target.DeviceID)
	if status := cancellationStatus(ctx); status != "" {
		return approvalFailure(status)
	}
	if err != nil {
		return callFailure(device.StatusUnavailable, "device availability is temporarily unavailable")
	}
	sameDevice := found && record.Info.OwnerUserID == target.OwnerUserID && record.Info.ID == target.DeviceID
	if sameDevice {
		if subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(target.TokenHash)) != 1 {
			return callFailure(device.StatusDenied, "device credentials changed while awaiting approval; submit the request again for approval")
		}
		target.Info, target.Generation = record.Info, record.Epoch
	}
	decision, failure := r.evaluate(ctx, call)
	if failure != nil {
		if decision.DenyReason == "agent_disabled" && device.IsCapabilityTool(call.request.Name) {
			return callFailure(device.ApprovalContextChanged, "device capability contract changed while awaiting approval")
		}
		return failure
	}
	if !sameDevice || !record.Info.Online {
		return r.approvedRouteFailure(ctx, call, sameDevice)
	}
	if record.Info.ApprovalScope().Fingerprint() != target.ApprovalFingerprint {
		failure := device.ApprovalScopeFailure()
		return &failure
	}
	if err := device.VerifyCapabilityExecution(record.Info.CapabilityManifests, call.request.Name, call.request.Args, false, ""); err != nil {
		return callFailure(device.ApprovalContextChanged, "device capability contract changed while awaiting approval")
	}
	if decision.Mode != original.Mode || decision.OnTimeout != original.OnTimeout {
		return callFailure(device.StatusDenied, "tool policy changed while awaiting approval")
	}
	return nil
}

func approvalFailure(status string) *device.Result {
	switch status {
	case device.ApprovalContextChanged:
		return callFailure(status, "capability definition changed; refresh device capabilities and retry")
	case device.StatusInvalid:
		return callFailure(status, "invalid capability arguments")
	case device.StatusCancelled:
		return callFailure(status, "tool call was cancelled")
	case device.StatusBusy:
		return callFailure(status, "approval queue is full")
	case device.StatusUnavailable:
		return callFailure(status, "tool approval is temporarily unavailable")
	default:
		return callFailure(device.StatusDenied, "tool approval was denied")
	}
}

func callFailure(status, message string) *device.Result {
	result := device.StatusFailure(status, message)
	return &result
}

func (r *Router) dispatch(ctx context.Context, target device.ResolvedTarget, req device.ExecRequest) device.CallResult {
	ctx, span := telemetry.Start(ctx, "tunnel.dispatch", telemetry.WithClientKind())
	defer span.End()
	span.Set(telemetry.Attributes{DeviceID: target.DeviceID, ToolName: req.Name, AgentPlatform: target.Info.Platform})
	result := r.next.Call(ctx, target, req.Name, req.Args)
	result.Dispatched = true
	attrs := telemetry.Attributes{Outcome: telemetry.OutcomeOK, ToolName: req.Name, AgentExecMS: result.ExecMS, AgentProcessMS: result.ProcessMS, TunnelConnEpoch: result.ConnID}
	if result.IsError && !result.ReceivedReply {
		attrs.Outcome = telemetry.OutcomeError
		if result.Meta != nil {
			switch result.Meta.Status {
			case device.StatusDenied, device.StatusOffline, device.StatusBusy, device.StatusDisconnected, device.StatusTimeout, device.StatusCancelled, device.StatusInvalid:
				attrs.Outcome = telemetry.Outcome(result.Meta.Status)
			}
		}
	}
	span.Set(attrs)
	return result
}
