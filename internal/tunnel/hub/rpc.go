package hub

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"sync"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type pendingCall struct {
	id       string
	reply    chan proto.ToolResult
	outbound *proto.OutboundCall
}

type callTable struct {
	mu      sync.Mutex
	nextID  uint64
	pending map[string]*pendingCall
}

func (t *callTable) reserve() *pendingCall {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.pending) >= proto.MaxCalls {
		return nil
	}
	t.nextID++
	id := strconv.FormatUint(t.nextID, 10)
	call := &pendingCall{id: id, reply: make(chan proto.ToolResult, 1)}
	if t.pending == nil {
		t.pending = make(map[string]*pendingCall)
	}
	t.pending[id] = call
	return call
}

func (t *callTable) remove(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.pending, id)
}

func (t *callTable) complete(id string, result proto.ToolResult) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if call, exists := t.pending[id]; exists {
		delete(t.pending, id)
		call.reply <- result
	}
}

// Call dispatches to the credential and generation selected by the resolver
// and authorized by the policy layer.
func (d *DeviceCatalog) Call(ctx context.Context, target device.ResolvedTarget, name string, args json.RawMessage) (result device.CallResult) {
	if err := ctx.Err(); err != nil {
		result.Result, _ = proto.CallCancelled(err)
		return result
	}
	call := device.CallInfoFrom(ctx)
	trace := proto.CallTrace{RequestID: call.RequestID, GrantID: call.GrantID}
	if !device.ValidDeviceID(target.DeviceID) || target.OwnerUserID == "" ||
		call.OwnerUserID != target.OwnerUserID || target.TokenHash == "" {
		return device.CallResult{Result: device.StatusFailure(device.StatusDenied, "request has no authorized device target")}
	}
	if !trace.Valid() {
		return device.CallResult{Result: device.StatusFailure(device.StatusDenied, "invalid call metadata")}
	}
	if !device.ValidToolNameSyntax(name) {
		return device.CallResult{Result: device.StatusFailure(device.StatusInvalid, "invalid tool name")}
	}
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	session, pending, failure := d.dispatchCall(ctx, target, proto.ToolCall{
		Name: name, Args: args, Trace: trace, ApprovalFingerprint: target.ApprovalFingerprint,
	})
	if pending == nil {
		return device.CallResult{Result: device.WithDevice(failure, target.DeviceID)}
	}
	reply, received := session.awaitCall(ctx, pending, name)
	result.Result = device.WithDevice(reply.Result, target.DeviceID)
	result.ConnID, result.ReceivedReply = session.Epoch, received
	if stats := boundedSyncExecStats(reply.Stats); stats != nil {
		result.ExecMS = &stats.ExecMs
		if device.IsCommandExecutionTool(name) {
			result.ProcessMS = stats.ProcessMs
		}
	}
	return result
}

func boundedSyncExecStats(stats *proto.ExecStats) *proto.ExecStats {
	// The complete synchronous MCP call has a 160 second deadline, including
	// approval and execution. An executor duration cannot exceed that budget.
	if stats = boundedExecStats(stats); stats == nil || stats.ExecMs > 160_000 {
		return nil
	}
	return stats
}

func (d *DeviceCatalog) dispatchCall(ctx context.Context, target device.ResolvedTarget, payload proto.ToolCall) (*Session, *pendingCall, device.Result) {
	id := target.DeviceID
	// A handshake still reconciling its jobs has no published route. Calls
	// for that device can finish without waiting on the registration gate.
	if d.registry.session(id) == nil {
		return nil, nil, device.StatusFailure(device.StatusOffline, "device is offline")
	}
	unlock, err := d.gates.Lock(ctx, id)
	if err != nil {
		failure, _ := proto.CallCancelled(err)
		return nil, nil, failure
	}
	defer unlock()

	s := d.registry.session(id)
	if s == nil {
		return nil, nil, device.StatusFailure(device.StatusDisconnected, "device disconnected")
	}
	if s.Device.Owner != target.OwnerUserID || !sameTokenHash(s.Device.TokenHash, target.TokenHash) {
		return nil, nil, device.StatusFailure(device.StatusDenied, "device credentials changed while preparing the call")
	}
	if target.Generation != 0 && target.Generation != s.Epoch {
		return nil, nil, device.StatusFailure(device.StatusDenied, "device connection changed while preparing the call")
	}
	info := s.routingInfo()
	if payload.ApprovalFingerprint != "" && info.ApprovalScope().Fingerprint() != payload.ApprovalFingerprint {
		return nil, nil, device.ApprovalScopeFailure()
	}
	if slices.Contains(info.Deny, payload.Name) {
		return nil, nil, device.StatusFailure(device.StatusDenied, "tool is unavailable on the device")
	}
	if slices.Contains(info.Ask, payload.Name) && target.ApprovalSource != device.ApprovalHuman {
		return nil, nil, device.StatusFailure(device.StatusDenied, "tool requires human approval on the device")
	}
	if err := device.VerifyCapabilityExecution(info.CapabilityManifests, payload.Name, payload.Args, true, target.ApprovalSource); err != nil {
		if err == device.ErrCapabilityHumanRequired {
			return nil, nil, device.StatusFailure(device.StatusDenied, "tool requires human approval on the device")
		}
		return nil, nil, device.StatusFailure(device.ApprovalContextChanged, "device capability contract changed")
	}
	if !s.route.CanDispatch() {
		if s.Ctx.Err() != nil {
			return nil, nil, device.StatusFailure(device.StatusDisconnected, "device disconnected")
		}
		return nil, nil, device.StatusFailure(device.StatusBusy, "device is updating")
	}

	call := s.calls.reserve()
	if call == nil {
		return nil, nil, proto.CallLimitResult()
	}
	frame, err := proto.Encode(proto.KindToolCall, call.id, payload)
	if err != nil {
		s.calls.remove(call.id)
		return nil, nil, device.StatusFailure(device.StatusInvalid, "invalid or oversized tool arguments")
	}
	var full bool
	sent := s.route.TryQueue(func() bool {
		outbound, queued, queueFull := s.SendCall(ctx, frame, func() { s.calls.remove(call.id) })
		full = queueFull
		if queued {
			s.recordDispatchLocked(payload.Trace.GrantID, payload.Name, d.registry.now())
			s.calls.mu.Lock()
			call.outbound = outbound
			s.calls.mu.Unlock()
		}
		return queued
	})
	if sent {
		return s, call, device.Result{}
	}
	s.calls.remove(call.id)
	if err := ctx.Err(); err != nil {
		failure, _ := proto.CallCancelled(err)
		return nil, nil, failure
	}
	if s.Ctx.Err() != nil {
		return nil, nil, device.StatusFailure(device.StatusDisconnected, "device disconnected")
	}
	if full {
		return nil, nil, device.StatusFailure(device.StatusBusy, "device send queue is full")
	}
	return nil, nil, device.StatusFailure(device.StatusBusy, "device is updating")
}

func (s *Session) awaitCall(ctx context.Context, call *pendingCall, tool string) (proto.ToolResult, bool) {
	select {
	case reply := <-call.reply:
		return reply, true
	case <-ctx.Done():
	case <-s.Ctx.Done():
	}

	s.calls.mu.Lock()
	defer s.calls.mu.Unlock()
	// A delivered result wins a simultaneous request or session cancellation.
	select {
	case reply := <-call.reply:
		return reply, true
	default:
	}
	// On a live connection keep the slot until the Agent replies or the writer skips the call.
	skipped := s.CancelCall(call.id, call.outbound)
	disconnected := s.Ctx.Err() != nil
	if disconnected {
		delete(s.calls.pending, call.id)
	}
	if !skipped && device.IsConditionalFileTool(tool) {
		return proto.ToolResult{Result: device.StatusFailure(device.StatusExecutionOutcomeUnknown,
			"No file write receipt was received. The change may have been published. Read and compare the file before any further write.")}, false
	}
	if disconnected {
		return proto.ToolResult{Result: device.StatusFailure(device.StatusDisconnected, "device disconnected")}, false
	}
	failure, _ := proto.CallCancelled(ctx.Err())
	return proto.ToolResult{Result: failure}, false
}

// cancelPendingCalls prevents queued synchronous calls from starting while a
// revoked connection remains open long enough to flush job cancellations.
func (s *Session) cancelPendingCalls() {
	s.calls.mu.Lock()
	defer s.calls.mu.Unlock()
	for id, call := range s.calls.pending {
		if call.outbound != nil {
			s.CancelCall(id, call.outbound)
		}
	}
}
