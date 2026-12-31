package telemetry

import "github.com/Ha1baraA1/open-remote-mcp/internal/device"

// Result identifies the boundary and fixed reason for a completed call or job.
type Result struct {
	Source string
	Reason string
}

// Valid limits exported attribution to the supported pairs, including ambiguous
// reasons such as busy and cancelled whose meaning depends on the boundary.
func (r Result) Valid() bool {
	switch r.Source {
	case "none":
		return r.Reason == device.StatusOK
	case "command":
		return oneOf(r.Reason, device.StatusNonzeroExit, device.StatusTimeout)
	case "executor":
		return oneOf(r.Reason, device.StatusPanic, device.StatusTimeout, device.StatusCommandFailed, device.StatusBusy,
			device.StatusFileChanged, device.StatusFileExists, device.StatusFilePublishedUnsynced,
			device.StatusResultTooLarge, device.StatusResultUnavailable, device.StatusAgentRestarted, device.StatusCancelled, device.StatusToolError)
	case "tunnel":
		return oneOf(r.Reason, device.StatusDisconnected, device.StatusAgentDisconnected, device.StatusOffline, device.StatusBusy, device.StatusExecutionOutcomeUnknown)
	case "hub":
		return oneOf(r.Reason, device.StatusReplyTimeout, device.StatusDispatchTimeout, device.StatusExecutionTimeout, device.StatusUnavailable, device.StatusInternalError)
	case "policy":
		return oneOf(r.Reason, device.StatusDenied, device.StatusApprovalTimeout, device.StatusPaused, device.StatusBusy)
	case "request":
		return oneOf(r.Reason, device.StatusCancelled, device.StatusInvalid, device.StatusDeviceRequired, device.StatusUnknownDevice, device.StatusProtocolError)
	case "unknown":
		return r.Reason == device.StatusToolError
	default:
		return false
	}
}

// ClassifyAgentResult accepts only statuses valid for an actual executor reply.
func ClassifyAgentResult(tool string, result device.Result, approvalBound bool) Result {
	status, nonzeroExit := "", false
	if result.Meta != nil {
		status = result.Meta.Status
		nonzeroExit = result.Meta.ExitCode != nil && *result.Meta.ExitCode != 0
	}
	isCommand := device.IsCommandExecutionTool(tool)
	if isCommand && nonzeroExit && (!result.IsError || status == device.StatusNonzeroExit) {
		return Result{Source: "command", Reason: device.StatusNonzeroExit}
	}
	if !result.IsError {
		return Result{Source: "none", Reason: device.StatusOK}
	}
	status = device.ToolErrorCode(tool, status)
	switch status {
	case device.StatusDenied:
		return Result{Source: "policy", Reason: device.StatusDenied}
	case device.ApprovalContextChanged:
		if approvalBound {
			return Result{Source: "policy", Reason: device.StatusDenied}
		}
	case device.StatusCommandTimeout:
		return Result{Source: "command", Reason: device.StatusTimeout}
	case device.StatusTimeout, device.StatusPanic, device.StatusBusy, device.StatusResultTooLarge, device.StatusCancelled,
		device.StatusCommandFailed, device.StatusFileChanged, device.StatusFileExists, device.StatusFilePublishedUnsynced:
		return Result{Source: "executor", Reason: status}
	}
	return Result{Source: "executor", Reason: device.StatusToolError}
}

// ClassifyJob combines the durable terminal status with the code validated
// when the job was settled. Older jobs may have an empty error code.
func ClassifyJob(status, errorCode string) Result {
	switch status {
	case "succeeded":
		return Result{Source: "none", Reason: device.StatusOK}
	case "denied":
		return Result{Source: "policy", Reason: device.StatusDenied}
	case "approval_timeout":
		return Result{Source: "policy", Reason: device.StatusApprovalTimeout}
	case "cancelled":
		switch errorCode {
		case device.StatusRevoked, device.StatusPolicyChanged, device.ApprovalContextChanged:
			return Result{Source: "policy", Reason: device.StatusDenied}
		case device.StatusCancelled:
			return Result{Source: "request", Reason: device.StatusCancelled}
		}
	case "failed":
		switch errorCode {
		case device.StatusNonzeroExit:
			return Result{Source: "command", Reason: device.StatusNonzeroExit}
		case device.StatusCommandTimeout:
			return Result{Source: "command", Reason: device.StatusTimeout}
		case device.StatusPanic, device.StatusTimeout, device.StatusCommandFailed, device.StatusBusy,
			device.StatusFileChanged, device.StatusFileExists, device.StatusFilePublishedUnsynced,
			device.StatusResultTooLarge, device.StatusResultUnavailable, device.StatusAgentRestarted, device.StatusCancelled, device.StatusToolError:
			return Result{Source: "executor", Reason: errorCode}
		case device.StatusAgentDisconnected, device.StatusExecutionOutcomeUnknown:
			return Result{Source: "tunnel", Reason: errorCode}
		case device.StatusDispatchTimeout, device.StatusExecutionTimeout, device.StatusUnavailable, device.StatusInternalError:
			return Result{Source: "hub", Reason: errorCode}
		case device.StatusDispatchFailed:
			return Result{Source: "hub", Reason: device.StatusInternalError}
		case device.StatusDispatchInvalid:
			return Result{Source: "request", Reason: device.StatusInvalid}
		}
	}
	return Result{Source: "unknown", Reason: device.StatusToolError}
}
