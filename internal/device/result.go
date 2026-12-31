package device

import (
	"encoding/json"
	"fmt"
	"maps"
	"time"
)

// Result status codes shared across execution, tunnel, job settlement and telemetry.
const (
	StatusOK                      = "ok"
	StatusBusy                    = "busy"
	StatusTimeout                 = "timeout"
	StatusCancelled               = "cancelled"
	StatusDenied                  = "denied"
	StatusPaused                  = "paused"
	StatusOffline                 = "offline"
	StatusDisconnected            = "disconnected"
	StatusInvalid                 = "invalid"
	StatusConflict                = "conflict"
	StatusFileChanged             = "file_changed"
	StatusFileExists              = "file_exists"
	StatusFilePublishedUnsynced   = "file_published_unsynced"
	StatusUnavailable             = "unavailable"
	StatusInternalError           = "internal_error"
	StatusProtocolError           = "protocol_error"
	StatusUnknownDevice           = "unknown_device"
	StatusDeviceRequired          = "device_required"
	StatusPanic                   = "panic"
	StatusNonzeroExit             = "nonzero_exit"
	StatusCommandTimeout          = "command_timeout"
	StatusCommandFailed           = "command_failed"
	StatusResultTooLarge          = "result_too_large"
	StatusResultUnavailable       = "result_unavailable"
	StatusToolError               = "tool_error"
	StatusApprovalTimeout         = "approval_timeout"
	StatusPolicyChanged           = "policy_changed"
	StatusRevoked                 = "revoked"
	StatusReplyTimeout            = "reply_timeout"
	StatusDispatchTimeout         = "dispatch_timeout"
	StatusExecutionTimeout        = "execution_timeout"
	StatusDispatchFailed          = "dispatch_failed"
	StatusDispatchInvalid         = "dispatch_invalid"
	StatusAgentRestarted          = "agent_restarted"
	StatusAgentDisconnected       = "agent_disconnected"
	StatusExecutionOutcomeUnknown = "execution_outcome_unknown"
)

// ToolErrorCode scopes executor-specific errors to the operation selected by the Hub.
func ToolErrorCode(tool, code string) string {
	switch code {
	case StatusFileExists:
		if tool != ToolWriteFile {
			return StatusToolError
		}
	case StatusFileChanged, StatusFilePublishedUnsynced:
		if !IsConditionalFileTool(tool) {
			return StatusToolError
		}
	case StatusCommandFailed, StatusCommandTimeout, StatusNonzeroExit:
		if !IsCommandExecutionTool(tool) {
			return StatusToolError
		}
	}
	return code
}

// Image carries a model-friendly encoded image alongside a tool's JSON metadata.
type Image struct {
	Data     []byte `json:"data"`
	MIMEType string `json:"mime_type"`
}

type ResultMeta struct {
	ExitCode  *int   `json:"exit_code,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Status    string `json:"status,omitempty"`
}

// Result contains the tool's JSON value, including structured failures such as an offline device.
type Result struct {
	Value   any         `json:"value"`
	Image   *Image      `json:"image,omitempty"`
	IsError bool        `json:"is_error,omitempty"`
	Meta    *ResultMeta `json:"meta,omitempty"`
	// ProcessMs is local execution metadata, reported separately from tool output.
	ProcessMs *int64 `json:"-"`
}

func Failure(message string) Result {
	return Result{IsError: true, Value: map[string]string{"error": message}}
}

// CommandTimeoutError keeps the cause when either the command or its enclosing job times out.
func CommandTimeoutError(err error) error {
	return fmt.Errorf("%w. External tasks may continue and side effects may remain. Check services, processes, locks and artifacts before retrying.", err)
}

func StatusFailure(status, message string) Result {
	return StatusFailureWithApproval(status, message, "")
}

// The public failure can identify a policy denial without recording an approval.
func StatusFailureWithApproval(status, message, source string) Result {
	fields := map[string]any{"error": message, "status": status}
	if source != "" {
		fields["approval_source"] = source
	}
	return Result{
		Value:   fields,
		IsError: true,
		Meta:    &ResultMeta{Status: status},
	}
}

// WithDevice adds the Hub's authoritative route without trusting Agent output.
func WithDevice(result Result, id string) Result {
	value, err := result.RoutedValue(id)
	if err != nil {
		return WithDevice(Failure("tool result could not be encoded"), id)
	}
	result.Value = value
	return result
}

func withDeviceField[T any](fields map[string]T, id T) map[string]T {
	out := make(map[string]T, len(fields)+1)
	maps.Copy(out, fields)
	out["device"] = id
	return out
}

// RoutedValue exposes encoding failures to callers that audit the final response.
func (result Result) RoutedValue(id string) (any, error) {
	if id == "" {
		return result.Value, nil
	}
	switch m := result.Value.(type) {
	case map[string]any:
		return withDeviceField[any](m, id), nil
	case map[string]string:
		return withDeviceField(m, id), nil
	case map[string]json.RawMessage:
		rawID, _ := json.Marshal(id)
		return withDeviceField(m, json.RawMessage(rawID)), nil
	}
	raw, err := json.Marshal(result.Value)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		fields = map[string]json.RawMessage{"result": raw}
	}
	fields["device"], _ = json.Marshal(id)
	return fields, nil
}

type RoutingCandidate struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

// RoutingFailure includes only information useful for choosing an enabled device.
func RoutingFailure(message, status, id string, devices []Info) Result {
	return RoutingFailureFiltered(message, status, id, devices, nil)
}

// RoutingFailureFiltered hides non-visible devices from candidate suggestions
// while preserving offline_since for an explicitly targeted offline device.
func RoutingFailureFiltered(message, status, id string, devices []Info, visible func(Info) bool) Result {
	candidates := make([]RoutingCandidate, 0, len(devices))
	var offlineSince *time.Time
	for _, info := range devices {
		if status == StatusOffline && info.ID == id {
			offlineSince = info.OfflineSince
		}
		if visible == nil || visible(info) {
			candidates = append(candidates, RoutingCandidate{info.ID, info.Description})
		}
	}
	fields := map[string]any{"error": message, "status": status, "candidates": candidates}
	if id != "" {
		fields["device"] = id
	}
	if offlineSince != nil {
		fields["offline_since"] = offlineSince
	}
	return Result{Value: fields, IsError: true, Meta: &ResultMeta{Status: status}}
}
