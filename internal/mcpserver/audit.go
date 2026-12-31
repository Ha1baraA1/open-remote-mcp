package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func contextFailure(ctx context.Context) device.Result {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return device.StatusFailure(device.StatusTimeout, "tool call timed out")
	}
	return device.StatusFailure(device.StatusCancelled, "tool call was cancelled")
}

type toolResultSummary struct {
	device.CallStats
	device.ResultMeta
	bytes         int
	isError       bool
	redacted      bool
	encodingError bool
	resultJSON    json.RawMessage
}

func summarizeToolResult(result mcp.Result) toolResultSummary {
	tool, ok := result.(*mcp.CallToolResult)
	if !ok || tool == nil {
		return toolResultSummary{}
	}
	raw, _ := tool.StructuredContent.(json.RawMessage)
	return toolResultSummary{bytes: len(raw), isError: tool.IsError}
}

// Only a received reply can carry executor statuses. A cancelled request
// may already have a completed reply, so classify the result without reading ctx.
func (s toolResultSummary) classify(tool string, rpcErr error) (string, telemetry.Result) {
	if rpcErr != nil {
		return device.StatusProtocolError, telemetry.Result{Source: "request", Reason: device.StatusProtocolError}
	}
	if s.encodingError || !s.ReceivedReply && s.Status == device.StatusInternalError {
		return device.StatusInternalError, telemetry.Result{Source: "hub", Reason: device.StatusInternalError}
	}
	if s.ReceivedReply {
		result := device.Result{IsError: s.isError, Meta: &s.ResultMeta}
		attribution := telemetry.ClassifyAgentResult(tool, result, s.ApprovalSource == device.ApprovalHuman)
		if !s.isError {
			return "", attribution
		}
		if attribution.Reason == device.StatusToolError || attribution.Reason == device.StatusNonzeroExit {
			return device.StatusToolError, attribution
		}
		return s.Status, attribution
	}
	if !s.isError {
		if device.IsCommandExecutionTool(tool) && s.ExitCode != nil && *s.ExitCode != 0 {
			return "", telemetry.Result{Source: "command", Reason: device.StatusNonzeroExit}
		}
		return "", telemetry.Result{Source: "none", Reason: device.StatusOK}
	}
	switch s.Status {
	case device.StatusDenied, device.ApprovalContextChanged:
		return s.Status, telemetry.Result{Source: "policy", Reason: device.StatusDenied}
	case device.StatusApprovalTimeout, device.StatusPaused:
		return s.Status, telemetry.Result{Source: "policy", Reason: s.Status}
	case device.StatusBusy:
		if !s.Dispatched {
			return s.Status, telemetry.Result{Source: "policy", Reason: s.Status}
		}
		fallthrough
	case device.StatusOffline, device.StatusDisconnected, device.StatusExecutionOutcomeUnknown:
		return s.Status, telemetry.Result{Source: "tunnel", Reason: s.Status}
	case device.StatusDeviceRequired, device.StatusUnknownDevice, device.StatusInvalid, device.StatusCancelled:
		return s.Status, telemetry.Result{Source: "request", Reason: s.Status}
	case device.StatusConflict:
		return device.StatusToolError, telemetry.Result{Source: "request", Reason: device.StatusInvalid}
	case device.StatusUnavailable:
		return s.Status, telemetry.Result{Source: "hub", Reason: device.StatusUnavailable}
	case device.StatusTimeout:
		return s.Status, telemetry.Result{Source: "hub", Reason: device.StatusReplyTimeout}
	case device.StatusResultTooLarge:
		return s.Status, telemetry.Result{Source: "executor", Reason: s.Status}
	}
	return device.StatusToolError, telemetry.Result{Source: "unknown", Reason: device.StatusToolError}
}

func (s *server) rejectRequest(w http.ResponseWriter, r *http.Request, message string, status int, reason string) {
	method := "other"
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodDelete, http.MethodHead:
		method = r.Method
	}
	s.log.DebugContext(r.Context(), "MCP HTTP request rejected", "http_method", method, "http_status", status, "reason", reason)
	if r.ProtoMajor == 1 && r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		// net/http may otherwise drain an unread body before writing the error
		// or while closing the connection.
		w.Header().Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, message, status)
}
