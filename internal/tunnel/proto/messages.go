package proto

import (
	"context"
	"errors"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

const (
	ConnectPath         = "/agent/connect"
	DeviceIDHeader      = "X-Device-Id"
	HeartbeatInterval   = 15 * time.Second
	ControlReplyGrace   = 2 * HeartbeatInterval
	heartbeatTimeout    = 45 * time.Second
	HandshakeTimeout    = 10 * time.Second
	WriteTimeout        = 5 * time.Second
	writeStallTimeout   = 15 * time.Second
	writeBytesPerSec    = 128 << 10
	writeChunkBytes     = 64 << 10
	maxPooledReadBuffer = 256 << 10
	MaxCalls            = 32
	MaxArguments        = limits.ToolArgumentsBytes
	MaxAgentMessage     = limits.AgentMessageBytes
	MaxResultMessage    = limits.ToolResultBytes
	MaxHubMessage       = limits.HubMessageBytes
	MaxAuditIDLength    = 256
)

func CallLimitResult() device.Result {
	return device.StatusFailure(device.StatusBusy, "device call limit reached")
}

// CallCancelled returns the wire-visible result for an interrupted call.
func CallCancelled(err error) (device.Result, string) {
	if errors.Is(err, context.DeadlineExceeded) {
		return device.StatusFailure(device.StatusTimeout, context.DeadlineExceeded.Error()), device.StatusTimeout
	}
	return device.StatusFailure(device.StatusCancelled, context.Canceled.Error()), device.StatusCancelled
}

func ValidHeaderValue(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for i := range len(value) {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// EncodeToolResult bounds the complete wire frame and returns the result
// actually written. Only tool and job result frames use this encoder.
func EncodeToolResult(kind Kind, id string, result device.Result, stats *ExecStats) (ToolResult, []byte, error) {
	if kind != KindToolResult && kind != KindJobResult {
		return ToolResult{}, nil, ErrInvalidPayload
	}
	spec := kindSpecs[kind]
	if !validID(spec, id) {
		return ToolResult{}, nil, ErrInvalidEnvelope
	}
	payload := ToolResult{Result: result, Stats: stats}
	if err := validatePayload(kind, &payload); err != nil {
		return ToolResult{}, nil, err
	}
	fitted, frame := limits.FitJSONResult(result, spec.MaxSize, func(candidate device.Result) ([]byte, error) {
		return marshalFrame(kind, id, ToolResult{Result: candidate, Stats: stats})
	})
	if len(frame) == 0 || len(frame) > spec.MaxSize {
		return ToolResult{}, nil, ErrFrameTooLarge
	}
	payload.Result = fitted
	return payload, frame, nil
}
