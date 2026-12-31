package device

import (
	"context"
	"encoding/json"
	"time"
)

// ProgressSink receives a portion of an executing tool's output.
type ProgressSink func(stream, chunk string)

type ExecRequest struct {
	Name    string
	Args    json.RawMessage
	Timeout time.Duration // Zero uses the synchronous tool timeout rules.
	Sink    ProgressSink  // Optional progress callback.
	// ApprovalFingerprint must match the snapshot selected for execution when set.
	ApprovalFingerprint string
}

type Executor interface {
	Execute(ctx context.Context, req ExecRequest) Result
}
