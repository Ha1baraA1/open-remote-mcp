package device

import (
	"context"
	"encoding/json"
	"time"
)

// DeviceRecord pairs device facts with routing credentials for use inside the Hub.
type DeviceRecord struct {
	Info      Info
	TokenHash string
	Epoch     uint64 // Zero for offline devices.
}

// ResolvedTarget is the routing snapshot passed between authorization and dispatch.
type ResolvedTarget struct {
	DeviceID            string
	OwnerUserID         string
	TokenHash           string // Remains a credential fence when Generation is zero.
	Generation          uint64
	Info                Info
	ApprovalFingerprint string
	ApprovalSource      ApprovalSource
}

// Catalog exposes only enabled devices in the requested owner's scope.
type Catalog interface {
	GetDevice(ctx context.Context, ownerUserID, deviceID string) (DeviceRecord, bool, error)
	// ListOwnedRecords returns enabled devices in device ID order.
	ListOwnedRecords(ctx context.Context, ownerUserID string) ([]DeviceRecord, error)
}

// CallStats records facts from one synchronous call. A queued call has a
// connection ID even if its reply is lost.
type CallStats struct {
	Dispatched, ReceivedReply bool
	ConnID                    uint64
	ExecMS, ProcessMS         *int64
	Policy, ApprovalWait      time.Duration
	ApprovalSource            ApprovalSource
}

type CallResult struct {
	Result
	CallStats `json:"-"`
}

type Caller interface {
	Catalog
	Call(ctx context.Context, target ResolvedTarget, tool string, args json.RawMessage) CallResult
}
