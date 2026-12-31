package toolpolicy

import "github.com/Ha1baraA1/open-remote-mcp/internal/device"

type (
	PolicyDecision = device.PolicyDecision
	ApprovalSource = device.ApprovalSource
)

const (
	ModeAllow       = device.ModeAllow
	ModeAuto        = device.ModeAuto
	ModeAsk         = device.ModeAsk
	ModeDeny        = device.ModeDeny
	ApprovalNone    = device.ApprovalNone
	ApprovalHuman   = device.ApprovalHuman
	ApprovalAuto    = device.ApprovalAuto
	ApprovalTimeout = device.ApprovalTimeout
)
