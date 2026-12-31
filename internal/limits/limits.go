// Package limits defines the shared byte budgets for tool calls and their transport.
package limits

const (
	MCPRequestBytes      = 64 << 20
	MCPInFlightBodyBytes = 128 << 20
	ToolArgumentsBytes   = MCPRequestBytes - (16 << 10)
	AgentMessageBytes    = MCPRequestBytes
	ToolResultBytes      = 8 << 20
	SyncCallResultBytes  = 512 << 10
	HubMessageBytes      = 16 << 20
	QueuedArgumentBytes  = 128 << 20

	JobSlots                     = 8
	JobArgumentsBytes            = 4 << 20
	JobMaxTimeoutSeconds         = 7200
	JobDefaultApprovalTTLSeconds = 1800
	JobDefaultRetentionDays      = 7
	JobMaxRetentionDays          = 365
	JobDefaultMaxRetained        = 500
	JobMaxRetained               = 5000
	JobMaxApprovalTTLSeconds     = 24 * 60 * 60
	JobMaxWaitSeconds            = 60
	JobPendingApprovals          = 128
	JobActiveCount               = 256
	JobProgressBytes             = 256 << 10
	JobProgressChunkBytes        = 16 << 10
	JobPendingResults            = 16
	JobPendingResultBytes        = 32 << 20

	JobPendingApprovalsPerUser = 32
	JobActiveCountPerUser      = 64
	QueuedArgumentBytesPerUser = 32 << 20

	TextWriteBytes       = 10 << 20
	TextReadBytes        = 64 << 20
	TextOutputBytes      = ToolResultBytes - (4 << 10)
	DefaultReadLines     = 6000
	MaxReadLines         = 10000
	TerminalInputBytes   = 64 << 10
	ImageReadBytes       = 32 << 20
	ImageOutputBytes     = 4 << 20
	ImageMaxDimension    = 2048
	ImageMaxDecodePixels = 40_000_000
)
