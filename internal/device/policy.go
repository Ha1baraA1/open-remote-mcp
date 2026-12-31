package device

type PolicyMode string

const (
	ModeAllow PolicyMode = "allow"
	ModeAuto  PolicyMode = "auto"
	ModeAsk   PolicyMode = "ask"
	ModeDeny  PolicyMode = "deny"
)

type PolicySource string

const (
	SourceHubGlobal  PolicySource = "hub_global"
	SourceHubDevice  PolicySource = "hub_device"
	SourceAgentLocal PolicySource = "agent_local"
	SourcePATScope   PolicySource = "pat_scope"
	SourceAuthGate   PolicySource = "auth_gate"
)

type ApprovalSource string

const (
	ApprovalNone    ApprovalSource = ""
	ApprovalHuman   ApprovalSource = "human"
	ApprovalAuto    ApprovalSource = "auto"
	ApprovalTimeout ApprovalSource = "timeout"
)

type PolicyDecision struct {
	Mode                     PolicyMode
	Source                   PolicySource
	HubMode                  PolicyMode
	AgentLocalAsk            bool
	DenyReason               string
	OnTimeout                string
	SyncHumanTimeoutSeconds  int
	AsyncHumanTimeoutSeconds int
}

func PolicyRank(mode PolicyMode) int {
	switch mode {
	case ModeAllow:
		return 0
	case ModeAuto:
		return 1
	case ModeAsk:
		return 2
	case ModeDeny:
		return 3
	default:
		return -1
	}
}

func IsAutoApprovalHardBlocked(tool string) bool {
	return tool == ToolSessionSend
}

func (d PolicyDecision) AutoReviewEligible(tool string) bool {
	return d.Mode == ModeAuto && !d.AgentLocalAsk && !IsAutoApprovalHardBlocked(tool)
}

// EvaluateEffective merges Hub policy with host restrictions.
// Host capabilities ("cap.<name>") ignore global defaults and default to ModeAsk
// when no device-level override is configured.
func EvaluateEffective(tool, globalMode, deviceMode string, localDeny, localAsk bool) PolicyDecision {
	var hubMode PolicyMode
	var hubSource PolicySource
	if IsCapabilityTool(tool) {
		hubMode, hubSource = ModeAsk, SourceHubDevice
		if deviceMode != "" {
			hubMode = PolicyMode(deviceMode)
		}
	} else {
		if globalMode == string(ModeDeny) {
			return PolicyDecision{Mode: ModeDeny, Source: SourceHubGlobal, HubMode: ModeDeny, AgentLocalAsk: localAsk, DenyReason: "policy_deny"}
		}
		hubMode, hubSource = ModeAllow, SourceHubGlobal
		if deviceMode != "" {
			hubMode, hubSource = PolicyMode(deviceMode), SourceHubDevice
		} else if globalMode != "" {
			hubMode = PolicyMode(globalMode)
		}
	}
	if localDeny {
		return PolicyDecision{Mode: ModeDeny, Source: SourceAgentLocal, HubMode: hubMode, DenyReason: "agent_disabled"}
	}
	if hubMode == ModeDeny {
		return PolicyDecision{Mode: ModeDeny, Source: hubSource, HubMode: hubMode, AgentLocalAsk: localAsk, DenyReason: "policy_deny"}
	}
	if localAsk {
		source := hubSource
		if hubMode != ModeAsk {
			source = SourceAgentLocal
		}
		return PolicyDecision{Mode: ModeAsk, Source: source, HubMode: hubMode, AgentLocalAsk: true}
	}
	return PolicyDecision{Mode: hubMode, Source: hubSource, HubMode: hubMode}
}
