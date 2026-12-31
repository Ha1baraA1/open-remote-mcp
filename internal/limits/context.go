package limits

import "github.com/Ha1baraA1/open-remote-mcp/internal/device"

// Context budgets and declarative capability quotas shared by Hub, Store,
// Agent, and Console. Recommended* values are Console soft-budget indicators;
// Max* values are enforced at write/registration boundaries.
const (
	MaxGlobalInstructionsBytes         = 8192
	ClientInitializeInstructionsChars  = 2048
	RecommendedGlobalInstructionsChars = 1100

	MaxDeviceContextBytes         = 32768
	RecommendedDeviceContextBytes = 1000

	MaxDeviceDescriptionBytes         = 256
	RecommendedDeviceDescriptionBytes = 100

	MaxApprovalRuleNameRunes           = 80
	MaxGlobalApprovalRuleRunes         = 2000
	RecommendedGlobalApprovalRuleBytes = 600
	MaxDeviceReviewRuleRunes           = 500
	RecommendedDeviceReviewRuleBytes   = 200
	MaxReviewPayloadBytes              = 64 << 10

	MaxCapabilitiesPerDevice           = device.MaxCapabilitiesPerDevice
	MaxDeviceCapabilitiesManifestBytes = device.MaxDeviceCapabilitiesManifestBytes
	MaxCapabilityNameBytes             = device.MaxCapabilityNameBytes
	MaxCapabilitySummaryBytes          = device.MaxCapabilitySummaryBytes
	MaxCapabilityDescriptionBytes      = device.MaxCapabilityDescriptionBytes
	MaxCapabilityParams                = device.MaxCapabilityParams
	MaxCapabilityArgvItems             = 64
	MaxCapabilityProtectedPaths        = 16
	MaxCapabilityStringBytes           = device.MaxCapabilityStringBytes
	MaxCapabilityEnumItems             = device.MaxCapabilityEnumItems
)
