package mcpserver

// RoutedDeviceParamDescription is injected into properties.device.description
// for every device-routed tool instead of repeating multi-sentence guidance
// across every tool schema in tools/list.
const RoutedDeviceParamDescription = "Target device ID; omit when only one device is permitted."

// GlobalInstructionsHeading separates static Hub protocol guidance from the
// authenticated account's global instructions in initialize / discover.
const GlobalInstructionsHeading = "\n\n## Global Instructions\n\n"

const baseInstructionsCore = "Use list_devices. Omit device only with default_device. " +
	"Call get_device_context(device) on first contact or to refresh platform, workspace, policy and capabilities unless the conversation or its summary retains them. Pass capabilities=[...] for schemas. " +
	"Match the shell (Windows PowerShell 7). Prefer allowed file/search tools to read-only shell. Keep ask commands brief and single-step. " +
	"Create with if_absent=true. For changes pass the original file_revision as if_revision. On conflict reread and compare. Never write back redacted text. " +
	"On denial (approval_source auto or policy) narrow scope or ask the user. Report approval_timeout and wait without resending."

const jobInstructionsSuffix = " Prefer submit_job for work over 15 seconds; follow progress with get_job(wait_seconds, since_seq) and check device state before retrying."

// BaseInstructions returns the MCP initialize/discover protocol instructions.
func BaseInstructions(hasJobs bool) string {
	if hasJobs {
		return baseInstructionsCore + jobInstructionsSuffix
	}
	return baseInstructionsCore
}
