package device

import "strings"

// ToolAnnotations describes MCP behavioral hints exposed in tools/list.
type ToolAnnotations struct {
	ReadOnly    bool
	Destructive bool
	Idempotent  bool
	OpenWorld   bool
}

type Tool struct {
	Name, Description string
	InputSchema       map[string]any
	JobInputSchema    map[string]any // When nil, jobs use InputSchema.
	Annotations       *ToolAnnotations
}

// ObjectSchema describes the closed set of arguments accepted by a tool.
func ObjectSchema(properties map[string]any, required ...string) map[string]any {
	schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func StringProperty(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

// ToolGroup keeps equivalent execution surfaces together in policy forms.
type ToolGroup struct {
	ID    string
	Tools []string
}

// Device MCP tool names shared across executors, policy, telemetry and console.
const (
	ToolReadFile      = "read_file"
	ToolReadImage     = "read_image"
	ToolWriteFile     = "write_file"
	ToolEditFile      = "edit_file"
	ToolListDirectory = "list_directory"
	ToolGetFileInfo   = "get_file_info"
	ToolMoveFile      = "move_file"
	ToolSearchFiles   = "search_files"
	ToolSearchContent = "search_content"
	ToolRunCommand    = "run_command"
	ToolSessionStart  = "session_start"
	ToolSessionSend   = "session_send"
	ToolSessionRead   = "session_read"
	ToolSessionList   = "session_list"
	ToolSessionKill   = "session_kill"

	// ToolRunCapability is the single static MCP entry point for host-pinned capabilities.
	ToolRunCapability = "run_capability"
	// CapabilityToolPrefix namespaces individual host capabilities in policy, approvals, jobs and audit.
	CapabilityToolPrefix = "cap."
)

// ToolGroups returns fresh slices so callers cannot change the shared catalog.
func ToolGroups() []ToolGroup {
	return []ToolGroup{
		{ID: "files", Tools: []string{ToolReadFile, ToolReadImage, ToolWriteFile, ToolEditFile, ToolListDirectory, ToolGetFileInfo, ToolMoveFile}},
		{ID: "search", Tools: []string{ToolSearchFiles, ToolSearchContent}},
		{ID: "terminal", Tools: TerminalToolNames()},
	}
}

func TerminalToolNames() []string {
	return append([]string{ToolRunCommand}, SessionToolNames()...)
}

func SessionToolNames() []string {
	return []string{ToolSessionStart, ToolSessionSend, ToolSessionRead, ToolSessionList, ToolSessionKill}
}

var knownBuiltinTools = func() map[string]struct{} {
	names := make(map[string]struct{})
	for _, group := range ToolGroups() {
		for _, name := range group.Tools {
			names[name] = struct{}{}
		}
	}
	return names
}()

// ValidBuiltinToolName reports whether name is one of the 15 static built-in Agent tools.
func ValidBuiltinToolName(name string) bool {
	_, ok := knownBuiltinTools[name]
	return ok
}

// ValidCapabilityName validates a capability name: 1-48 ASCII lowercase letters,
// digits, or underscores, starting with a lowercase letter (never contains '.').
func ValidCapabilityName(name string) bool {
	if len(name) == 0 || len(name) > 48 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '_') {
			return false
		}
	}
	return true
}

// ValidCapabilityParamName validates a capability parameter name: 1-32 ASCII lowercase
// letters, digits, or underscores, starting with a lowercase letter.
func ValidCapabilityParamName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if (c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '_') {
			return false
		}
	}
	return true
}

// CapabilityToolName returns the normalized internal operation name ("cap.<name>").
func CapabilityToolName(capName string) string {
	return CapabilityToolPrefix + capName
}

// ParseCapabilityTool extracts and validates the capability name from "cap.<name>".
func ParseCapabilityTool(tool string) (string, bool) {
	rest, ok := strings.CutPrefix(tool, CapabilityToolPrefix)
	if !ok || !ValidCapabilityName(rest) {
		return "", false
	}
	return rest, true
}

// IsCapabilityTool reports whether tool is a normalized "cap.<name>" operation.
func IsCapabilityTool(tool string) bool {
	_, ok := ParseCapabilityTool(tool)
	return ok
}

// ValidDeviceOperation reports whether name is a built-in device tool or a normalized "cap.<name>".
func ValidDeviceOperation(name string) bool {
	return ValidBuiltinToolName(name) || IsCapabilityTool(name)
}

// ValidPATAllowedTool reports whether name is valid in a PAT's allowed_tools list
// (built-in tools, normalized "cap.<name>", or the group wildcard "run_capability").
func ValidPATAllowedTool(name string) bool {
	return ValidDeviceOperation(name) || name == ToolRunCapability
}

// IsCommandExecutionTool reports whether name executes a host process whose
// exit code and process_ms follow command execution semantics.
func IsCommandExecutionTool(name string) bool {
	return name == ToolRunCommand || name == ToolRunCapability || IsCapabilityTool(name)
}

// ValidToolNameSyntax validates the character set and length of a tool name
// (including Hub-native tools like ping and list_devices).
func ValidToolNameSyntax(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for _, c := range name {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// PlatformDisabledTools includes tools unavailable in a platform's executor.
func PlatformDisabledTools(platform string) []string {
	if platform != "windows" {
		return nil
	}
	return SessionToolNames()
}
