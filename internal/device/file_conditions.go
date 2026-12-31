package device

import (
	"encoding/json"
	"regexp"

	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// FileRevisionPattern matches the r1 prefix and 32 bytes of canonical, unpadded base64url.
const FileRevisionPattern = `^r1\.[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`

var fileRevisionPattern = regexp.MustCompile(FileRevisionPattern)

func ValidFileRevision(token string) bool {
	return fileRevisionPattern.MatchString(token)
}

// IsConditionalFileTool excludes moves, which always require a free destination.
func IsConditionalFileTool(tool string) bool {
	return tool == ToolWriteFile || tool == ToolEditFile
}

// ValidFileWriteCondition checks the original arguments of a persisted file job.
// Older Hubs accepted writes without a condition.
func ValidFileWriteCondition(tool string, args json.RawMessage) bool {
	var condition struct {
		IfAbsent   *bool   `json:"if_absent"`
		IfRevision *string `json:"if_revision"`
	}
	if err := strictjson.DecodeBytes(args, &condition, strictjson.Options{
		AllowUnknownFields: true, RequireExactFieldNames: true, RejectNullFields: []string{"if_absent", "if_revision"},
	}); err != nil {
		return false
	}
	if condition.IfAbsent != nil {
		return tool == ToolWriteFile && *condition.IfAbsent && condition.IfRevision == nil
	}
	return IsConditionalFileTool(tool) && condition.IfRevision != nil && ValidFileRevision(*condition.IfRevision)
}

// ProjectFileCondition keeps only the condition type on a decoded review copy.
// Execution and request digests retain the original arguments.
func ProjectFileCondition(fields map[string]json.RawMessage) {
	if fields["if_revision"] != nil {
		fields["condition"] = json.RawMessage(`"if_revision"`)
		delete(fields, "if_revision")
	} else if fields["if_absent"] != nil {
		fields["condition"] = json.RawMessage(`"if_absent"`)
		delete(fields, "if_absent")
	}
}
