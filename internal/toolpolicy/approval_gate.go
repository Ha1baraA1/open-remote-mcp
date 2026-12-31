package toolpolicy

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/autoreview"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const maxReviewText = limits.MaxReviewPayloadBytes

// ReviewInput projects the MCP-validated arguments of the actual device tool.
// It never uses previews, device_context, device state beyond the platform, or execution results.
func ReviewInput(redactor *config.Redactor, tool, platform string, args json.RawMessage, additional, deviceAdditional string) (autoreview.Input, bool) {
	spec, ok := reviewTools[tool]
	if !ok || platform == "" || len(args) > maxReviewText || redactor.SensitiveText(tool) || redactor.SensitiveText(platform) {
		return autoreview.Input{}, false
	}
	// The running Hub's redaction policy can change after a rule set or device rule is saved.
	if (additional != "" && redactor.SensitiveText(additional)) || (deviceAdditional != "" && redactor.SensitiveText(deviceAdditional)) {
		return autoreview.Input{}, false
	}
	var fields map[string]json.RawMessage
	if strictjson.DecodeBytes(args, &fields, strictjson.Options{MaxDepth: 3}) != nil {
		return autoreview.Input{}, false
	}
	if tool == device.ToolReadFile && fields["tail_lines"] != nil && (fields["start_line"] != nil || fields["end_line"] != nil) {
		return autoreview.Input{}, false
	}
	switch tool {
	case device.ToolWriteFile:
		if (fields["if_revision"] != nil) == (fields["if_absent"] != nil) {
			return autoreview.Input{}, false
		}
	case device.ToolEditFile:
		switch {
		case fields["edits"] != nil:
			spec.required = []string{"path", "if_revision", "edits"}
		case fields["old_text"] != nil:
			spec.required = []string{"path", "if_revision", "old_text", "new_text"}
		default:
			if !validReviewLineRange(fields["start_line"], fields["end_line"]) {
				return autoreview.Input{}, false
			}
			spec.required = []string{"path", "if_revision", "start_line", "end_line", "expected_start_prefix", "expected_end_prefix", "new_text"}
		}
		if len(fields) != len(spec.required) {
			return autoreview.Input{}, false
		}
	}
	for _, name := range spec.required {
		if fields[name] == nil {
			return autoreview.Input{}, false
		}
	}
	for name, raw := range fields {
		if !slices.Contains(spec.required, name) && !slices.Contains(spec.optional, name) {
			return autoreview.Input{}, false
		}
		value, ok := reviewField(redactor, name, raw)
		if !ok {
			return autoreview.Input{}, false
		}
		if value == nil {
			delete(fields, name)
		} else {
			fields[name] = value
		}
	}
	if device.IsConditionalFileTool(tool) {
		device.ProjectFileCondition(fields)
	}
	text, _ := json.Marshal(struct {
		Tool      string                     `json:"tool"`
		Platform  string                     `json:"platform"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	}{tool, platform, fields})
	if len(text) > maxReviewText {
		return autoreview.Input{}, false
	}
	return autoreview.Input{Instructions: BuildReviewPrompt(spec.semantics, additional, deviceAdditional), Text: string(text)}, true
}

// ReviewCapabilityInput projects a normalized "cap.<name>" operation against a
// validated manifest. The review copy includes only defaults used by this call.
func ReviewCapabilityInput(redactor *config.Redactor, manifest device.CapabilityManifest, platform string, args json.RawMessage, additional, deviceAdditional string) (autoreview.Input, bool) {
	if platform == "" || len(args) > maxReviewText ||
		redactor.SensitiveText(manifest.Name) || redactor.SensitiveText(platform) {
		return autoreview.Input{}, false
	}
	if (additional != "" && redactor.SensitiveText(additional)) || (deviceAdditional != "" && redactor.SensitiveText(deviceAdditional)) {
		return autoreview.Input{}, false
	}
	var envelope struct {
		ContractHash   string                     `json:"contract_hash"`
		Arguments      map[string]json.RawMessage `json:"arguments"`
		TimeoutSeconds *int                       `json:"timeout_seconds,omitempty"`
	}
	if strictjson.DecodeBytes(args, &envelope, strictjson.Options{
		MaxDepth: 2, RequireExactFieldNames: true, RejectNullValues: true,
	}) != nil {
		return autoreview.Input{}, false
	}
	if envelope.ContractHash != manifest.ContractHash {
		return autoreview.Input{}, false
	}
	if envelope.TimeoutSeconds != nil && (*envelope.TimeoutSeconds < 1 || *envelope.TimeoutSeconds > manifest.MaxTimeoutSeconds) {
		return autoreview.Input{}, false
	}
	defaults, ok := device.CapabilityArgumentDefaults(manifest, envelope.Arguments)
	if !ok {
		return autoreview.Input{}, false
	}
	redactor.ScrubCapabilityFields(envelope.Arguments)
	redactor.ScrubCapabilityFields(defaults)
	payload := struct {
		Tool           string                     `json:"tool"`
		Platform       string                     `json:"platform"`
		Arguments      map[string]json.RawMessage `json:"arguments"`
		Defaults       map[string]json.RawMessage `json:"defaults,omitempty"`
		TimeoutSeconds *int                       `json:"timeout_seconds,omitempty"`
	}{
		Tool:           device.CapabilityToolName(manifest.Name),
		Platform:       platform,
		Arguments:      envelope.Arguments,
		Defaults:       defaults,
		TimeoutSeconds: envelope.TimeoutSeconds,
	}
	text, _ := json.Marshal(payload)
	if len(text) > maxReviewText {
		return autoreview.Input{}, false
	}
	summaryJSON, _ := json.Marshal(redactor.Scrub(manifest.Summary))
	semantics := "Run a host-pinned, non-shell capability template with fixed executable and argument layout (no shell expansion). " +
		"Capability summary (JSON string): " + string(summaryJSON)
	if desc := redactor.Scrub(manifest.Description); desc != "" {
		descJSON, _ := json.Marshal(desc)
		semantics += ". Capability description (JSON string): " + string(descJSON)
	}
	if len(defaults) > 0 {
		semantics += ". The host applies the values in defaults for arguments omitted by the caller"
	}
	semantics += ". Assess the arguments, operational scope, and restrictions carefully."
	return autoreview.Input{
		Instructions: BuildReviewPrompt(semantics, additional, deviceAdditional),
		Text:         string(text),
	}, true
}

// Only the decoded review copy is rewritten. A nil value omits an empty env.
func reviewField(redactor *config.Redactor, name string, raw json.RawMessage) (json.RawMessage, bool) {
	switch name {
	case "if_absent":
		return raw, string(raw) == "true"
	case "if_revision":
		var revision string
		return raw, json.Unmarshal(raw, &revision) == nil && device.ValidFileRevision(revision)
	case "env":
		var env map[string]*string
		if json.Unmarshal(raw, &env) != nil || env == nil {
			return nil, false
		}
		if len(env) == 0 {
			return nil, true
		}
		for key, value := range env {
			if value == nil {
				return nil, false
			}
			if redactor.SensitiveKey(key) {
				*value = "[redacted]"
			} else {
				*value = redactor.Scrub(*value)
			}
		}
		masked, _ := json.Marshal(env)
		return masked, true
	case "edits":
		var edits []map[string]json.RawMessage
		if json.Unmarshal(raw, &edits) != nil || len(edits) == 0 || len(edits) > 32 {
			return nil, false
		}
		for _, edit := range edits {
			if edit == nil {
				return nil, false
			}
			var keys []string
			if edit["old_text"] != nil {
				keys = []string{"old_text", "new_text"}
			} else {
				if !validReviewLineRange(edit["start_line"], edit["end_line"]) {
					return nil, false
				}
				keys = []string{"start_line", "end_line", "expected_start_prefix", "expected_end_prefix", "new_text"}
			}
			if len(edit) != len(keys) {
				return nil, false
			}
			for _, key := range keys {
				rawVal, exists := edit[key]
				if !exists {
					return nil, false
				}
				val, ok := reviewField(redactor, key, rawVal)
				if !ok || val == nil {
					return nil, false
				}
				edit[key] = val
			}
		}
		masked, _ := json.Marshal(edits)
		return masked, true
	case "expected_start_prefix", "expected_end_prefix":
		var value *string
		if json.Unmarshal(raw, &value) != nil || value == nil || *value == "" || strings.ContainsAny(*value, "\r\n") {
			return nil, false
		}
		masked, _ := json.Marshal(redactor.Scrub(*value))
		return masked, true
	case "include_total_lines", "line_numbers", "allow_lossy", "include_ignored", "create_parents":
		return raw, string(raw) == "true" || string(raw) == "false"
	case "start_line", "end_line", "tail_lines", "max_dimension", "depth", "max_entries", "max_results", "context_lines", "lines", "timeout_seconds":
		_, err := strconv.Atoi(string(raw))
		return raw, err == nil
	case "path", "pattern", "glob", "exclude", "source", "destination", "content", "mode", "old_text", "new_text", "name", "cwd", "command", "stdin":
		var value *string
		if json.Unmarshal(raw, &value) != nil || value == nil {
			return nil, false
		}
		if *value == "" && name != "stdin" && name != "content" && name != "new_text" && name != "cwd" && name != "glob" && name != "exclude" {
			return nil, false
		}
		masked, _ := json.Marshal(redactor.Scrub(*value))
		return masked, true
	default:
		return nil, false
	}
}

func validReviewLineRange(startRaw, endRaw json.RawMessage) bool {
	if len(startRaw) == 0 || len(endRaw) == 0 {
		return false
	}
	start, err1 := strconv.Atoi(string(startRaw))
	end, err2 := strconv.Atoi(string(endRaw))
	return err1 == nil && err2 == nil && start >= 1 && end >= start && end <= limits.TextWriteBytes
}
