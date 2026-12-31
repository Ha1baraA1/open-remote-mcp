package store

import (
	"encoding/json"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

type capabilityPreview struct {
	Arguments      json.RawMessage `json:"arguments"`
	Defaults       json.RawMessage `json:"defaults,omitempty"`
	TimeoutSeconds *int            `json:"timeout_seconds,omitempty"`
	Truncated      bool            `json:"truncated,omitempty"`
}

// PrepareCapabilityPreview binds the human review copy to the same manifest as execution.
// The owner can review submitted values verbatim. Device defaults use the review redaction rules.
func PrepareCapabilityPreview(manifest device.CapabilityManifest, raw json.RawMessage, redactor *config.Redactor) (json.RawMessage, error) {
	var call struct {
		Arguments      map[string]json.RawMessage `json:"arguments"`
		TimeoutSeconds *int                       `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(raw, &call); err != nil {
		return nil, ErrInvalid
	}
	defaults, ok := device.CapabilityArgumentDefaults(manifest, call.Arguments)
	if !ok {
		return nil, ErrInvalid
	}
	p := capabilityPreview{TimeoutSeconds: call.TimeoutSeconds}
	p.Arguments, _ = json.Marshal(call.Arguments)
	if len(defaults) != 0 {
		if redactor == nil {
			redactor = config.BuiltinReviewRedactor()
		}
		redactor.ScrubCapabilityFields(defaults)
		p.Defaults, _ = json.Marshal(defaults)
	}
	encoded, _ := json.Marshal(p)
	if len(encoded) > jobPreviewBytes {
		p.Truncated = true
		p.limit(jobPreviewBytes - len(encoded) - len(`,"truncated":true`))
		encoded, _ = json.Marshal(p)
	}
	return encoded, nil
}

// Keep both objects and timeout visible. Share the remaining space between the
// two maps, reassigning unused space to the larger one.
func (p *capabilityPreview) limit(delta int) {
	available := len(p.Arguments) + len(p.Defaults) + delta
	budget := max(available/2, available-len(p.Defaults))
	p.Arguments, _ = limits.PreviewJSONArgs(p.Arguments, budget)
	if len(p.Defaults) > 0 {
		p.Defaults, _ = limits.PreviewJSONArgs(p.Defaults, available-len(p.Arguments))
	}
}

// ApprovalPreview hides opaque file versions and persistence-only fields and
// preserves the capability argument map when a caller requests a smaller preview.
func ApprovalPreview(tool string, raw json.RawMessage, maxBytes int) (json.RawMessage, bool) {
	if device.IsConditionalFileTool(tool) {
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return nil, true
		}
		device.ProjectFileCondition(fields)
		return limits.PreviewJSONFields(fields, maxBytes)
	}
	if _, ok := device.ParseCapabilityTool(tool); !ok {
		return limits.PreviewJSONArgs(raw, maxBytes)
	}
	var p capabilityPreview
	if json.Unmarshal(raw, &p) != nil || len(p.Arguments) == 0 || p.Arguments[0] != '{' {
		return nil, true
	}
	truncated := p.Truncated
	p.Truncated = false
	encoded, _ := json.Marshal(p)
	if len(encoded) <= maxBytes {
		return encoded, truncated
	}
	if maxBytes < 64 {
		empty, _ := limits.PreviewJSONArgs(json.RawMessage(`{}`), maxBytes)
		return empty, true
	}
	p.limit(maxBytes - len(encoded))
	encoded, _ = json.Marshal(p)
	return encoded, true
}
