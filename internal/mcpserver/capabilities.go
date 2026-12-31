package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const maxSyncCapabilityTimeoutSeconds = 45

func runCapabilityTool() device.Tool {
	capProp := map[string]any{
		"type":        "string",
		"minLength":   1,
		"maxLength":   limits.MaxCapabilityNameBytes,
		"pattern":     "^[a-z][a-z0-9_]{0,47}$",
		"description": "Capability name reported by list_devices or get_device_context.",
	}
	argsProp := map[string]any{
		"type":          "object",
		"description":   "Scalar parameters defined by the capability schema.",
		"maxProperties": limits.MaxCapabilityParams,
		"propertyNames": map[string]any{"pattern": "^[a-z][a-z0-9_]{0,31}$"},
		"additionalProperties": map[string]any{
			"type":      []string{"string", "integer", "boolean"},
			"maxLength": limits.MaxCapabilityStringBytes,
		},
	}
	syncSchema := device.ObjectSchema(map[string]any{
		"capability": capProp,
		"arguments":  argsProp,
		"timeout_seconds": map[string]any{
			"type":        "integer",
			"minimum":     1,
			"maximum":     maxSyncCapabilityTimeoutSeconds,
			"description": "Execution timeout in seconds (1-45, bounded by the capability max_timeout_seconds).",
		},
	}, "capability")
	jobSchema := device.ObjectSchema(map[string]any{
		"capability": capProp,
		"arguments":  argsProp,
		"timeout_seconds": map[string]any{
			"type":        "integer",
			"minimum":     1,
			"maximum":     limits.JobMaxTimeoutSeconds,
			"description": fmt.Sprintf("Execution timeout in seconds (1-%d, bounded by the capability max_timeout_seconds).", limits.JobMaxTimeoutSeconds),
		},
	}, "capability")
	return device.Tool{
		Name:           device.ToolRunCapability,
		Description:    "Run a host-declared capability on the target device without a shell. Inspect parameter signatures via get_device_context(device) or full schemas via get_device_context(device, capabilities=[...]).",
		InputSchema:    syncSchema,
		JobInputSchema: jobSchema,
		Annotations:    &device.ToolAnnotations{Destructive: true, OpenWorld: true},
	}
}

func patAllowsCapability(allowedTools []string, capTool string) bool {
	return len(allowedTools) == 0 || slices.Contains(allowedTools, capTool) || slices.Contains(allowedTools, device.ToolRunCapability)
}

func unavailableCapability(name, deviceID string) device.Result {
	return device.StatusFailure(device.StatusInvalid, fmt.Sprintf("capability %q is not available on device %q", name, deviceID))
}

type capabilityForwardPayload struct {
	ContractHash   string         `json:"contract_hash"`
	Arguments      map[string]any `json:"arguments"`
	TimeoutSeconds *int           `json:"timeout_seconds,omitempty"`
}

// Keep scalar values as raw JSON until the target capability is authorized.
func takeCapabilityArguments(fields map[string]json.RawMessage, schema *jsonschema.Schema) (map[string]json.RawMessage, error) {
	inner, err := scanObjectFields(fields["arguments"], schema.Properties["arguments"], "arguments")
	if errors.Is(err, errDuplicateArgumentKey) {
		return nil, errors.New("arguments contain a duplicate field")
	}
	delete(fields, "arguments")
	return inner, err
}

func (s *server) prepareCapabilityExecution(
	ctx context.Context,
	target device.ResolvedTarget,
	call device.CallInfo,
	values map[string]any,
	innerFields map[string]json.RawMessage,
	maxBytes int,
) (capTool string, payload json.RawMessage, maxTimeout int, innerTimeout *int, failure *device.Result) {
	capName := values["capability"].(string)
	paused, err := s.db.Paused(ctx)
	if err != nil {
		var res device.Result
		if ctx.Err() != nil {
			res = contextFailure(ctx)
		} else {
			res = device.StatusFailure(device.StatusUnavailable, "tool availability is temporarily unavailable")
		}
		return "", nil, 0, nil, &res
	}
	if paused {
		res := device.StatusFailure(device.StatusPaused, "tool execution is paused for maintenance")
		return "", nil, 0, nil, &res
	}
	capTool = device.CapabilityToolName(capName)
	if !patAllowsCapability(call.AllowedTools, capTool) {
		res := device.StatusFailure(device.StatusDenied, "tool is not permitted by this access token")
		return capTool, nil, 0, nil, &res
	}
	policies, err := s.db.ToolPoliciesOwned(ctx, call.OwnerUserID)
	if err != nil {
		var res device.Result
		if ctx.Err() != nil {
			res = contextFailure(ctx)
		} else {
			res = device.StatusFailure(device.StatusUnavailable, "tool availability is temporarily unavailable")
		}
		return capTool, nil, 0, nil, &res
	}
	var deviceMode string
	for _, row := range policies {
		if row.DeviceID == target.DeviceID && row.ToolName == capTool {
			if row.Mode != "" && device.PolicyRank(device.PolicyMode(row.Mode)) < 0 {
				res := device.StatusFailure(device.StatusUnavailable, "tool availability is temporarily unavailable")
				return capTool, nil, 0, nil, &res
			}
			deviceMode = row.Mode
			break
		}
	}
	manifest, ok := device.FindCapability(target.Info.CapabilityManifests, capName)
	decision := device.EvaluateEffective(capTool, "", deviceMode, !ok, ok && manifest.RequireApproval)
	switch decision.Mode {
	case device.ModeAllow, device.ModeAuto, device.ModeAsk:
	case device.ModeDeny:
		res := unavailableCapability(capName, target.DeviceID)
		if ok && decision.DenyReason == "policy_deny" {
			res.Meta.Status = device.StatusDenied
			return capTool, nil, 0, nil, &res
		}
		return "", nil, 0, nil, &res
	default:
		res := device.StatusFailure(device.StatusUnavailable, "tool availability is temporarily unavailable")
		return capTool, nil, 0, nil, &res
	}

	redactor := s.db.DeviceOutputRedactor(target.OwnerUserID, target.DeviceID)
	compiled, err := resolveSchema(manifest.InputSchema)
	if err != nil {
		res := device.StatusFailure(device.StatusUnavailable, "capability schema is unavailable")
		return capTool, nil, 0, nil, &res
	}
	decodedArgs, _, err := decodeArgumentObject(innerFields, compiled, "arguments.")
	if err != nil {
		return capTool, nil, 0, nil, capabilityInvalidResult(redactor, withCapabilitySignature(err.Error(), compiled, manifest.ParamsSummary))
	}
	if err := compiled.Validate(decodedArgs); err != nil {
		return capTool, nil, 0, nil, capabilityInvalidResult(redactor, withCapabilitySignature(formatCapabilitySchemaError(err, "arguments").Error(), compiled, manifest.ParamsSummary))
	}
	windows := target.Info.Platform == "windows"
	for _, key := range slices.Sorted(maps.Keys(decodedArgs)) {
		if str, ok := decodedArgs[key].(string); ok {
			// Agent enforces per-param allow_leading_dash; Hub checks UTF-8, control chars, and byte ceiling.
			if err := config.ValidateCapabilityStringRuntime(key, str, true, true, windows); err != nil {
				return capTool, nil, 0, nil, capabilityInvalidResult(redactor, withCapabilitySignature(err.Error(), compiled, manifest.ParamsSummary))
			}
		}
	}

	if rawTimeout, present := values["timeout_seconds"]; present {
		sec := int(rawTimeout.(int64))
		if sec > manifest.MaxTimeoutSeconds {
			return capTool, nil, 0, nil, capabilityInvalidResult(redactor, fmt.Sprintf("timeout_seconds must be between 1 and %d for capability %q", manifest.MaxTimeoutSeconds, capName))
		}
		innerTimeout = &sec
	}

	encoded, _ := json.Marshal(capabilityForwardPayload{
		ContractHash:   manifest.ContractHash,
		Arguments:      decodedArgs,
		TimeoutSeconds: innerTimeout,
	})
	if len(encoded) > maxBytes {
		res := device.StatusFailure(device.StatusInvalid, "capability arguments exceed the size limit")
		return capTool, nil, 0, nil, &res
	}
	return capTool, encoded, manifest.MaxTimeoutSeconds, innerTimeout, nil
}

func capabilityInvalidResult(redactor *config.OutputRedactor, msg string) *device.Result {
	changed := false
	if redactor != nil {
		msg, changed = redactor.ScrubReport(msg)
	}
	res := device.StatusFailure(device.StatusInvalid, msg)
	if changed {
		// StatusFailure always initializes Value as map[string]any.
		res.Value.(map[string]any)["redacted"] = true
	}
	return &res
}

// The validated summary already covers each property exactly once in argv order.
// Include types and integer bounds only, never raw patterns, enum values or defaults.
func withCapabilitySignature(message string, schema *jsonschema.Schema, params []string) string {
	if len(params) == 0 {
		return message + " (expected: no arguments)"
	}
	parts := make([]string, len(params))
	for i, label := range params {
		prop := schema.Properties[strings.TrimSuffix(label, "?")]
		typ := prop.Types.ToStrings()[0]
		if typ == "integer" {
			typ = fmt.Sprintf("integer[%s..%s]", prop.Minimum.Num(), prop.Maximum.Num())
		}
		parts[i] = label + ": " + typ
	}
	return fmt.Sprintf("%s (expected: %s)", message, strings.Join(parts, ", "))
}
