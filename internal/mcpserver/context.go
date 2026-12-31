package mcpserver

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/targetsummary"
)

// WithRecentActivity enables grant-scoped hints for resolved device contexts.
func WithRecentActivity(recent func(device.ResolvedTarget, string) *device.DispatchActivity) Option {
	return func(s *server) { s.recentActivity = recent }
}

func (s *server) instructionsFor(userID string) string {
	text := BaseInstructions(s.jobs != nil && s.tools[device.ToolRunCommand].jobSchema != nil)
	if global := s.globalInstructions(userID); global != "" {
		text += GlobalInstructionsHeading + global
	}
	return text
}

func (s *server) globalInstructions(userID string) string {
	return s.db.UserContext(userID).Text
}

func (s *server) projectListedInfo(call device.CallInfo, info *device.Info) bool {
	info.HasContext = s.db.HasDeviceContext(call.OwnerUserID, info.ID)
	r := s.db.DeviceOutputRedactor(call.OwnerUserID, info.ID)
	if r == nil {
		return false
	}
	changed := false
	scrub := func(text string) string {
		clean, replaced := r.ScrubReport(text)
		changed = changed || replaced
		return clean
	}
	info.Description = scrub(info.Description)
	info.Workspace = scrub(info.Workspace)
	info.Shell = scrub(info.Shell)
	info.AllowedRoots = slices.Clone(info.AllowedRoots)
	for i, root := range info.AllowedRoots {
		info.AllowedRoots[i] = scrub(root)
	}
	return changed
}

func (s *server) effectiveDeviceInfo(ctx context.Context, call device.CallInfo, info device.Info) (device.Info, bool) {
	policies, err := s.db.ToolPoliciesOwned(ctx, call.OwnerUserID)
	if err != nil {
		return device.Info{}, false
	}
	infos := []device.Info{info}
	if !applyDiscoveryPolicies(infos, policies, call.AllowedTools) {
		return device.Info{}, false
	}
	return infos[0], true
}

type capabilityDirectoryEntry struct {
	Name    string   `json:"name"`
	Summary string   `json:"summary"`
	Params  []string `json:"params,omitempty"`
	Ask     bool     `json:"ask,omitempty"`
}

type capabilitySchemaEntry struct {
	Name              string          `json:"name"`
	Summary           string          `json:"summary"`
	Description       string          `json:"description,omitempty"`
	InputSchema       json.RawMessage `json:"input_schema"`
	MaxTimeoutSeconds int             `json:"max_timeout_seconds"`
	Ask               bool            `json:"ask,omitempty"`
}

type deviceCapabilitySchemasResult struct {
	Device            string                  `json:"device"`
	Redacted          bool                    `json:"redacted,omitempty"`
	CapabilitySchemas []capabilitySchemaEntry `json:"capability_schemas"`
}

type deviceContextResult struct {
	Info               device.Info                `json:"info"`
	Activity           *device.DispatchActivity   `json:"activity,omitempty"`
	Redacted           bool                       `json:"redacted,omitempty"`
	HasContext         bool                       `json:"has_context"`
	Context            string                     `json:"context"`
	ContextUpdatedAt   *time.Time                 `json:"context_updated_at,omitempty"`
	Capabilities       []capabilityDirectoryEntry `json:"capabilities,omitempty"`
	GlobalInstructions *string                    `json:"global_instructions,omitempty"`
}

type globalContextResult struct {
	GlobalInstructions string `json:"global_instructions"`
}

func (s *server) buildDeviceContextResult(call device.CallInfo, target device.ResolvedTarget, info device.Info, includeGlobal bool) device.Result {
	entry := s.db.DeviceContext(call.OwnerUserID, info.ID)
	visibleCaps := info.Capabilities
	// L2 promotes visible capabilities into the structured directory instead of duplicating L1 names.
	info.Capabilities = nil
	changed := s.projectListedInfo(call, &info)
	redactor := s.db.DeviceOutputRedactor(call.OwnerUserID, info.ID)
	var capDir []capabilityDirectoryEntry
	if len(visibleCaps) > 0 {
		capDir = make([]capabilityDirectoryEntry, 0, len(visibleCaps))
		for _, name := range visibleCaps {
			manifest, ok := device.FindCapability(info.CapabilityManifests, name)
			if !ok {
				continue
			}
			summary := manifest.Summary
			if redactor != nil {
				var rChanged bool
				summary, rChanged = redactor.ScrubReport(summary)
				changed = changed || rChanged
			}
			capDir = append(capDir, capabilityDirectoryEntry{
				Name:    manifest.Name,
				Summary: summary,
				Params:  manifest.ParamsSummary,
				Ask:     slices.Contains(info.Ask, device.CapabilityToolName(manifest.Name)),
			})
		}
	}
	result := deviceContextResult{
		Info: info, Redacted: changed, HasContext: info.HasContext, Context: entry.Text, ContextUpdatedAt: entry.UpdatedAt,
		Capabilities: capDir,
	}
	if includeGlobal {
		global := s.globalInstructions(call.OwnerUserID)
		result.GlobalInstructions = &global
	}
	if s.recentActivity != nil && info.Online {
		result.Activity = s.recentActivity(target, call.GrantID)
	}
	return fitRedactedResult(device.Result{Value: result})
}

func (s *server) buildCapabilitySchemasResult(call device.CallInfo, info device.Info, requested []string) device.Result {
	visible := make(map[string]bool, len(info.Capabilities))
	for _, name := range info.Capabilities {
		visible[name] = true
	}
	redactor := s.db.DeviceOutputRedactor(call.OwnerUserID, info.ID)
	schemas := make([]capabilitySchemaEntry, 0, len(requested))
	changed := false
	for _, name := range requested {
		if !visible[name] {
			return unavailableCapability(name, info.ID)
		}
		manifest, ok := device.FindCapability(info.CapabilityManifests, name)
		if !ok {
			return unavailableCapability(name, info.ID)
		}
		clean, rChanged, err := scrubCapabilityManifest(redactor, manifest)
		if err != nil {
			return device.StatusFailure(device.StatusUnavailable, "device capability schema is temporarily unavailable")
		}
		changed = changed || rChanged
		schemas = append(schemas, capabilitySchemaEntry{
			Name:              clean.Name,
			Summary:           clean.Summary,
			Description:       clean.Description,
			InputSchema:       clean.InputSchema,
			MaxTimeoutSeconds: clean.MaxTimeoutSeconds,
			Ask:               slices.Contains(info.Ask, device.CapabilityToolName(clean.Name)),
		})
	}
	return fitRedactedResult(device.Result{Value: deviceCapabilitySchemasResult{
		Device:            info.ID,
		Redacted:          changed,
		CapabilitySchemas: schemas,
	}})
}

func (s *server) getDeviceContext(ctx context.Context, _ device.ResolvedTarget, args validatedArguments) device.Result {
	requestedID := optionalArgument(args, "device", "")
	includeGlobal := optionalArgument(args, "include_global", false)
	var requestedCaps []string
	if rawCaps, ok := args.values["capabilities"].([]any); ok {
		requestedCaps = make([]string, 0, len(rawCaps))
		for _, item := range rawCaps {
			name := item.(string)
			if !slices.Contains(requestedCaps, name) {
				requestedCaps = append(requestedCaps, name)
			}
		}
	}
	call := device.CallInfoFrom(ctx)
	route := ctx.Value(toolRouteKey{}).(*toolRoute)
	outcome := s.resolver.Resolve(ctx, call, requestedID, device.ResolveOptions{RequireOnline: false})
	if outcome.Failure != nil {
		if len(requestedCaps) == 0 && requestedID == "" && includeGlobal && outcome.Failure.Meta != nil && outcome.Failure.Meta.Status == device.StatusDeviceRequired {
			route.targetSummary = "global"
			return device.Result{Value: globalContextResult{GlobalInstructions: s.globalInstructions(call.OwnerUserID)}}
		}
		route.failureDeviceID = outcome.FailureDeviceID
		return s.projectRoutingFailure(call.OwnerUserID, *outcome.Failure)
	}
	route.verifiedDeviceID = outcome.Target.DeviceID
	info, ok := s.effectiveDeviceInfo(ctx, call, outcome.Target.Info)
	if !ok {
		if ctx.Err() != nil {
			return contextFailure(ctx)
		}
		return device.StatusFailure(device.StatusUnavailable, "device availability is temporarily unavailable")
	}
	if len(requestedCaps) > 0 {
		route.targetSummary = targetsummary.Clamp(info.ID + " capabilities=" + strings.Join(requestedCaps, ","))
		return s.buildCapabilitySchemasResult(call, info, requestedCaps)
	}
	if includeGlobal {
		route.targetSummary = targetsummary.Clamp(info.ID + " (+global)")
	} else {
		route.targetSummary = targetsummary.Clamp(info.ID)
	}
	return s.buildDeviceContextResult(call, outcome.Target, info, includeGlobal)
}
