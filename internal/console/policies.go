package console

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/i18n"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
)

type policyScope struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Generation string `json:"generation,omitempty"`
}

type policyCell struct {
	Scope         string         `json:"scope"`
	Summary       string         `json:"summary,omitempty"`
	Explicit      store.ToolRule `json:"explicit"`
	Inherited     store.ToolRule `json:"inherited"`
	Effective     store.ToolRule `json:"effective"`
	Revision      string         `json:"revision"`
	AgentDisabled bool           `json:"agentDisabled"`
	AgentAsk      bool           `json:"agentAsk"`
	Unsupported   bool           `json:"unsupported,omitempty"`
}

type policyTool struct {
	Name  string       `json:"name"`
	Title string       `json:"title,omitempty"`
	Cells []policyCell `json:"cells"`
}

type policyGroup struct {
	ID    string       `json:"id"`
	Name  string       `json:"name"`
	Tools []policyTool `json:"tools"`
}

type policyUpstream struct {
	Configured bool   `json:"configured"`
	Model      string `json:"model"`
}

func (s *Server) policiesData(w http.ResponseWriter, r *http.Request) {
	info := r.Context().Value(requestKey{}).(requestInfo)
	s.writePolicyMatrix(w, r, info.userID)
}

func (s *Server) adminPoliciesData(w http.ResponseWriter, r *http.Request) {
	s.writePolicyMatrix(w, r, "")
}

func effectiveRule(d device.PolicyDecision) store.ToolRule {
	return store.ToolRule{
		Mode: string(d.Mode), OnTimeout: d.OnTimeout,
		SyncHumanTimeoutSeconds: &d.SyncHumanTimeoutSeconds, AsyncHumanTimeoutSeconds: &d.AsyncHumanTimeoutSeconds,
	}
}

func (s *Server) writePolicyMatrix(w http.ResponseWriter, r *http.Request, owner string) {
	matrix, err := s.db.PolicySnapshot(r.Context(), owner)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "policies_unavailable")
		return
	}
	var upstream *policyUpstream
	if owner != "" {
		model, err := s.db.ActiveApprovalModel(r.Context(), owner)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, "policies_unavailable")
			return
		}
		upstream = &policyUpstream{Configured: model != "", Model: model}
	}
	locale := i18n.FromRequest(r)
	live := s.devices.LiveSnapshot()
	type restrictions struct{ deny, ask []string }
	agentRules := make(map[string]restrictions, len(matrix.Devices))
	deviceCaps := make(map[string]map[string]device.CapabilityManifest, len(matrix.Devices))
	capNames := make(map[string]struct{})
	scopes := []policyScope{{ID: "*", Name: i18n.T(locale, "policy.scope_global")}}
	for _, d := range matrix.Devices {
		scopes = append(scopes, policyScope{ID: d.ID, Name: d.ID, Generation: d.Generation})
		rt := ownedDeviceLive(d, live[d.ID])
		var platform string
		if d.Agent != nil {
			platform = d.Agent.OS
		}
		rules := restrictions{deny: append(device.PlatformDisabledTools(platform), d.DisabledTools...), ask: d.AskTools}
		if d.Enabled && rt.Online {
			rules.deny = append(rules.deny, rt.Deny...)
			rules.ask = append(slices.Clone(rules.ask), rt.Ask...)
		}
		agentRules[d.ID] = rules
		if owner != "" {
			declared := declaredDeviceCapabilities(d, rt)
			if len(declared) > 0 {
				byName := make(map[string]device.CapabilityManifest, len(declared))
				for _, m := range declared {
					byName[m.Name] = m
					capNames[m.Name] = struct{}{}
				}
				deviceCaps[d.ID] = byName
			}
		}
	}

	defaults, explicit := matrix.Defaults, matrix.Rules
	instance := effectiveRule(defaults.Evaluate(device.ToolReadFile, store.ToolRule{}, store.ToolRule{}, false, false))
	toolGroups := device.ToolGroups()
	groups := make([]policyGroup, 0, len(toolGroups)+1)
	for _, group := range toolGroups {
		view := policyGroup{ID: group.ID, Name: i18n.T(locale, "tool_group."+group.ID)}
		for _, name := range group.Tools {
			tool := policyTool{Name: name}
			global := explicit["*"][name]
			baseline := effectiveRule(defaults.Evaluate(name, global, store.ToolRule{}, false, false))
			for _, scope := range scopes {
				inherited, override := instance, store.ToolRule{}
				if scope.ID != "*" {
					inherited, override = baseline, explicit[scope.ID][name]
				}
				rules := agentRules[scope.ID]
				agentDisabled, agentAsk := slices.Contains(rules.deny, name), slices.Contains(rules.ask, name)
				ref := store.DeviceRef{ID: scope.ID, Generation: scope.Generation}
				tool.Cells = append(tool.Cells, policyCell{
					Scope: scope.ID, Explicit: explicit[scope.ID][name], Inherited: inherited,
					Effective:     effectiveRule(defaults.Evaluate(name, global, override, agentDisabled, agentAsk)),
					Revision:      defaults.PolicyRevision(ref, name, global, override),
					AgentDisabled: agentDisabled, AgentAsk: agentAsk,
				})
			}
			view.Tools = append(view.Tools, tool)
		}
		groups = append(groups, view)
	}
	if owner != "" && len(capNames) > 0 {
		view := policyGroup{ID: "capabilities", Name: i18n.T(locale, "tool_group.capabilities")}
		for _, capName := range slices.Sorted(maps.Keys(capNames)) {
			toolName := device.CapabilityToolName(capName)
			tool := policyTool{Name: toolName, Title: capName}
			baseline := effectiveRule(defaults.Evaluate(toolName, store.ToolRule{}, store.ToolRule{}, false, false))
			for _, scope := range scopes {
				manifest, ok := deviceCaps[scope.ID][capName]
				if !ok {
					tool.Cells = append(tool.Cells, policyCell{
						Scope: scope.ID, Inherited: baseline, Effective: store.ToolRule{Mode: string(device.ModeDeny)}, Unsupported: true,
					})
					continue
				}
				override := explicit[scope.ID][toolName]
				ref := store.DeviceRef{ID: scope.ID, Generation: scope.Generation}
				tool.Cells = append(tool.Cells, policyCell{
					Scope:     scope.ID,
					Summary:   manifest.Summary,
					Explicit:  override,
					Inherited: baseline,
					Effective: effectiveRule(defaults.Evaluate(toolName, store.ToolRule{}, override, false, manifest.RequireApproval)),
					Revision:  defaults.PolicyRevision(ref, toolName, store.ToolRule{}, override),
					AgentAsk:  manifest.RequireApproval,
				})
			}
			view.Tools = append(view.Tools, tool)
		}
		groups = append(groups, view)
	}
	writeJSON(w, http.StatusOK, struct {
		Scopes   []policyScope          `json:"scopes"`
		Groups   []policyGroup          `json:"groups"`
		Defaults store.ApprovalDefaults `json:"approvalDefaults"`
		Upstream *policyUpstream        `json:"approvalUpstream,omitempty"`
	}{scopes, groups, defaults, upstream})
}

type policyBatchRequest struct {
	Changes []policyBatchItem `json:"changes"`
}

type policyBatchItem struct {
	Tool                     string  `json:"tool"`
	Mode                     string  `json:"mode"`
	OnTimeout                *string `json:"onTimeout"`
	SyncHumanTimeoutSeconds  *int    `json:"syncHumanTimeoutSeconds"`
	AsyncHumanTimeoutSeconds *int    `json:"asyncHumanTimeoutSeconds"`
	ExpectedRevision         string  `json:"expectedRevision"`
}

var policyBatchFieldRules = strictjson.FieldRules{
	reflect.TypeFor[policyBatchRequest](): {
		"changes": strictjson.Required,
	},
	reflect.TypeFor[policyBatchItem](): {
		"tool":                     strictjson.Required,
		"mode":                     strictjson.Required,
		"onTimeout":                strictjson.OptionalNonNull,
		"syncHumanTimeoutSeconds":  strictjson.RequiredNullable,
		"asyncHumanTimeoutSeconds": strictjson.RequiredNullable,
		"expectedRevision":         strictjson.Required,
	},
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	actor := s.actor(r)
	ref := store.DeviceRef{ID: r.PathValue("deviceId"), Generation: expectedGeneration(r)}
	if actor.Admin {
		ref = store.DeviceRef{ID: "*"}
	} else if !store.ValidDeviceID(ref.ID) {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return
	}
	var input policyBatchRequest
	if !readJSONWithOptions(w, r, &input, strictjson.Options{FieldRules: policyBatchFieldRules, RequireExactFieldNames: true}) {
		return
	}
	if len(input.Changes) == 0 {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	changes := make(map[string]store.ToolRuleChange, len(input.Changes))
	modes := make(map[string]string, len(input.Changes))
	for _, item := range input.Changes {
		if _, dup := changes[item.Tool]; dup || (item.Mode == "auto") != (item.OnTimeout != nil) {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
		rule := store.ToolRule{Mode: item.Mode, SyncHumanTimeoutSeconds: item.SyncHumanTimeoutSeconds, AsyncHumanTimeoutSeconds: item.AsyncHumanTimeoutSeconds}
		if item.OnTimeout != nil {
			rule.OnTimeout = *item.OnTimeout
		}
		changes[item.Tool] = store.ToolRuleChange{ToolRule: rule, ExpectedRevision: item.ExpectedRevision}
		modes[item.Tool] = item.Mode
	}
	ctx := r.Context()
	err := s.queue.UpdatePolicies(ctx, ref.ID, modes, func(relevant []toolpolicy.Pending) ([]string, error) {
		previous, err := s.db.SetToolRulesForActor(ctx, ref, changes, actor)
		if err != nil {
			return nil, err
		}
		var invalidated []string
		for _, request := range relevant {
			// A reconnect may already have published different host restrictions.
			global, override := previous.Rules["*"][request.ToolName], previous.Rules[request.DeviceID][request.ToolName]
			before := previous.Defaults.Evaluate(request.ToolName, global, override, false, request.AgentLocalAsk)
			if ref.ID == "*" {
				global = changes[request.ToolName].ToolRule
			} else {
				override = changes[request.ToolName].ToolRule
			}
			after := previous.Defaults.Evaluate(request.ToolName, global, override, false, request.AgentLocalAsk)
			if before.Mode != after.Mode || before.OnTimeout != after.OnTimeout {
				invalidated = append(invalidated, request.ID)
			}
		}
		return invalidated, nil
	})
	if err != nil {
		if s.writeActorError(w, r, err) {
			return
		}
		switch {
		case errors.Is(err, store.ErrInvalidToolRule), errors.Is(err, store.ErrDenied):
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		case errors.Is(err, store.ErrInvalid) && actor.Admin:
			writeError(w, r, http.StatusForbidden, codeForbidden)
		case errors.Is(err, store.ErrInvalid):
			writeError(w, r, http.StatusNotFound, codeNotFound)
		case errors.Is(err, store.ErrDeviceChanged):
			writeError(w, r, http.StatusPreconditionFailed, codeDeviceChanged)
		case errors.Is(err, store.ErrConflict):
			writeError(w, r, http.StatusConflict, codePolicyConflict)
		default:
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	if actor.Admin {
		s.events.GlobalPoliciesChanged()
		s.audit(r, "policy.update", "ok")
	} else {
		s.events.DevicePoliciesChanged(actor.UserID)
		s.audit(r, "policy.update", "ok", "owner_user_id", actor.UserID, "device_id", ref.ID)
	}
	if s.jobs != nil {
		// The rule is already committed. Finish rechecking even if the browser disconnects.
		recheck, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		err = s.jobs.RecheckPolicies(recheck, ref.ID, modes)
		cancel()
		if err != nil {
			s.audit(r, "policy.recheck", "error")
			s.jobs.Wake()
			writeError(w, r, http.StatusServiceUnavailable, "policy_saved_recheck")
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
