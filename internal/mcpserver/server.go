// Package mcpserver exposes the authenticated, stateless MCP endpoint.
package mcpserver

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/targetsummary"
	"github.com/Ha1baraA1/open-remote-mcp/internal/telemetry"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The request budget includes approval, tool execution and process cleanup.
const toolTimeout = 160 * time.Second

// Transparent, small-size rendering of web/src/assets/logo-mark.svg.
//
//go:embed icon.png
var iconPNG []byte

var hubInfo = mcp.Implementation{Name: "ha1bara-remote-mcp", Title: "Remote MCP", Version: "1.0.0"}
var hubIcon = mcp.Icon{
	Source:   "data:image/png;base64," + base64.StdEncoding.EncodeToString(iconPNG),
	MIMEType: "image/png", Sizes: []string{"64x64"},
}

type toolRegistration struct {
	routed    bool
	jobSchema *jsonschema.Schema
}

type server struct {
	auth           Authenticator
	db             *store.Store
	resolver       *device.Resolver
	router         ToolCaller
	recentActivity func(device.ResolvedTarget, string) *device.DispatchActivity
	log            *slog.Logger
	metrics        *ToolMetrics
	recordCall     func(store.ToolCall)
	reviewRedactor *config.Redactor
	origins        map[string]struct{}
	tools          map[string]toolRegistration
	jobs           JobService
	calls          callRegistry
	bodyBudget     *bodyBudget
	cancelBudget   *bodyBudget
	patOnly        bool
}

// Authenticator verifies a bearer credential and supplies its account identity.
type Authenticator interface {
	Authenticate(context.Context, string) (oauth.Identity, error)
	Recheck(context.Context, oauth.Identity) (device.DeviceScope, []string, error)
}

// ToolCaller authorizes and executes a synchronous call against a resolved target.
type ToolCaller interface {
	Call(context.Context, device.ResolvedTarget, device.ExecRequest) device.CallResult
}

// WithPATOnly uses the bearer realm for installations without OAuth discovery.
func WithPATOnly() Option { return func(s *server) { s.patOnly = true } }

type toolRouteKey struct{}

// WithReviewRedactor configures credential and custom-pattern scrubbing for persisted call summaries.
func WithReviewRedactor(redactor *config.Redactor) Option {
	return func(s *server) { s.reviewRedactor = redactor }
}

type toolRoute struct {
	verifiedDeviceID string
	failureDeviceID  string
	resolvedToolName string
	targetSummary    string
	recordResult     bool
	shape            map[string]int
	summary          atomic.Pointer[toolResultSummary]
	jobID            string
	jobApproval      device.ApprovalSource
}

func (r *toolRoute) complete(result device.Result) *mcp.CallToolResult {
	var redacted bool
	history := result
	switch value := result.Value.(type) {
	case map[string]any:
		redacted, _ = value["redacted"].(bool)
	case deviceContextResult:
		redacted = value.Redacted
		// The grant's short-lived connection hints stay out of persistent history.
		value.Activity = nil
		history.Value = value
	case deviceCapabilitySchemasResult:
		redacted = value.Redacted
	case mcpJobViewEnvelope:
		redacted = value.Redacted
	}
	return r.completeCall(device.CallResult{Result: result, CallStats: device.CallStats{ApprovalSource: r.jobApproval}}, history, redacted)
}

func (r *toolRoute) completeCall(call device.CallResult, rawResult device.Result, redacted bool) *mcp.CallToolResult {
	out, summary := toolResultWithSummary(call.Result, r.verifiedDeviceID)
	summary.CallStats = call.CallStats
	summary.redacted = redacted
	if r.recordResult {
		summary.resultJSON = encodeSyncCallResult(rawResult, r.verifiedDeviceID)
	}
	r.summary.Store(&summary)
	return out
}

func encodeSyncCallResult(result device.Result, deviceID string) json.RawMessage {
	// Never persist binary image payloads in call history; Value retains path and metadata.
	result.Image = nil
	result = device.WithDevice(result, deviceID)
	_, raw := limits.FitJSONResult(result, limits.SyncCallResultBytes, func(candidate device.Result) ([]byte, error) {
		if candidate.Meta != nil && candidate.Meta.Status == device.StatusResultTooLarge {
			candidate = device.WithDevice(candidate, deviceID)
		}
		b, err := json.Marshal(candidate)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			b = bytes.ToValidUTF8(b, []byte("\uFFFD"))
		}
		return b, nil
	})
	if len(raw) == 0 {
		return nil
	}
	return raw
}

func (r *toolRoute) invalid(message string) *mcp.CallToolResult {
	return r.complete(device.StatusFailure(device.StatusInvalid, message))
}

func (r *toolRoute) cancelled(ctx context.Context) *mcp.CallToolResult {
	return r.complete(contextFailure(ctx))
}

// New creates a handler intended to be mounted at /mcp. A missing Origin is
// allowed for server-to-server clients. A present Origin must match exactly.
func New(baseURL string, origins []string, auth Authenticator, db *store.Store, catalog device.Catalog, router ToolCaller, tools []device.Tool, log *slog.Logger, metrics *ToolMetrics, options ...Option) (http.Handler, error) {
	if !config.ValidMCPOrigin(baseURL) {
		return nil, errors.New("mcpserver: invalid base URL")
	}
	if auth == nil || nilAuthenticator(auth) || db == nil || catalog == nil || router == nil {
		return nil, errors.New("mcpserver: authentication, store, catalog and router are required")
	}
	if log == nil {
		log = slog.Default()
	}
	s := &server{
		auth: auth, db: db, resolver: device.NewResolver(catalog), router: router,
		log: log, metrics: metrics, origins: make(map[string]struct{}),
		bodyBudget:   &bodyBudget{limit: limits.MCPInFlightBodyBytes},
		cancelBudget: &bodyBudget{limit: cancellationReserveBytes},
	}
	for _, option := range options {
		option(s)
	}
	if s.reviewRedactor == nil {
		s.reviewRedactor = config.BuiltinReviewRedactor()
	}
	for _, origin := range origins {
		if !config.ValidMCPOrigin(origin) {
			return nil, errors.New("mcpserver: invalid allowed origin")
		}
		s.origins[origin] = struct{}{}
	}

	hasCommandJobs := s.jobs != nil && slices.ContainsFunc(tools, func(t device.Tool) bool {
		return t.Name == device.ToolRunCommand
	})
	protocol := mcp.NewServer(&hubInfo, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{},
		Instructions: BaseInstructions(hasCommandJobs),
		SetCacheable: func(_ context.Context, _ mcp.Request, c *mcp.Cacheable) {
			c.CacheScope = "private"
		},
	})
	protocol.AddReceivingMiddleware(s.toolMiddleware)

	if err := s.addTool(protocol, device.Tool{
		Name: "ping", Description: "Check that the MCP hub is available.",
		InputSchema: emptySchema(),
		Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
	}, false, func(context.Context, device.ResolvedTarget, validatedArguments) device.Result {
		return device.Result{Value: map[string]any{"status": "ok"}}
	}); err != nil {
		return nil, err
	}
	listDevicesSchema := device.ObjectSchema(map[string]any{
		"include_global": map[string]any{
			"type":        "boolean",
			"description": "Include latest user-level global instructions (defaults to false; set true if handshake instructions were omitted or need refreshing).",
		},
	})
	if err := s.addTool(protocol, device.Tool{
		Name:        "list_devices",
		Description: "List enabled devices configured for discovery and their availability; select a device by description.",
		InputSchema: listDevicesSchema,
		Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
	}, false, s.listDevices); err != nil {
		return nil, err
	}
	contextSchema := device.ObjectSchema(map[string]any{
		"device": map[string]any{
			"type": "string", "minLength": 1, "maxLength": 32,
			"description": "Target device ID; omit when only one device is permitted, or when include_global is true and only global instructions are requested.",
		},
		"include_global": map[string]any{
			"type":        "boolean",
			"description": "Include latest user-level global instructions (defaults to false; combine with device in one call instead of calling twice).",
		},
		"capabilities": map[string]any{
			"type":        "array",
			"minItems":    1,
			"maxItems":    16,
			"items":       map[string]any{"type": "string", "minLength": 1, "maxLength": limits.MaxCapabilityNameBytes, "pattern": "^[a-z][a-z0-9_]{0,47}$"},
			"description": "Fetch full input_schema for specific capability names on this device (returns capability_schemas only, omitting info and context; cannot be combined with include_global=true).",
		},
	})
	contextSchema["not"] = map[string]any{
		"required":   []string{"capabilities", "include_global"},
		"properties": map[string]any{"include_global": map[string]any{"const": true}},
	}
	if err := s.addTool(protocol, device.Tool{
		Name:        "get_device_context",
		Description: "Get runtime info and instructions for an online, offline, or permitted hidden device, plus optional global instructions. Optional activity shows when file change or execution requests were queued under this grant on this connection in the last two minutes, including your own. It cannot identify other windows, confirm writes, or prove the device is idle.",
		InputSchema: contextSchema,
		Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true},
	}, false, s.getDeviceContext); err != nil {
		return nil, err
	}
	for _, tool := range tools {
		if err := s.addTool(protocol, tool, true, nil); err != nil {
			return nil, err
		}
	}
	if err := s.addTool(protocol, runCapabilityTool(), true, nil); err != nil {
		return nil, err
	}
	if s.jobs != nil {
		if err := s.addJobTools(protocol); err != nil {
			return nil, err
		}
	}

	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return protocol }, &mcp.StreamableHTTPOptions{
		MaxRequestBodyBytes:          limits.MCPRequestBytes,
		Stateless:                    true,
		PropagateRequestCancellation: true,
		StreamKeepAlive:              5 * time.Second,
		OnRequestSummary:             s.observeRequest,
	})
	challenge := oauth.DiscoveryChallenge(baseURL)
	if s.patOnly {
		challenge = `Bearer realm="ha1bara-remote-mcp"`
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := &deadlineResponseWriter{ResponseWriter: w}
		w = response
		if s.metrics != nil {
			defer func() {
				bodyBytes := response.bodyBytes
				// net/http accepts writes for HEAD and suppresses the body on the wire.
				if r.Method == http.MethodHead {
					bodyBytes = 0
				}
				s.metrics.httpResponseBodyBytes.Observe(float64(bodyBytes))
			}()
		}
		w.Header().Add("Vary", "Origin")
		fetchSite := r.Header.Values("Sec-Fetch-Site")
		if len(fetchSite) > 1 || len(fetchSite) == 1 && !slices.Contains([]string{"none", "same-origin", "same-site", "cross-site"}, fetchSite[0]) {
			s.rejectRequest(w, r, "forbidden fetch metadata", http.StatusForbidden, "invalid_fetch_metadata")
			return
		}
		if values, present := r.Header[http.CanonicalHeaderKey("Origin")]; present {
			if len(values) != 1 {
				s.rejectRequest(w, r, "forbidden origin", http.StatusForbidden, "invalid_origin_header")
				return
			}
			if _, ok := s.origins[values[0]]; !ok {
				s.rejectRequest(w, r, "forbidden origin", http.StatusForbidden, "origin_not_allowed")
				return
			}
		} else if len(fetchSite) == 1 && (fetchSite[0] == "cross-site" || fetchSite[0] == "same-site") {
			s.rejectRequest(w, r, "forbidden origin", http.StatusForbidden, "cross_site_missing_origin")
			return
		}
		bearer, ok := bearerToken(r.Header.Values("Authorization"))
		if !ok {
			w.Header().Set("WWW-Authenticate", challenge)
			s.rejectRequest(w, r, "unauthorized", http.StatusUnauthorized, "invalid_bearer_header")
			return
		}
		authStarted := time.Now()
		authCtx, authSpan := telemetry.Start(r.Context(), "oauth.authenticate")
		identity, err := s.auth.Authenticate(authCtx, bearer)
		authTime := time.Since(authStarted)
		authOutcome := telemetry.OutcomeOK
		if err != nil || identity.UserID == "" || identity.UserEpoch <= 0 || identity.ClientID == "" || identity.GrantID == "" || identity.Version < 0 {
			authOutcome = telemetry.OutcomeError
		}
		authSpan.Set(telemetry.Attributes{Outcome: authOutcome})
		authSpan.End()
		if authOutcome != telemetry.OutcomeOK {
			w.Header().Set("WWW-Authenticate", challenge)
			s.rejectRequest(w, r, "unauthorized", http.StatusUnauthorized, "bearer_rejected")
			return
		}
		state := &requestState{identity: identity, authTime: authTime, httpContext: r.Context()}
		releaseBody, ok := s.prepareBody(w, r, state)
		if !ok {
			return
		}
		defer releaseBody()
		defer state.close(&s.calls)
		// A slow POST can outlive its grant or a scope change. Keep the
		// authenticated grant ID used for batch cancellation registration.
		if r.Method == http.MethodPost {
			started := time.Now()
			state.identity.DeviceScope, state.identity.AllowedTools, err = s.auth.Recheck(r.Context(), identity)
			state.authTime += time.Since(started)
			if err != nil {
				w.Header().Set("WWW-Authenticate", challenge)
				s.rejectRequest(w, r, "unauthorized", http.StatusUnauthorized, "bearer_rejected")
				return
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), requestStateKey{}, state))
		s.serveProtocol(stream, w, r, state)
	}), nil
}

func nilAuthenticator(auth Authenticator) bool {
	v := reflect.ValueOf(auth)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

func bearerToken(values []string) (string, bool) {
	if len(values) != 1 {
		return "", false
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func emptySchema() map[string]any {
	return device.ObjectSchema(map[string]any{})
}

func (s *server) listDevices(ctx context.Context, _ device.ResolvedTarget, args validatedArguments) device.Result {
	includeGlobal := optionalArgument(args, "include_global", false)
	call := device.CallInfoFrom(ctx)
	visible, err := s.resolver.PermittedDevices(ctx, call)
	singlePermitted := len(visible) == 1
	visible = slices.DeleteFunc(visible, func(info device.Info) bool { return !call.DeviceScope.Visible(info.ID, info.MCPHidden) })
	var policies []store.ToolPolicy
	if err == nil && len(visible) > 0 {
		policies, err = s.db.ToolPoliciesOwned(ctx, call.OwnerUserID)
	}
	if err == nil && (len(visible) == 0 || applyDiscoveryPolicies(visible, policies, call.AllowedTools)) {
		changed := false
		for i := range visible {
			if s.projectListedInfo(call, &visible[i]) {
				changed = true
			}
		}
		fields := map[string]any{"devices": visible}
		if singlePermitted && len(visible) == 1 {
			fields["default_device"] = visible[0].ID
		}
		if includeGlobal {
			fields["global_instructions"] = s.globalInstructions(call.OwnerUserID)
			if route, _ := ctx.Value(toolRouteKey{}).(*toolRoute); route != nil {
				route.targetSummary = "+global"
			}
		}
		if changed {
			fields["redacted"] = true
		}
		if changed || includeGlobal {
			return fitRedactedResult(device.Result{Value: fields})
		}
		return device.Result{Value: fields}
	}
	if ctx.Err() != nil {
		return contextFailure(ctx)
	}
	return device.StatusFailure(device.StatusUnavailable, "device availability is temporarily unavailable")
}

func applyDiscoveryPolicies(devices []device.Info, policies []store.ToolPolicy, allowedTools []string) bool {
	type key struct{ deviceID, tool string }
	modes := make(map[key]string, len(policies))
	for _, row := range policies {
		if !device.ValidDeviceOperation(row.ToolName) || row.Mode != "" && device.PolicyRank(device.PolicyMode(row.Mode)) < 0 {
			return false
		}
		modes[key{row.DeviceID, row.ToolName}] = row.Mode
	}
	groups := device.ToolGroups()
	for i := range devices {
		info := &devices[i]
		var ask, deny, caps []string
		for _, group := range groups {
			for _, tool := range group.Tools {
				if len(allowedTools) > 0 && !slices.Contains(allowedTools, tool) {
					deny = append(deny, tool)
					continue
				}
				decision := device.EvaluateEffective(tool, modes[key{"*", tool}], modes[key{info.ID, tool}],
					slices.Contains(info.Deny, tool), slices.Contains(info.Ask, tool))
				switch decision.Mode {
				case device.ModeAsk:
					ask = append(ask, tool)
				case device.ModeDeny:
					deny = append(deny, tool)
				case device.ModeAllow, device.ModeAuto:
				default:
					return false
				}
			}
		}
		manifests := device.CloneCapabilityManifests(info.CapabilityManifests)
		slices.SortFunc(manifests, func(a, b device.CapabilityManifest) int {
			return cmp.Compare(a.Name, b.Name)
		})
		for _, manifest := range manifests {
			capTool := device.CapabilityToolName(manifest.Name)
			if !patAllowsCapability(allowedTools, capTool) {
				continue
			}
			decision := device.EvaluateEffective(capTool, "", modes[key{info.ID, capTool}], false, manifest.RequireApproval)
			switch decision.Mode {
			case device.ModeDeny:
			case device.ModeAsk:
				caps = append(caps, manifest.Name)
				ask = append(ask, capTool)
			case device.ModeAllow, device.ModeAuto:
				caps = append(caps, manifest.Name)
			default:
				return false
			}
		}
		info.Ask, info.Deny, info.Capabilities = ask, deny, caps
	}
	return true
}

func resolveSchema(data []byte) (*jsonschema.Schema, error) {
	// Keep numeric bounds exact, including int64 limits and composed schemas.
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	const uri = "urn:ha1bara:tool-input"
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(nil) // Local references only. Never open files or fetch schemas.
	if err := compiler.AddResource(uri, doc); err != nil {
		return nil, err
	}
	return compiler.Compile(uri)
}

// Capability arguments remain unexpanded until the target schema is authorized.
type validatedArguments struct {
	values         map[string]any
	jobArgs        json.RawMessage
	capabilityArgs map[string]json.RawMessage
}

func optionalArgument[T any](args validatedArguments, key string, fallback T) T {
	if value, present := args.values[key]; present {
		return value.(T)
	}
	return fallback
}

func mcpToolAnnotations(a *device.ToolAnnotations) *mcp.ToolAnnotations {
	if a == nil {
		return nil
	}
	return &mcp.ToolAnnotations{
		ReadOnlyHint:    a.ReadOnly,
		DestructiveHint: new(a.Destructive),
		IdempotentHint:  a.Idempotent,
		OpenWorldHint:   new(a.OpenWorld),
	}
}

func (s *server) addTool(protocol *mcp.Server, tool device.Tool, route bool, native func(context.Context, device.ResolvedTarget, validatedArguments) device.Result) error {
	if !device.ValidToolNameSyntax(tool.Name) {
		return errors.New("mcpserver: invalid tool name")
	}
	if _, exists := s.tools[tool.Name]; exists {
		return fmt.Errorf("mcpserver: duplicate tool %q", tool.Name)
	}
	// Clone the JSON schema so adding routing metadata never mutates the executor's schema.
	b, err := json.Marshal(tool.InputSchema)
	if err != nil {
		return fmt.Errorf("mcpserver: invalid schema for %q", tool.Name)
	}
	var schema map[string]any
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber() // Preserve the int64 cursor ceiling in tools/list.
	if decoder.Decode(&schema) != nil || schema["type"] != "object" {
		return fmt.Errorf("mcpserver: schema for %q must be an object", tool.Name)
	}
	registration := toolRegistration{routed: route}
	if route && native == nil && (device.ValidBuiltinToolName(tool.Name) || tool.Name == device.ToolRunCapability) {
		jobSchema := b
		if tool.JobInputSchema != nil {
			jobSchema, err = json.Marshal(tool.JobInputSchema)
			if err != nil {
				return fmt.Errorf("mcpserver: invalid job schema for %q: %w", tool.Name, err)
			}
		}
		registration.jobSchema, err = resolveSchema(jobSchema)
		if err != nil {
			return fmt.Errorf("mcpserver: invalid job schema for %q: %w", tool.Name, err)
		}
	}
	if route {
		properties, exists := schema["properties"]
		if !exists {
			properties = map[string]any{}
			schema["properties"] = properties
		}
		p, ok := properties.(map[string]any)
		if !ok {
			return fmt.Errorf("mcpserver: invalid schema properties for %q", tool.Name)
		}
		if _, exists := p["device"]; exists {
			return fmt.Errorf("mcpserver: reserved device property in %q", tool.Name)
		}
		if required, _ := schema["required"].([]any); slices.Contains(required, any("device")) {
			return fmt.Errorf("mcpserver: device must be optional in %q", tool.Name)
		}
		p["device"] = map[string]any{
			"type": "string", "minLength": 1, "maxLength": 32,
			"description": RoutedDeviceParamDescription,
		}
		b, err = json.Marshal(schema)
		if err != nil {
			return fmt.Errorf("mcpserver: invalid schema for %q", tool.Name)
		}
	}
	resolved, err := resolveSchema(b)
	if err != nil {
		return fmt.Errorf("mcpserver: invalid schema for %q: %w", tool.Name, err)
	}
	if route && resolved.Properties["device"] == nil {
		return fmt.Errorf("mcpserver: schema for %q does not enforce device routing", tool.Name)
	}
	if s.tools == nil {
		s.tools = make(map[string]toolRegistration)
	}
	s.tools[tool.Name] = registration
	submitJob := tool.Name == "submit_job" && s.jobs != nil
	protocol.AddTool(&mcp.Tool{
		Name:        tool.Name,
		Description: tool.Description,
		InputSchema: schema,
		Annotations: mcpToolAnnotations(tool.Annotations),
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		raw := req.Params.Arguments
		if len(raw) == 0 {
			raw = json.RawMessage(`{}`)
		}
		state, _ := ctx.Value(toolRouteKey{}).(*toolRoute)
		if state == nil {
			state = &toolRoute{}
		}
		fields, err := scanObjectFields(raw, resolved, "")
		if errors.Is(err, errDuplicateArgumentKey) {
			return state.invalid("arguments contain a duplicate field"), nil
		}
		if err != nil {
			return state.invalid(err.Error()), nil
		}
		state.shape = limits.ArgumentShapeFromFields(fields)
		var args validatedArguments
		var nested json.RawMessage
		if submitJob {
			// Apply the selected tool's schema and byte budget before expanding the job arguments.
			nested = fields["arguments"]
			delete(fields, "arguments")
		} else if tool.Name == device.ToolRunCapability {
			args.capabilityArgs, err = takeCapabilityArguments(fields, resolved)
			if err != nil {
				return state.invalid(err.Error()), nil
			}
		}
		values, changed, err := decodeArgumentObject(fields, resolved, "")
		if err != nil {
			return state.invalid(err.Error()), nil
		}
		args.values = values
		if submitJob {
			if err := s.validateJobArguments(&args, nested); err != nil {
				return state.invalid(err.Error()), nil
			}
		}
		if err := resolved.Validate(values); err != nil {
			return state.invalid(formatSchemaError(err, "").Error()), nil
		}
		if ctx.Err() != nil {
			return state.cancelled(ctx), nil
		}
		var requestedID string
		if id, present := values["device"]; route && present {
			requestedID = id.(string)
			delete(fields, "device")
			changed = true
		}
		forwarded := raw
		if native == nil {
			if changed && tool.Name != device.ToolRunCapability {
				forwarded = encodeArgumentObject(fields)
			}
			if len(forwarded) > limits.ToolArgumentsBytes {
				return state.invalid("tool arguments exceed the size limit"), nil
			}
		}
		var target device.ResolvedTarget
		if route {
			outcome := s.resolver.Resolve(ctx, device.CallInfoFrom(ctx), requestedID, device.ResolveOptions{RequireOnline: native == nil})
			if ctx.Err() != nil {
				return state.cancelled(ctx), nil
			}
			if outcome.Failure != nil {
				state.failureDeviceID = outcome.FailureDeviceID
				// Routing errors can include the same descriptions as list_devices.
				return state.complete(s.projectRoutingFailure(device.CallInfoFrom(ctx).OwnerUserID, *outcome.Failure)), nil
			}
			target = outcome.Target
			state.verifiedDeviceID = target.DeviceID
		}
		if ctx.Err() != nil {
			return state.cancelled(ctx), nil
		}
		if native != nil {
			return state.complete(native(ctx, target, args)), nil
		}
		execName, execArgs := tool.Name, forwarded
		if tool.Name == device.ToolRunCapability {
			capTool, payload, _, _, failure := s.prepareCapabilityExecution(
				ctx, target, device.CallInfoFrom(ctx), values, args.capabilityArgs, limits.ToolArgumentsBytes,
			)
			if capTool != "" {
				state.resolvedToolName = capTool
			}
			if failure != nil {
				return state.complete(*failure), nil
			}
			execName, execArgs = capTool, payload
		}
		state.targetSummary = targetsummary.ToolArgs(execName, execArgs, s.reviewRedactor,
			s.db.DeviceOutputRedactor(target.OwnerUserID, target.DeviceID))
		call := s.router.Call(ctx, target, device.ExecRequest{Name: execName, Args: execArgs})
		rawResult := call.Result
		var redacted bool
		call.Result, redacted = projectToolOutput(call.Result, s.db.DeviceOutputRedactor(target.OwnerUserID, target.DeviceID), execName)
		return state.completeCall(call, rawResult, redacted), nil
	})
	return nil
}

// The values were already parsed from valid JSON. Keeping them verbatim avoids
// copying and re-encoding a potentially very large text argument a second time.
func encodeArgumentObject(fields map[string]json.RawMessage) json.RawMessage {
	keys := make([]string, 0, len(fields))
	capacity := 2
	for key, value := range fields {
		keys = append(keys, key)
		capacity += len(key) + len(value) + 4
	}
	sort.Strings(keys)
	out := make([]byte, 0, capacity)
	out = append(out, '{')
	for i, key := range keys {
		if i != 0 {
			out = append(out, ',')
		}
		encodedKey, _ := json.Marshal(key)
		out = append(out, encodedKey...)
		out = append(out, ':')
		out = append(out, fields[key]...)
	}
	out = append(out, '}')
	if len(out) > limits.ToolArgumentsBytes {
		var compact bytes.Buffer
		if json.Compact(&compact, out) == nil && compact.Len() < len(out) {
			return compact.Bytes()
		}
	}
	return out
}

func toolResult(result device.Result) *mcp.CallToolResult {
	out, _ := toolResultWithSummary(result, "")
	return out
}

func toolResultWithSummary(result device.Result, deviceID string) (*mcp.CallToolResult, toolResultSummary) {
	value, err := result.RoutedValue(deviceID)
	var b []byte
	if err == nil {
		b, err = json.Marshal(value)
	}
	if err != nil {
		result = device.WithDevice(device.Failure("tool result could not be encoded"), deviceID)
		b, _ = json.Marshal(result.Value)
	}
	content := []mcp.Content{&mcp.TextContent{Text: string(b)}}
	totalBytes := len(b)
	if result.Image != nil && len(result.Image.Data) > 0 && result.Image.MIMEType != "" {
		content = append(content, &mcp.ImageContent{Data: result.Image.Data, MIMEType: result.Image.MIMEType})
		totalBytes += len(result.Image.Data)
	}
	summary := toolResultSummary{bytes: totalBytes, isError: result.IsError, encodingError: err != nil}
	if result.Meta != nil {
		summary.ResultMeta = *result.Meta
	}
	return &mcp.CallToolResult{Content: content, StructuredContent: json.RawMessage(b), IsError: result.IsError}, summary
}

func (s *server) toolMiddleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (result mcp.Result, rpcErr error) {
		if method == "initialize" || method == "server/discover" {
			result, rpcErr = next(ctx, method, req)
			if rpcErr != nil || result == nil {
				return result, rpcErr
			}
			state, _ := ctx.Value(requestStateKey{}).(*requestState)
			if state == nil || state.identity.UserID == "" {
				return result, rpcErr
			}
			instructions := s.instructionsFor(state.identity.UserID)
			// Only discovery needs the image. The SDK repeats its default server info on every 2026-07-28 result.
			info := hubInfo
			info.Icons = []mcp.Icon{hubIcon}
			switch result := result.(type) {
			case *mcp.InitializeResult:
				result.Instructions = instructions
				if result.ProtocolVersion >= "2025-11-25" {
					result.ServerInfo = &info
				}
			case *mcp.DiscoverResult:
				result.Instructions = instructions
				if result.Meta == nil {
					result.Meta = mcp.Meta{}
				}
				result.Meta[mcp.MetaKeyServerInfo] = &info
			}
			return result, rpcErr
		}
		if method != "tools/call" {
			return next(ctx, method, req)
		}
		started := time.Now()
		state, _ := ctx.Value(requestStateKey{}).(*requestState)
		if state == nil {
			return toolResult(device.Failure("request identity is unavailable")), nil
		}
		call, ok := req.(*mcp.CallToolRequest)
		if !ok || call.Params == nil {
			return toolResult(device.Failure("invalid tool call")), nil
		}
		route := &toolRoute{recordResult: s.recordCall != nil}
		ctx = context.WithValue(ctx, toolRouteKey{}, route)
		authType := state.identity.AuthType
		if authType == "" {
			authType = "oauth"
		}
		ctx, cancel := context.WithTimeout(ctx, toolTimeout)
		callInfo := device.CallInfo{
			RequestID:    rand.Text(),
			GrantID:      state.identity.GrantID,
			ClientID:     state.identity.ClientID,
			OwnerUserID:  state.identity.UserID,
			TokenEpoch:   state.identity.Version,
			UserEpoch:    state.identity.UserEpoch,
			AuthType:     authType,
			DeviceScope:  state.identity.DeviceScope,
			AllowedTools: state.identity.AllowedTools,
		}
		ctx = device.WithCallInfo(ctx, callInfo)
		stopHTTP := context.AfterFunc(state.httpContext, cancel)
		if state.httpContext.Err() != nil {
			cancel()
		}
		defer func() { stopHTTP(); cancel() }()
		entry := state.attach(&s.calls, req.GetID(), cancel)
		defer state.detach(&s.calls, req.GetID(), entry)

		name := call.Params.Name
		tool, known := s.tools[name]
		if !known {
			name = "unknown"
		}
		ctx, span := telemetry.Start(ctx, "mcp.tools/call")
		defer span.End()
		defer func() {
			elapsed := time.Since(started)
			var summary toolResultSummary
			if rpcErr == nil {
				if cached := route.summary.Load(); cached != nil {
					summary = *cached
				} else {
					summary = summarizeToolResult(result)
				}
			}
			effectiveTool := cmp.Or(route.resolvedToolName, name)
			errorCode, attribution := summary.classify(effectiveTool, rpcErr)
			outcome := telemetry.OutcomeOK
			if errorCode != "" {
				outcome = telemetry.OutcomeError
			} else if attribution.Reason == device.StatusNonzeroExit {
				outcome = telemetry.OutcomeNonzeroExit
			}
			shape := route.shape
			if shape == nil {
				shape = limits.ArgumentShapeFromFields(nil)
			}
			auditDev := cmp.Or(route.failureDeviceID, route.verifiedDeviceID)
			s.metrics.observe(effectiveTool, errorCode, elapsed, summary)
			var historyDeviceID string
			if tool.routed && (device.ValidDeviceOperation(effectiveTool) || effectiveTool == device.ToolRunCapability) {
				s.metrics.observeDeviceOutcome(effectiveTool, attribution)
				historyDeviceID = cmp.Or(auditDev, store.UnresolvedCallDevice)
			}
			if s.recordCall != nil {
				s.recordCall(store.ToolCall{
					ID: "call_" + callInfo.RequestID, OwnerUserID: callInfo.OwnerUserID, DeviceID: historyDeviceID,
					ToolName: effectiveTool, TargetSummary: route.targetSummary,
					AuthType: callInfo.AuthType, GrantID: callInfo.GrantID,
					ClientID: callInfo.ClientID, RequestID: callInfo.RequestID,
					OutcomeSource: attribution.Source, OutcomeReason: attribution.Reason, ErrorCode: errorCode,
					ExitCode: summary.ExitCode, IsError: summary.isError || rpcErr != nil,
					Truncated: summary.Truncated, Redacted: summary.redacted,
					DurationMS: elapsed.Milliseconds(), ResultJSON: summary.resultJSON, CreatedAt: started,
				})
			}
			jobID := route.jobID
			span.Set(telemetry.Attributes{ToolName: effectiveTool, DeviceID: route.verifiedDeviceID, GrantID: callInfo.GrantID, JobID: jobID,
				RequestID: callInfo.RequestID, Outcome: outcome, Result: attribution, ArgsBytes: int64(len(call.Params.Arguments)),
				ResultBytes: int64(summary.bytes), Truncated: summary.Truncated, ExitCode: summary.ExitCode, ApprovalSource: string(summary.ApprovalSource)})
			audit := []any{"event", "audit", "audit_type", "mcp.tool_call", "request_id", callInfo.RequestID,
				"auth_type", callInfo.AuthType, "user_id", callInfo.OwnerUserID, "owner_user_id", callInfo.OwnerUserID,
				"client_id", callInfo.ClientID, "grant_id", callInfo.GrantID,
				"device_id", auditDev, "tool_name", effectiveTool, "job_id", jobID,
				"args_summary", shape, "outcome", outcome, "result_source", attribution.Source, "result_reason", attribution.Reason,
				"duration_ms", elapsed.Milliseconds(), "error_code", errorCode, "exit_code", summary.ExitCode,
				"arguments_bytes", len(call.Params.Arguments), "result_bytes", summary.bytes, "truncated", summary.Truncated,
				"auth_ms", state.authTime.Milliseconds(), "policy_ms", summary.Policy.Milliseconds(),
				"approval_wait_ms", summary.ApprovalWait.Milliseconds()}
			if summary.ConnID != 0 {
				audit = append(audit, "conn_id", summary.ConnID)
			}
			if summary.ExecMS != nil {
				audit = append(audit, "agent_exec_ms", *summary.ExecMS)
			}
			if device.IsCommandExecutionTool(effectiveTool) && summary.ProcessMS != nil {
				audit = append(audit, "agent_process_ms", *summary.ProcessMS)
			}
			if summary.ApprovalSource != device.ApprovalNone {
				audit = append(audit, "approval_source", summary.ApprovalSource)
			}
			s.log.InfoContext(ctx, "MCP tool call", audit...)
		}()
		jobTool := call.Params.Name == "submit_job" || call.Params.Name == "get_job" || call.Params.Name == "list_jobs" || call.Params.Name == "cancel_job"
		// The policy router and job service apply the pause gate on dispatch.
		if !jobTool && !tool.routed {
			paused, err := s.db.Paused(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return route.cancelled(ctx), nil
				}
				return route.complete(device.StatusFailure(device.StatusUnavailable, "tool availability is temporarily unavailable")), nil
			}
			if paused {
				return route.complete(device.StatusFailure(device.StatusPaused, "tool execution is paused for maintenance")), nil
			}
		}
		s.log.DebugContext(ctx, "MCP tool dispatched", "request_id", callInfo.RequestID,
			"tool_name", name, "arguments_bytes", len(call.Params.Arguments))
		result, rpcErr = next(ctx, method, req)
		if ctx.Err() != nil && route.summary.Load() == nil {
			return route.cancelled(ctx), nil
		}
		return result, rpcErr
	}
}
