package console

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console/secrets"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

type DeviceAdmin interface {
	Live(string) tunnelhub.LiveInfo
	LiveSnapshot() map[string]tunnelhub.LiveInfo
	CreateDeviceForActor(context.Context, string, string, store.Actor) (string, error)
	UpdateDeviceForActor(context.Context, store.DeviceRef, *string, *bool, store.Actor) (store.Device, error)
	RotateTokenForActor(context.Context, store.DeviceRef, store.Actor) (string, error)
	SetEnabledForActor(context.Context, store.DeviceRef, bool, store.Actor) (store.Device, error)
	DeleteDeviceForActor(context.Context, store.DeviceRef, store.Actor, func()) error
}

// Each edit targets one creation of the device. A wildcard, weak tag or
// missing condition cannot authorize a change to the current occupant.
func expectedGeneration(r *http.Request) string {
	if tags := r.Header.Values("If-Match"); len(tags) == 1 {
		tag := tags[0]
		if len(tag) > 2 && tag[0] == '"' && tag[len(tag)-1] == '"' {
			return tag[1 : len(tag)-1]
		}
	}
	return ""
}

func deviceRef(r *http.Request) store.DeviceRef {
	return store.DeviceRef{ID: r.PathValue("id"), Generation: expectedGeneration(r)}
}

type deviceRow struct {
	tunnelhub.ConfigAccess
	ConfigStatus     string              `json:"configStatus,omitempty"`
	ID               string              `json:"id"`
	Generation       string              `json:"generation"`
	Description      string              `json:"description"`
	HasContext       bool                `json:"hasContext"`
	HasReviewRules   bool                `json:"hasReviewRules"`
	Platform         string              `json:"platform"`
	Workspace        string              `json:"workspace"`
	Shell            string              `json:"shell"`
	AllowedRoots     []string            `json:"allowedRoots,omitempty"`
	Enabled          bool                `json:"enabled"`
	MCPVisible       bool                `json:"mcpVisible"`
	RedactionMode    string              `json:"redactionMode"`
	Online           bool                `json:"online"`
	OfflineSince     *time.Time          `json:"offlineSince"`
	ConnectedAt      *time.Time          `json:"connectedAt,omitempty"`
	Agent            *deviceAgent        `json:"agent,omitempty"`
	Telemetry        *deviceTelemetry    `json:"telemetry,omitempty"`
	TargetVersion    string              `json:"targetVersion,omitempty"`
	HostEnv          *deviceHostEnv        `json:"hostEnv,omitempty"`
	InstanceConflict *deviceConflict       `json:"instanceConflict,omitempty"`
	UpdateStatus     *deviceUpdateStatus   `json:"updateStatus,omitempty"`
	Capabilities     []deviceCapabilityRow `json:"capabilities,omitempty"`
}

type deviceCapabilityRow struct {
	Name              string   `json:"name"`
	Summary           string   `json:"summary"`
	Params            []string `json:"params,omitempty"`
	MaxTimeoutSeconds int      `json:"maxTimeoutSeconds"`
	RequireApproval   bool     `json:"requireApproval,omitempty"`
	EffectiveMode     string   `json:"effectiveMode"`
}

func declaredDeviceCapabilities(d store.Device, live tunnelhub.LiveInfo) []device.CapabilityManifest {
	if d.Enabled && live.Online {
		return live.CapabilityManifests
	}
	return d.Capabilities
}

func buildDeviceCapabilityRows(manifests []device.CapabilityManifest, modes map[string]string, policiesAvailable bool) []deviceCapabilityRow {
	rows := make([]deviceCapabilityRow, 0, len(manifests))
	for _, m := range manifests {
		mode := "unavailable"
		if policiesAvailable {
			capTool := device.CapabilityToolName(m.Name)
			mode = string(device.EvaluateEffective(capTool, "", modes[capTool], false, m.RequireApproval).Mode)
		}
		rows = append(rows, deviceCapabilityRow{
			Name:              m.Name,
			Summary:           m.Summary,
			Params:            m.ParamsSummary,
			MaxTimeoutSeconds: m.MaxTimeoutSeconds,
			RequireApproval:   m.RequireApproval,
			EffectiveMode:     mode,
		})
	}
	slices.SortFunc(rows, func(a, b deviceCapabilityRow) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return rows
}

func indexDeviceToolModes(policies []store.ToolPolicy) map[string]map[string]string {
	if len(policies) == 0 {
		return nil
	}
	byDevice := make(map[string]map[string]string)
	for _, p := range policies {
		if p.DeviceID == "*" || !device.IsCapabilityTool(p.ToolName) {
			continue
		}
		if byDevice[p.DeviceID] == nil {
			byDevice[p.DeviceID] = make(map[string]string)
		}
		byDevice[p.DeviceID][p.ToolName] = p.Mode
	}
	return byDevice
}

type deviceTelemetry struct {
	LastHeartbeatAt    time.Time `json:"lastHeartbeatAt"`
	RTTMs              int64     `json:"rttMs"`
	UptimeSec          int64     `json:"uptimeSec"`
	MemBytes           int64     `json:"memBytes"`
	MemLimitBytes      int64     `json:"memLimitBytes"`
	Goroutines         int32     `json:"goroutines"`
	ActiveCalls        int32     `json:"activeCalls"`
	ActiveJobs         int32     `json:"activeJobs"`
	PendingResults     int32     `json:"pendingResults"`
	PendingResultBytes int64     `json:"pendingResultBytes"`
}

type deviceAgent struct {
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Variant   string `json:"variant"`
	CanUpdate bool   `json:"canUpdate"`
}

type deviceHostEnv struct {
	Hostname   string `json:"hostname,omitempty"`
	OSUser     string `json:"osUser"`
	InstanceID string `json:"instanceId"`
}

type deviceConflict struct {
	ReplacedAt         time.Time `json:"replacedAt"`
	PreviousInstanceID string    `json:"previousInstanceId"`
	PreviousHostname   string    `json:"previousHostname,omitempty"`
}

type deviceUpdateStatus struct {
	TargetVersion string                `json:"targetVersion"`
	Phase         tunnelhub.UpdatePhase `json:"phase"`
	LastAbort     *deviceUpdateAbort    `json:"lastAbort,omitempty"`
}

type deviceUpdateAbort struct {
	Version string    `json:"version"`
	Stage   string    `json:"stage"`
	Reason  string    `json:"reason"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

type deviceSecret struct {
	deviceID, token string
}

type deviceSecretIssued struct {
	DeviceID   string `json:"deviceId"`
	SecretKey  string `json:"secretKey"`
	SecretPath string `json:"secretPath"`
	NoticeCode string `json:"noticeCode"`
}

func ownedDeviceLive(row store.Device, live tunnelhub.LiveInfo) tunnelhub.LiveInfo {
	if row.OwnerUserID != live.OwnerUserID ||
		live.Online && subtle.ConstantTimeCompare([]byte(row.TokenHash), []byte(live.TokenHash)) != 1 {
		return tunnelhub.LiveInfo{}
	}
	return live
}

func (s *Server) redactionMode(owner, id string) string {
	baseline, extra := s.db.OutputRedactionLayers(owner, id)
	switch {
	case baseline != nil && extra != nil:
		return "combined"
	case baseline != nil:
		return "inherited"
	case extra != nil:
		return "device"
	default:
		return "off"
	}
}

func (s *Server) deviceRow(d store.Device, live tunnelhub.LiveInfo, summaries map[store.DeviceRef]store.ConfigSummary) deviceRow {
	live = ownedDeviceLive(d, live)
	row := deviceRow{
		RedactionMode: s.redactionMode(d.OwnerUserID, d.ID),
		ID:            d.ID, Generation: d.Generation, Description: d.Description,
		HasContext:    s.db.HasDeviceContext(d.OwnerUserID, d.ID),
		HasReviewRules: s.db.HasDeviceReviewRules(d.OwnerUserID, d.ID),
		Workspace: d.Workspace, Shell: d.Shell,
		Agent: (*deviceAgent)(d.Agent), HostEnv: (*deviceHostEnv)(d.HostEnv), InstanceConflict: (*deviceConflict)(live.InstanceConflict),
		AllowedRoots: d.AllowedRoots, Enabled: d.Enabled, MCPVisible: !d.MCPHidden, Online: d.Enabled && live.Online,
	}
	summary := summaries[store.DeviceRef{ID: d.ID, Generation: d.Generation}]
	row.ConfigStatus = tunnelhub.EvaluateConfigSummary(summary, row.Online && live.ConfigPending).Status
	row.ConfigAccess = tunnelhub.ConfigAccessFor(row.Enabled, row.Online, summary.HasReport, summary.State.ManagedState, row.ConfigStatus)
	if a := d.Agent; a != nil {
		row.Platform = a.OS
	}
	if d.AgentUpdate != nil {
		row.TargetVersion = d.AgentUpdate.Version
		row.UpdateStatus = &deviceUpdateStatus{TargetVersion: row.TargetVersion, Phase: tunnelhub.UpdateIdle}
	}
	if row.Online {
		row.Platform, row.ConnectedAt = live.Platform, live.ConnectedAt
		if t := live.Telemetry; t != nil {
			row.Telemetry = &deviceTelemetry{
				LastHeartbeatAt: t.LastHeartbeatAt, RTTMs: t.RTTMs, UptimeSec: t.UptimeSec,
				MemBytes: t.MemBytes, MemLimitBytes: t.MemLimitBytes, Goroutines: t.Goroutines,
				ActiveCalls: t.ActiveCalls, ActiveJobs: t.ActiveJobs,
				PendingResults: t.PendingResults, PendingResultBytes: t.PendingResultBytes,
			}
		}
		if u := live.Update; u != nil {
			row.UpdateStatus = &deviceUpdateStatus{TargetVersion: u.TargetVersion, Phase: u.Phase}
			if a := u.LastAbort; a != nil {
				abort := deviceUpdateAbort(*a)
				abort.Message = s.redactor.Scrub(abort.Message)
				row.UpdateStatus.LastAbort = &abort
			}
		}
	} else if d.LastSeenAt != nil {
		row.OfflineSince = cmp.Or(live.OfflineSince, d.LastSeenAt)
	}
	return row
}

func (s *Server) devicesData(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	info := ctx.Value(requestKey{}).(requestInfo)
	registered, err := s.db.DevicesOwned(ctx, info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return
	}
	source, err := s.releaseSource(ctx)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return
	}
	summaries, err := s.db.ConfigSummariesOwned(ctx, info.userID, "")
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return
	}
	policies, err := s.db.ToolPoliciesOwned(ctx, info.userID)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
		return
	}
	capModes := indexDeviceToolModes(policies)
	live := s.devices.LiveSnapshot()
	rows := make([]deviceRow, 0, len(registered))
	for _, d := range registered {
		rt := ownedDeviceLive(d, live[d.ID])
		row := s.deviceRow(d, live[d.ID], summaries)
		row.Capabilities = buildDeviceCapabilityRows(declaredDeviceCapabilities(d, rt), capModes[d.ID], true)
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, struct {
		Devices                    []deviceRow `json:"devices"`
		HasGlobalContext           bool        `json:"hasGlobalContext"`
		UpdatesConfigured          bool        `json:"updatesConfigured"`
		ReleaseSourceURL           string      `json:"releaseSourceUrl"`
		InstallerDownloadAvailable bool        `json:"installerDownloadAvailable"`
	}{
		Devices: rows, HasGlobalContext: s.db.UserContext(info.userID).Text != "",
		UpdatesConfigured: source != nil, ReleaseSourceURL: source.URL(),
		InstallerDownloadAvailable: len(source.VerificationKeys()) != 0,
	})
}

func (s *Server) validRemoteDevice(w http.ResponseWriter, r *http.Request, id string) bool {
	if !store.ValidDeviceID(id) {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return false
	}
	return true
}

func (s *Server) remoteDevice(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if s.validRemoteDevice(w, r, id) {
			next(w, r, id)
		}
	}
}

// Hide the existence of devices outside the caller's scope.
func deviceLookupOK(w http.ResponseWriter, r *http.Request, err error) bool {
	if errors.Is(err, store.ErrInvalid) {
		writeError(w, r, http.StatusNotFound, codeNotFound)
	} else if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, "devices_unavailable")
	}
	return err == nil
}

var deviceMutationProblems = problemRules{
	{store.ErrInvalid, http.StatusNotFound, codeNotFound},
	{store.ErrConflict, http.StatusConflict, codeConflict},
	{store.ErrDeviceIDUnavailable, http.StatusConflict, "device_id_unavailable"},
	{store.ErrDeviceChanged, http.StatusPreconditionFailed, codeDeviceChanged},
	{secrets.ErrBusy, http.StatusServiceUnavailable, "token_reveal_busy"},
}

func (s *Server) deviceMutationOK(w http.ResponseWriter, r *http.Request, action string, err error, attrs ...any) bool {
	if err == nil {
		s.audit(r, action, "ok", attrs...)
		return true
	}
	if s.writeActorError(w, r, err) {
		s.audit(r, action, "denied", attrs...)
		return false
	}
	status, code := deviceMutationProblems.resolve(err, http.StatusServiceUnavailable, codeActionUnconfirmed)
	s.auditError(w, r, action, "error", status, code, attrs...)
	return false
}

func (s *Server) createDevice(w http.ResponseWriter, r *http.Request) {
	const action = "device.create"
	var in struct {
		ID          string `json:"id"`
		Description string `json:"description"`
	}
	if !readJSON(w, r, &in, "id", "description") {
		return
	}
	if !store.ValidDeviceID(in.ID) {
		s.auditError(w, r, action, "error", http.StatusBadRequest, "device_id_invalid")
		return
	}
	actor := s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "device_id", in.ID}
	description, err := store.NormalizeDeviceDescription(in.Description)
	if err != nil {
		s.auditError(w, r, action, "error", http.StatusBadRequest, "device_description_invalid", attrs...)
		return
	}
	key, err := s.issueDeviceSecret(in.ID, actor.UserID, func() (string, error) {
		return s.devices.CreateDeviceForActor(r.Context(), in.ID, description, actor)
	})
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		writeJSON(w, http.StatusCreated, deviceSecretIssued{in.ID, key, "/devices/token/" + key, "device_created"})
	}
}

func (s *Server) patchDevice(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.patch"
	var in struct {
		Description *string `json:"description"`
		MCPVisible  *bool   `json:"mcpVisible"`
	}
	if !readJSON(w, r, &in, "description", "mcpVisible") {
		return
	}
	if in.Description == nil && in.MCPVisible == nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	actor := s.actor(r)
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id}
	var description *string
	if in.Description != nil {
		normalized, err := store.NormalizeDeviceDescription(*in.Description)
		if err != nil {
			s.auditError(w, r, action, "error", http.StatusBadRequest, "device_description_invalid", attrs...)
			return
		}
		description = &normalized
	}
	d, err := s.devices.UpdateDeviceForActor(r.Context(), deviceRef(r), description, in.MCPVisible, actor)
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		notice := "device_updated"
		switch {
		case in.MCPVisible == nil:
			notice = "description_saved"
		case in.Description == nil:
			notice = "device_visibility_saved"
		}
		s.writeDeviceRow(w, r, d, notice)
	}
}

func (s *Server) rotateDevice(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.rotate"
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	actor := s.actor(r)
	key, err := s.issueDeviceSecret(id, actor.UserID, func() (string, error) {
		return s.devices.RotateTokenForActor(r.Context(), deviceRef(r), actor)
	})
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id}
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		writeJSON(w, http.StatusOK, deviceSecretIssued{id, key, "/devices/token/" + key, "token_rotated"})
	}
}

func (s *Server) issueDeviceSecret(id, owner string, issue func() (string, error)) (string, error) {
	return s.deviceSecrets.Issue(id, owner, s.now, func() (string, deviceSecret, error) {
		token, err := issue()
		return id, deviceSecret{deviceID: id, token: token}, err
	})
}

func (s *Server) revealDevice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	secret, ok := claimSecret(w, r, &s.deviceSecrets, s.now)
	if !ok {
		return
	}
	config, _ := json.MarshalIndent(map[string]any{
		"device_id": secret.deviceID, "hub_ws_url": s.cfg.AgentURL,
		"token_env": "REMOTE_MCP_AGENT_TOKEN", "workspace": "/home/CHANGE_ME/dev",
		"files": map[string]any{
			"allowed_roots": []string{}, "deny_names": []string{}, "deny_paths": []string{}, "readonly_paths": []string{},
		},
		"search":   map[string]any{"engine": "auto"},
		"terminal": map[string]any{"shell": "", "login_env": true, "env": map[string]string{}},
		"local_restrictions": map[string]any{
			"root_boundaries": []string{}, "deny_names": []string{}, "deny_paths": []string{},
			"readonly_paths": []string{}, "deny_tools": []string{}, "shells": []string{},
		},
	}, "", "  ")
	writeJSON(w, http.StatusOK, map[string]string{
		"deviceId": secret.deviceID, "token": secret.token,
		"environment": "REMOTE_MCP_AGENT_TOKEN=" + secret.token + "\n", "config": string(config),
	})
}

func (s *Server) enableDevice(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.enabled"
	enabled, ok := readField[bool](w, r, "enabled")
	if !ok {
		return
	}
	actor := s.actor(r)
	d, err := s.devices.SetEnabledForActor(r.Context(), deviceRef(r), enabled, actor)
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id, "enabled", enabled}
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		notice := "device_disabled"
		if enabled {
			notice = "device_enabled"
		}
		s.writeDeviceRow(w, r, d, notice)
	}
}

func (s *Server) writeDeviceRow(w http.ResponseWriter, r *http.Request, d store.Device, notice string) {
	summaries, err := s.db.ConfigSummariesOwned(r.Context(), d.OwnerUserID, d.ID)
	if err != nil {
		// The write has committed. Omit configuration actions until the next refresh.
		s.log.WarnContext(r.Context(), "device configuration summary unavailable")
	}
	live := s.devices.Live(d.ID)
	row := s.deviceRow(d, live, summaries)
	if manifests := declaredDeviceCapabilities(d, ownedDeviceLive(d, live)); len(manifests) > 0 {
		policies, err := s.db.ToolPoliciesOwned(r.Context(), d.OwnerUserID)
		if err != nil {
			s.log.WarnContext(r.Context(), "device capability policies unavailable", "device_id", d.ID)
		}
		row.Capabilities = buildDeviceCapabilityRows(manifests, indexDeviceToolModes(policies)[d.ID], err == nil)
	}
	writeJSON(w, http.StatusOK, struct {
		Device     deviceRow `json:"device"`
		NoticeCode string    `json:"noticeCode"`
	}{row, notice})
}

func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request, id string) {
	const action = "device.delete"
	actor := s.actor(r)
	err := s.devices.DeleteDeviceForActor(r.Context(), deviceRef(r), actor, func() {
		s.deviceSecrets.RevokeOwned(id, actor.UserID)
	})
	attrs := []any{"owner_user_id", actor.UserID, "device_id", id}
	if s.deviceMutationOK(w, r, action, err, attrs...) {
		writeJSON(w, http.StatusOK, ActionResult{OK: true, NoticeCode: "device_deleted"})
	}
}

type scopeDeviceRow struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Enabled     bool   `json:"enabled"`
	MCPVisible  bool   `json:"mcpVisible"`
}

func (s *Server) scopeDevices(ctx context.Context, owner string) ([]scopeDeviceRow, error) {
	summaries, err := s.db.OwnedDeviceSummaries(ctx, owner)
	if err != nil {
		return nil, err
	}
	return mapRows(summaries, func(d store.OwnedDeviceSummary) scopeDeviceRow {
		return scopeDeviceRow{
			ID: d.ID, Description: d.Description, Enabled: d.Enabled, MCPVisible: !d.MCPHidden,
		}
	}), nil
}

func scopeFieldRules(root reflect.Type, required ...string) strictjson.FieldRules {
	rules := maps.Clone(device.DeviceScopeFields)
	top := make(map[string]strictjson.FieldRule, len(required))
	for _, field := range required {
		top[field] = strictjson.Required
	}
	rules[root] = top
	return rules
}

type deviceScopeInput struct {
	DeviceScope           device.DeviceScope `json:"deviceScope"`
	ExpectedScopeRevision string             `json:"expectedScopeRevision"`
}

type scopeActionResult struct {
	OK            bool     `json:"ok"`
	NoticeCode    string   `json:"noticeCode"`
	ScopeRevision string   `json:"scopeRevision"`
	Warnings      []string `json:"warnings,omitempty"`
}

var deviceScopeUpdateRules = scopeFieldRules(reflect.TypeFor[deviceScopeInput](), "deviceScope", "expectedScopeRevision")

func readDeviceScope(w http.ResponseWriter, r *http.Request) (device.DeviceScope, string, bool) {
	var in deviceScopeInput
	if !readJSONWithOptions(w, r, &in, strictjson.Options{FieldRules: deviceScopeUpdateRules}) {
		return device.DeviceScope{}, "", false
	}
	if strings.TrimSpace(in.ExpectedScopeRevision) == "" || len(in.ExpectedScopeRevision) > 256 {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return device.DeviceScope{}, "", false
	}
	if err := in.DeviceScope.Validate(); err != nil {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return device.DeviceScope{}, "", false
	}
	return in.DeviceScope, in.ExpectedScopeRevision, true
}
