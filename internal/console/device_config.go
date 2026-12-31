package console

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// maxConfigBody bounds a configuration request; canonical content is held to 64 KiB.
const maxConfigBody = 128 << 10

// ConfigService provides scoped configuration reads, previews, and publications.
type ConfigService interface {
	ConfigSnapshotOwned(context.Context, string, string) (tunnelhub.ConfigSnapshot, error)
	ConfigHistoryOwned(context.Context, string, string) (tunnelhub.ConfigHistory, error)
	ConfigVersionOwned(context.Context, string, string, int64) (store.ConfigVersion, error)
	ConfigVersionsByIDOwned(context.Context, string, string, []int64) ([]store.ConfigVersion, error)
	PlanConfigAtVersion(context.Context, store.DeviceRef, string, int64, int64, tunnelhub.ConfigResolver) (tunnelhub.ConfigPlan, error)
	PlanRollbackAtVersion(context.Context, store.DeviceRef, string, int64, int64, int64) (tunnelhub.ConfigPlan, error)
	PlanAdoptAtVersion(context.Context, store.DeviceRef, string, int64, int64, map[string]string) (tunnelhub.ConfigPlan, error)
	Publish(context.Context, tunnelhub.PublishRequest) (tunnelhub.PublishOutcome, error)
	Rollback(context.Context, tunnelhub.RollbackRequest) (tunnelhub.PublishOutcome, error)
	Adopt(context.Context, tunnelhub.AdoptRequest) (tunnelhub.PublishOutcome, error)
}

type configTarget struct {
	deviceID, owner string
	admin           bool
}

type adminConfigTargetKey struct{}

func (s *Server) configTarget(w http.ResponseWriter, r *http.Request) (configTarget, bool) {
	if target, ok := r.Context().Value(adminConfigTargetKey{}).(configTarget); ok {
		return target, true
	}
	id := r.PathValue("id")
	if !s.validRemoteDevice(w, r, id) {
		return configTarget{}, false
	}
	user := r.Context().Value(requestKey{}).(requestInfo).userID
	return configTarget{deviceID: id, owner: user}, true
}

func (s *Server) adminConfig(next http.HandlerFunc) http.HandlerFunc {
	return s.remoteDevice(func(w http.ResponseWriter, r *http.Request, id string) {
		d, err := s.db.DeviceWithActiveOwner(r.Context(), id)
		if deviceLookupOK(w, r, err) {
			target := configTarget{deviceID: id, owner: d.OwnerUserID, admin: true}
			next(w, r.WithContext(context.WithValue(r.Context(), adminConfigTargetKey{}, target)))
		}
	})
}

func (s *Server) auditConfigRead(r *http.Request, t configTarget, action string) {
	if t.admin {
		s.auditConfig(r, t, "admin_"+action, "ok")
	}
}

func (s *Server) auditConfig(r *http.Request, t configTarget, action, outcome string, attrs ...any) {
	s.audit(r, "device.config."+action, outcome, append([]any{
		"device_id", t.deviceID, "owner_user_id", t.owner,
	}, attrs...)...)
}

type editEnv struct {
	Value       *string `json:"value"`
	Keep        bool    `json:"keep"`
	FromVersion int64   `json:"fromVersion"`
}

type editTerminal struct {
	Shell    string             `json:"shell"`
	LoginEnv *bool              `json:"login_env"`
	Env      map[string]editEnv `json:"env"`
}

// editConfig is the configuration as the Console submits it. Environment
// values are write-only: an unchanged one is kept by reference, never echoed.
type editConfig struct {
	Workspace string              `json:"workspace"`
	Files     config.FilesConfig  `json:"files"`
	Search    config.SearchConfig `json:"search"`
	Terminal  editTerminal        `json:"terminal"`
}

type configBase struct {
	ExpectedVersion *int64 `json:"expectedVersion"`
	StateRevision   *int64 `json:"stateRevision"`
}

func (b configBase) valid() bool {
	return b.ExpectedVersion != nil && *b.ExpectedVersion >= 0 && b.StateRevision != nil && *b.StateRevision >= 0
}

type checkBody struct {
	configBase
	Config *editConfig `json:"config"`
}

type configCheckBody struct {
	configBase
	Config  *editConfig       `json:"config"`
	Version *int64            `json:"version"`
	Adopt   bool              `json:"adopt"`
	Secrets map[string]string `json:"secrets"`
}

type publishBody struct {
	checkBody
	ConfirmEscalation bool `json:"confirmEscalation"`
}

type rollbackBody struct {
	configVersionBody
	ConfirmEscalation bool `json:"confirmEscalation"`
}

type adoptBody struct {
	configBase
	Secrets           map[string]string `json:"secrets"`
	ConfirmEscalation bool              `json:"confirmEscalation"`
}

type configVersionBody struct {
	configBase
	Version int64 `json:"version"`
}

func (b checkBody) valid() bool         { return b.configBase.valid() && b.Config != nil }
func (b configVersionBody) valid() bool { return b.configBase.valid() && b.Version > 0 }
func (b configCheckBody) valid() bool {
	if !b.configBase.valid() {
		return false
	}
	modes := 0
	if b.Config != nil {
		modes++
	}
	if b.Version != nil {
		modes++
	}
	if b.Adopt {
		modes++
	}
	if modes != 1 {
		return false
	}
	if b.Version != nil && *b.Version <= 0 {
		return false
	}
	if !b.Adopt && b.Secrets != nil {
		return false
	}
	return true
}

func readConfigJSON(w http.ResponseWriter, r *http.Request, dst interface{ valid() bool }, rejectNullFields ...string) bool {
	opts := strictjson.Options{MaxBytes: maxConfigBody, RejectNullFields: rejectNullFields}
	if !readJSONWithOptions(w, r, dst, opts) {
		return false
	}
	if !dst.valid() {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return false
	}
	return true
}

var configProblems = problemRules{
	{store.ErrForbidden, http.StatusForbidden, codeForbidden},
	{store.ErrInvalid, http.StatusNotFound, codeNotFound},
	{store.ErrConfigStale, http.StatusConflict, codeConfigStale},
	{store.ErrDeviceChanged, http.StatusPreconditionFailed, codeDeviceChanged},
	{proto.ErrConfigBusy, http.StatusConflict, "config_busy"},
	{tunnelhub.ErrConfigReadOnly, http.StatusConflict, "config_read_only"},
	{tunnelhub.ErrConfigNeedsAgent, http.StatusConflict, "config_requires_online"},
	{store.ErrConfigEncryptionKeyRequired, http.StatusServiceUnavailable, "config_encryption_key_required"},
	{tunnelhub.ErrNoConfigReport, http.StatusConflict, "no_config_report"},
	{tunnelhub.ErrAdoptUnavailable, http.StatusConflict, "no_config_report"},
}

func (s *Server) writeConfigError(w http.ResponseWriter, r *http.Request, err error) string {
	if errors.Is(err, store.ErrReauthRequired) {
		s.writeReauthRequired(w, r)
		return codeReauthRequired
	}
	var p Problem
	if status, code := configProblems.resolve(err, 0, ""); status != 0 {
		p = Problem{Status: status, Code: code}
	} else if unsupported, ok := errors.AsType[*tunnelhub.UnsupportedFieldsError](err); ok {
		p = Problem{Status: http.StatusConflict, Code: "unsupported_fields", Fields: s.scrubConfigStrings(unsupported.Fields)}
	} else if secrets, ok := errors.AsType[*tunnelhub.SecretsRequiredError](err); ok {
		p = Problem{Status: http.StatusUnprocessableEntity, Code: "config_secrets_required", Names: s.scrubConfigStrings(secrets.Names)}
	} else if validation, ok := errors.AsType[config.ValidationError](err); ok {
		p = Problem{Status: http.StatusUnprocessableEntity, Code: "config_invalid", Errors: s.fieldProblems(validation)}
	} else {
		p = Problem{Status: http.StatusServiceUnavailable, Code: codeActionUnconfirmed}
	}
	writeProblem(w, r, p)
	return p.Code
}

func (s *Server) fieldProblems(fields []config.FieldError) []FieldProblem {
	return mapRows(s.scrubFields(fields), func(f config.FieldError) FieldProblem {
		return FieldProblem{Field: f.Field, Code: f.Code, Detail: f.Message}
	})
}

func (s *Server) scrubFields(fields []config.FieldError) []config.FieldError {
	return mapRows(fields, func(f config.FieldError) config.FieldError {
		f.Field = s.redactor.Scrub(f.Field)
		f.Code = s.redactor.Scrub(f.Code)
		f.Message = s.redactor.Scrub(f.Message)
		return f
	})
}

func (s *Server) scrubEscalations(escalations []config.Escalation) []config.Escalation {
	return mapRows(escalations, func(e config.Escalation) config.Escalation {
		e.Field = s.redactor.Scrub(e.Field)
		e.Detail = s.redactor.Scrub(e.Detail)
		return e
	})
}

// resolve fills retained values through the loader scoped by the Hub.
func (b checkBody) resolve(loadVersion func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
	edit := b.Config
	m := config.ManagedConfig{
		Workspace: edit.Workspace, Files: edit.Files, Search: edit.Search,
		Terminal: config.TerminalConfig{Shell: edit.Terminal.Shell, LoginEnv: edit.Terminal.LoginEnv, Env: map[string]string{}},
	}
	origins := make(map[string]int64)
	versions := make(map[int64]store.ConfigVersion)
	load := func(version int64) (store.ConfigVersion, error) {
		if cached, ok := versions[version]; ok {
			return cached, nil
		}
		stored, err := loadVersion(version)
		if err == nil {
			versions[version] = stored
		}
		return stored, err
	}
	var missing config.ValidationError
	for name, env := range edit.Terminal.Env {
		field := "terminal.env." + name
		var source int64
		switch {
		case env.Value != nil && !env.Keep && env.FromVersion == 0:
			m.Terminal.Env[name] = *env.Value
			continue
		case env.Value == nil && env.Keep && env.FromVersion == 0:
			source = *b.ExpectedVersion
		case env.Value == nil && !env.Keep && env.FromVersion > 0:
			source = env.FromVersion
		}
		if source > 0 {
			if cfg, err := load(source); err == nil {
				if value, ok := cfg.Content.Terminal.Env[name]; ok {
					m.Terminal.Env[name] = value
					if !config.PureEnvRef(value) {
						origins[name] = cfg.EnvOrigins[name]
					}
					continue
				}
			} else if !errors.Is(err, store.ErrInvalid) {
				return config.ManagedConfig{}, nil, err
			}
		}
		missing = append(missing, config.FieldError{Field: field, Code: config.CodeRequired, Message: "a value is required"})
	}
	if len(missing) > 0 {
		slices.SortFunc(missing, func(a, b config.FieldError) int { return strings.Compare(a.Field, b.Field) })
		return config.ManagedConfig{}, nil, missing
	}
	return m, origins, nil
}

// reportedConfigView removes the credential-derived hashes used by the Hub and
// Agent for internal comparisons while preserving references and set markers.
type reportedEnvView struct {
	Ref string `json:"ref,omitempty"`
	Set bool   `json:"set,omitempty"`
}

type reportedTerminalView struct {
	Shell    string                     `json:"shell"`
	LoginEnv bool                       `json:"login_env"`
	Env      map[string]reportedEnvView `json:"env"`
}

type reportedConfigView struct {
	Workspace string               `json:"workspace"`
	Files     config.FilesConfig   `json:"files"`
	Search    config.SearchConfig  `json:"search"`
	Terminal  reportedTerminalView `json:"terminal"`
}

func reportedConfigViewOf(report config.ReportedConfig) reportedConfigView {
	env := make(map[string]reportedEnvView, len(report.Terminal.Env))
	for name, value := range report.Terminal.Env {
		env[name] = reportedEnvView{Ref: value.Ref, Set: value.Ref == ""}
	}
	return reportedConfigView{
		Workspace: report.Workspace, Files: report.Files, Search: report.Search,
		Terminal: reportedTerminalView{Shell: report.Terminal.Shell, LoginEnv: report.Terminal.LoginEnv, Env: env},
	}
}

type envMetaView struct {
	UpdatedAt time.Time `json:"updatedAt"`
	Source    string    `json:"source"`
	Version   int64     `json:"version"`
	Uncertain bool      `json:"uncertain,omitempty"`
}

type versionInfo struct {
	Version       int64     `json:"version"`
	Source        string    `json:"source"`
	SourceVersion int64     `json:"sourceVersion,omitempty"`
	CreatedBy     string    `json:"createdBy"`
	CreatedByName string    `json:"createdByName,omitempty"`
	CreatedAt     time.Time `json:"createdAt"`
}

type versionRow struct {
	versionInfo
	Desired bool            `json:"desired"`
	Applied bool            `json:"applied"`
	Changes []config.Change `json:"changes"`
}

func versionInfoFor(v store.ConfigVersionSummary, u store.User) versionInfo {
	return versionInfo{
		Version: v.Version, Source: v.Source, SourceVersion: v.SourceVersion,
		CreatedBy: v.CreatedBy, CreatedByName: cmp.Or(u.DisplayName, u.Username), CreatedAt: v.CreatedAt,
	}
}

func (s *Server) versionRows(ctx context.Context, t configTarget, number int64) ([]versionRow, error) {
	history, err := s.configs.ConfigHistoryOwned(ctx, t.deviceID, t.owner)
	if err != nil {
		return nil, err
	}
	if number > 0 {
		i := slices.IndexFunc(history.Versions, func(v store.ConfigVersionSummary) bool { return v.Version == number })
		if i < 0 {
			return nil, store.ErrInvalid
		}
		history.Versions = history.Versions[i : i+1]
	}
	users, err := loadUsers(ctx, s.db, history.Versions, func(v store.ConfigVersionSummary) string { return v.CreatedBy })
	if err != nil {
		return nil, err
	}
	return mapRows(history.Versions, func(v store.ConfigVersionSummary) versionRow {
		return versionRow{
			versionInfo: versionInfoFor(v, users[v.CreatedBy]),
			Desired:     v.Version == history.Desired, Applied: v.Version == history.Applied,
			Changes: s.metadataChanges(v.ChangeSummary),
		}
	}), nil
}

// relatedVersions reads retained origins, the reported version, and only the
// consecutive history needed to date environment references.
func (s *Server) relatedVersions(ctx context.Context, t configTarget, snap tunnelhub.ConfigSnapshot, v store.ConfigVersion) (map[int64]store.ConfigVersion, error) {
	byVersion := map[int64]store.ConfigVersion{v.Version: v}
	load := func(ids []int64) error {
		if len(ids) == 0 {
			return nil
		}
		versions, err := s.configs.ConfigVersionsByIDOwned(ctx, t.deviceID, t.owner, ids)
		if err != nil {
			return err
		}
		for _, version := range versions {
			byVersion[version.Version] = version
		}
		return nil
	}
	var ids []int64
	if snap.Reported != nil && snap.ReportedVersion > 0 && snap.ReportedVersion != v.Version {
		ids = append(ids, snap.ReportedVersion)
	}
	refs := make(map[string]string)
	for name, value := range v.Content.Terminal.Env {
		if config.PureEnvRef(value) {
			refs[name] = value
		} else if origin := v.EnvOrigins[name]; origin > 0 && origin < v.Version {
			ids = append(ids, origin)
		}
	}
	if err := load(ids); err != nil {
		return nil, err
	}
trace:
	for previous := v.Version - 1; previous > 0 && len(refs) > 0; {
		first := max(int64(1), previous-7)
		var batch []int64
		for number := previous; number >= first; number-- {
			if _, ok := byVersion[number]; !ok {
				batch = append(batch, number)
			}
		}
		// A speculative row may be corrupt. In that case, read one row at a time.
		err := load(batch)
		if err != nil && !errors.Is(err, store.ErrConfigEncryption) {
			return nil, err
		}
		fallback := err != nil
		for number := previous; number >= first && len(refs) > 0; number-- {
			older, ok := byVersion[number]
			if !ok && fallback {
				var err error
				older, err = s.configs.ConfigVersionOwned(ctx, t.deviceID, t.owner, number)
				if errors.Is(err, store.ErrInvalid) {
					break trace
				}
				if err != nil {
					return nil, err
				}
				byVersion[number], ok = older, true
			}
			if !ok {
				break trace
			}
			for name, value := range refs {
				if before, ok := older.Content.Terminal.Env[name]; !ok || before != value {
					delete(refs, name)
				}
			}
		}
		previous = first - 1
	}
	return byVersion, nil
}

func (s *Server) scrubConfigValue(value any) any {
	switch v := value.(type) {
	case string:
		return s.redactor.Scrub(v)
	case config.SearchConfig:
		return s.scrubSearchConfig(v)
	case []config.Change:
		return s.scrubChanges(v)
	default:
		return value
	}
}

func (s *Server) scrubSearchConfig(search config.SearchConfig) config.SearchConfig {
	search = search.Clone()
	search.Engine = s.redactor.Scrub(search.Engine)
	for i := range search.IgnoreFiles {
		search.IgnoreFiles[i].Root = s.redactor.Scrub(search.IgnoreFiles[i].Root)
		search.IgnoreFiles[i].File = s.redactor.Scrub(search.IgnoreFiles[i].File)
	}
	for i := range search.IgnoreRules {
		search.IgnoreRules[i].Path = s.redactor.Scrub(search.IgnoreRules[i].Path)
		search.IgnoreRules[i].Mode = s.redactor.Scrub(search.IgnoreRules[i].Mode)
	}
	return search
}

func (s *Server) scrubConfigStrings(values []string) []string {
	values = slices.Clone(values)
	for i, value := range values {
		values[i] = s.redactor.Scrub(value)
	}
	return values
}

func (s *Server) metadataChanges(changes []config.Change) []config.Change {
	return mapRows(changes, func(change config.Change) config.Change {
		return config.Change{Field: s.redactor.Scrub(change.Field), Op: change.Op}
	})
}

func (s *Server) scrubChanges(changes []config.Change) []config.Change {
	return mapRows(changes, func(change config.Change) config.Change {
		change.Field = s.redactor.Scrub(change.Field)
		change.Before, change.After = s.scrubConfigValue(change.Before), s.scrubConfigValue(change.After)
		return change
	})
}

type versionMeta struct {
	versionInfo
	Config      reportedConfigView     `json:"config"`
	EnvMeta     map[string]envMetaView `json:"envMeta"`
	Unsupported []string               `json:"unsupportedFields"`
	Missing     []string               `json:"missingFields"`
}

type versionDetail struct {
	Version *versionMeta    `json:"version"`
	Changes []config.Change `json:"changes"`
}

// describeVersion renders a stored version without credentials, including when
// each environment entry was last changed.
func (s *Server) describeVersion(ctx context.Context, t configTarget, snap tunnelhub.ConfigSnapshot, number int64) (versionDetail, error) {
	v, err := s.configs.ConfigVersionOwned(ctx, t.deviceID, t.owner, number)
	if err != nil {
		return versionDetail{}, err
	}
	versions, err := s.relatedVersions(ctx, t, snap, v)
	if err != nil {
		return versionDetail{}, err
	}
	users, err := s.db.UsersByIDs(ctx, []string{v.CreatedBy})
	if err != nil {
		return versionDetail{}, err
	}
	reported := v.Content.Report()
	meta := versionMeta{
		versionInfo: versionInfoFor(v.ConfigVersionSummary, users[v.CreatedBy]),
		Config:      reportedConfigViewOf(reported),
		EnvMeta:     envOrigins(v.Content.Terminal.Env, versions, v), Unsupported: []string{}, Missing: []string{},
	}
	if snap.Capabilities != nil {
		if plan, err := tunnelhub.PlanForVersion(snap, v.Content, nil); err == nil {
			meta.Unsupported, meta.Missing = nonNil(plan.Unsupported), nonNil(plan.Missing)
		}
	}
	changes := tunnelhub.ConfigVersionChanges(snap, v, reported, versions[snap.ReportedVersion])
	return versionDetail{Version: &meta, Changes: s.scrubChanges(changes)}, nil
}

func envOrigins(env map[string]string, versions map[int64]store.ConfigVersion, v store.ConfigVersion) map[string]envMetaView {
	result := make(map[string]envMetaView, len(env))
	for name, value := range env {
		source, uncertain := v, false
		if config.PureEnvRef(value) {
			for previous := v.Version - 1; previous > 0; previous-- {
				older, ok := versions[previous]
				if !ok || older.Content.Terminal.Env[name] != value {
					uncertain = !ok
					break
				}
				source = older
			}
		} else if origin := v.EnvOrigins[name]; origin != v.Version {
			if older, ok := versions[origin]; ok && origin < v.Version {
				source = older
			} else {
				uncertain = true
			}
		}
		result[name] = envMetaView{UpdatedAt: source.CreatedAt, Source: source.Source, Version: source.Version, Uncertain: uncertain}
	}
	return result
}

type overviewBody struct {
	DeviceID             string                    `json:"deviceId"`
	OwnerUserID          string                    `json:"ownerUserId,omitempty"`
	OwnerDisplayName     string                    `json:"ownerDisplayName,omitempty"`
	Generation           string                    `json:"generation"`
	Online               bool                      `json:"online"`
	Platform             string                    `json:"platform,omitempty"`
	Status               string                    `json:"status"`
	StateRevision        int64                     `json:"stateRevision"`
	DesiredVersion       int64                     `json:"desiredVersion"`
	AppliedVersion       int64                     `json:"appliedVersion"`
	ReportedVersion      int64                     `json:"reportedVersion"`
	ManagedState         string                    `json:"managedState"`
	Degraded             *proto.DegradedDetail     `json:"degraded,omitempty"`
	StartupConfig        *reportedConfigView       `json:"startupConfig"`
	StartupDiff          []config.Change           `json:"startupDiff"`
	Fallbacks            []proto.FieldFallback     `json:"fallbacks"`
	ReportedAt           *time.Time                `json:"reportedAt,omitempty"`
	Attempt              *configAttemptView        `json:"attempt,omitempty"`
	IsolatedPaths        []string                  `json:"isolatedPaths"`
	Reported             *reportedConfigView       `json:"reported"`
	Desired              *versionMeta              `json:"desired"`
	Pending              []config.Change           `json:"pendingChanges"`
	LocalRestrictions    *config.LocalRestrictions `json:"localRestrictions"`
	LocalRestrictionsSet bool                      `json:"localRestrictionsSet"`
	Capabilities         *capabilitiesBody         `json:"capabilities"`
	tunnelhub.ConfigAccess
}

type configAttemptView struct {
	Version int64              `json:"version"`
	State   string             `json:"state"`
	At      *time.Time         `json:"at,omitempty"`
	Error   *configFailureView `json:"error,omitempty"`
}

type configFailureView struct {
	Result  string              `json:"result"`
	Errors  []config.FieldError `json:"errors,omitempty"`
	Message string              `json:"message,omitempty"`
}

type capabilitiesBody struct {
	ConfigSchema  int                   `json:"configSchema"`
	ManagedFields []config.ManagedField `json:"managedFields"`
	Shells        []capabilityShell     `json:"shells"`
}

type capabilityShell struct {
	device.Shell
	Allowed bool `json:"allowed"`
}

func shellCapabilities(snap tunnelhub.ConfigSnapshot) []capabilityShell {
	caseFold := device.CaseFoldPlatform(snap.Platform)
	if snap.Reported != nil && device.IsWindowsHostPath(snap.Reported.Workspace) {
		caseFold = true
	}
	shells := make([]capabilityShell, len(snap.Capabilities.Shells))
	for i, shell := range snap.Capabilities.Shells {
		shells[i] = capabilityShell{Shell: shell, Allowed: snap.LocalRestrictions.ShellAllowedForPlatform(shell.Path, caseFold)}
	}
	return shells
}

func (s *Server) configDiagnostics(body *overviewBody, snap tunnelhub.ConfigSnapshot, admin bool) {
	scrubErrors := func(fields []config.FieldError) []config.FieldError {
		clean := s.scrubFields(fields)
		if admin {
			for i := range clean {
				clean[i].Message = ""
			}
		}
		return clean
	}
	if d := snap.Degraded; d != nil {
		body.Degraded = &proto.DegradedDetail{Code: s.redactor.Scrub(d.Code), Errors: scrubErrors(d.Errors)}
		if !admin {
			body.Degraded.Message = s.redactor.Scrub(d.Message)
		}
	}
	for _, f := range snap.Fallbacks {
		row := proto.FieldFallback{Field: s.redactor.Scrub(f.Field), Reason: s.redactor.Scrub(f.Reason)}
		if !admin {
			row.Configured = s.redactor.Scrub(f.Configured)
			row.Effective = s.redactor.Scrub(f.Effective)
		}
		body.Fallbacks = append(body.Fallbacks, row)
	}
	if a := snap.Attempt; a != nil {
		body.Attempt = &configAttemptView{Version: a.Version, State: a.State, At: a.At}
		if f := a.Error; f != nil {
			body.Attempt.Error = &configFailureView{Result: s.redactor.Scrub(f.Result), Errors: scrubErrors(f.Errors)}
			if !admin {
				body.Attempt.Error.Message = s.redactor.Scrub(f.Message)
			}
		}
	}
	if snap.StartupConfig != nil && snap.Reported != nil {
		changes := config.DiffForPlatform(*snap.Reported, *snap.StartupConfig, snap.Platform)
		if admin {
			body.StartupDiff = s.metadataChanges(changes)
		} else {
			body.StartupDiff = s.scrubChanges(changes)
		}
	}
	if !admin {
		body.IsolatedPaths = uniqueStrings(s.scrubConfigStrings(snap.IsolatedPaths))
	}
}

func (s *Server) deviceConfigOverview(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	snap, err := s.configs.ConfigSnapshotOwned(ctx, t.deviceID, t.owner)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	body := overviewBody{
		DeviceID: snap.DeviceID, Generation: snap.Generation, Online: snap.Online, Platform: snap.Platform, Status: snap.Status, StateRevision: snap.StateRevision,
		DesiredVersion: snap.DesiredVersion, AppliedVersion: snap.AppliedVersion, ReportedVersion: snap.ReportedVersion,
		ManagedState: snap.ManagedState, ReportedAt: snap.ReportedAt, LocalRestrictionsSet: snap.LocalRestrictions != nil,
		Fallbacks: []proto.FieldFallback{}, IsolatedPaths: []string{}, StartupDiff: []config.Change{}, Pending: []config.Change{},
	}
	s.configDiagnostics(&body, snap, t.admin)
	if t.admin {
		users, err := s.db.UsersByIDs(ctx, []string{t.owner})
		if err != nil {
			s.writeConfigError(w, r, err)
			return
		}
		body.OwnerUserID = t.owner
		body.OwnerDisplayName = users[t.owner].DisplayName
		s.auditConfigRead(r, t, "overview")
		writeJSON(w, http.StatusOK, body)
		return
	}
	body.ConfigAccess = snap.ConfigAccess
	body.LocalRestrictions = snap.LocalRestrictions
	if snap.Reported != nil {
		reported := reportedConfigViewOf(*snap.Reported)
		body.Reported = &reported
	}
	if snap.StartupConfig != nil {
		startup := reportedConfigViewOf(*snap.StartupConfig)
		body.StartupConfig = &startup
	}
	if c := snap.Capabilities; c != nil {
		body.Capabilities = &capabilitiesBody{ConfigSchema: c.ConfigSchema, ManagedFields: c.ManagedFields, Shells: shellCapabilities(snap)}
	}
	if snap.DesiredVersion > 0 {
		detail, err := s.describeVersion(ctx, t, snap, snap.DesiredVersion)
		if err != nil {
			s.writeConfigError(w, r, err)
			return
		}
		body.Desired, body.Pending = detail.Version, detail.Changes
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) deviceConfigVersions(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	if !ok {
		return
	}
	rows, err := s.versionRows(r.Context(), t, 0)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	s.auditConfigRead(r, t, "versions")
	writeJSON(w, http.StatusOK, map[string][]versionRow{"versions": rows})
}

func (s *Server) deviceConfigVersion(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	if !ok {
		return
	}
	number, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
	if err != nil || number <= 0 {
		writeError(w, r, http.StatusNotFound, codeNotFound)
		return
	}
	ctx := r.Context()
	if t.admin {
		rows, err := s.versionRows(ctx, t, number)
		if err != nil {
			s.writeConfigError(w, r, err)
			return
		}
		s.auditConfigRead(r, t, "version")
		writeJSON(w, http.StatusOK, struct {
			Version versionRow      `json:"version"`
			Changes []config.Change `json:"changes"`
		}{Version: rows[0], Changes: rows[0].Changes})
		return
	}
	snap, err := s.configs.ConfigSnapshotOwned(ctx, t.deviceID, t.owner)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	detail, err := s.describeVersion(ctx, t, snap, number)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

type planBody struct {
	Valid          bool                `json:"valid"`
	Fields         []config.FieldError `json:"fields"`
	Unsupported    []string            `json:"unsupportedFields"`
	Missing        []string            `json:"missingFields"`
	Escalations    []config.Escalation `json:"escalations"`
	Changes        []config.Change     `json:"changes"`
	MatchesDesired bool                `json:"matchesDesired"`
}

func (s *Server) deviceConfigCheck(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	var body configCheckBody
	if !ok || !readConfigJSON(w, r, &body) {
		return
	}
	var (
		plan tunnelhub.ConfigPlan
		err  error
		ref  = deviceRef(r)
	)
	switch {
	case body.Config != nil:
		draft := checkBody{configBase: body.configBase, Config: body.Config}
		plan, err = s.configs.PlanConfigAtVersion(r.Context(), ref, t.owner, *body.ExpectedVersion, *body.StateRevision, draft.resolve)
	case body.Version != nil:
		plan, err = s.configs.PlanRollbackAtVersion(r.Context(), ref, t.owner, *body.ExpectedVersion, *body.StateRevision, *body.Version)
	default:
		plan, err = s.configs.PlanAdoptAtVersion(r.Context(), ref, t.owner, *body.ExpectedVersion, *body.StateRevision, body.Secrets)
	}
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, planBody{
		Valid: plan.Err() == nil, Fields: s.scrubFields(plan.Errors), Unsupported: nonNil(plan.Unsupported), Missing: nonNil(plan.Missing),
		Escalations: s.scrubEscalations(plan.Escalations), Changes: s.scrubChanges(plan.Changes), MatchesDesired: plan.MatchesDesired,
	})
}

type outcomeBody struct {
	Version       int64               `json:"version"`
	StateRevision int64               `json:"stateRevision"`
	Status        string              `json:"status"`
	Result        string              `json:"result,omitempty"`
	Errors        []config.FieldError `json:"errors,omitempty"`
	Message       string              `json:"message,omitempty"`
	StaleSessions int                 `json:"staleSessions,omitempty"`
	Changes       []config.Change     `json:"changes"`
	Escalations   []config.Escalation `json:"escalations"`
}

func (s *Server) writeConfigOutcome(w http.ResponseWriter, r *http.Request, t configTarget, action string, base, source int64, outcome tunnelhub.PublishOutcome, err error) {
	escalations := s.scrubEscalations(outcome.Plan.Escalations)
	if err != nil {
		var code string
		if errors.Is(err, tunnelhub.ErrConfigEscalation) {
			code = "escalation_required"
			writeProblem(w, r, Problem{Status: http.StatusConflict, Code: code, Escalations: escalations})
		} else {
			code = s.writeConfigError(w, r, err)
		}
		s.auditConfig(r, t, action, "error", "base_version", base, "error_code", code)
		return
	}
	actor := s.actor(r)
	s.auditConfig(r, t, action, "ok", "base_version", base, "config_version", outcome.Version,
		"source_version", source, "config_status", outcome.Status, "result", outcome.Result,
		"escalated", len(escalations) > 0, "reauthenticated", actor.SessionHash != "",
		"proxy_identity_confirmed", actor.ProxyReauthConfirmed, "diff", s.metadataChanges(outcome.Plan.Changes))
	writeJSON(w, http.StatusOK, outcomeBody{
		Version: outcome.Version, StateRevision: outcome.StateRevision, Status: outcome.Status, Result: outcome.Result,
		Errors: s.scrubFields(outcome.Errors), Message: s.redactor.Scrub(outcome.Message), StaleSessions: outcome.StaleSessions,
		Changes: s.scrubChanges(outcome.Plan.Changes), Escalations: escalations,
	})
}

func (s *Server) deviceConfigPublish(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	var body publishBody
	if !ok || !readConfigJSON(w, r, &body, "confirmEscalation") {
		return
	}
	outcome, err := s.configs.Publish(r.Context(), tunnelhub.PublishRequest{
		ExpectedGeneration: expectedGeneration(r),
		DeviceID:           t.deviceID, Actor: s.actor(r), ExpectedDesired: *body.ExpectedVersion, ExpectedRevision: *body.StateRevision,
		ConfirmEscalation: body.ConfirmEscalation,
		Resolve:           body.resolve,
	})
	s.writeConfigOutcome(w, r, t, "publish", *body.ExpectedVersion, 0, outcome, err)
}

func (s *Server) deviceConfigRollback(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	var body rollbackBody
	if !ok || !readConfigJSON(w, r, &body, "confirmEscalation") {
		return
	}
	outcome, err := s.configs.Rollback(r.Context(), tunnelhub.RollbackRequest{
		ExpectedGeneration: expectedGeneration(r),
		DeviceID:           t.deviceID, Actor: s.actor(r), ExpectedDesired: *body.ExpectedVersion, ExpectedRevision: *body.StateRevision,
		SourceVersion: body.Version, ConfirmEscalation: body.ConfirmEscalation,
	})
	s.writeConfigOutcome(w, r, t, "rollback", *body.ExpectedVersion, body.Version, outcome, err)
}

func (s *Server) deviceConfigAdopt(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	var body adoptBody
	if !ok || !readConfigJSON(w, r, &body, "secrets", "confirmEscalation") {
		return
	}
	outcome, err := s.configs.Adopt(r.Context(), tunnelhub.AdoptRequest{
		ExpectedGeneration: expectedGeneration(r),
		DeviceID:           t.deviceID, Actor: s.actor(r), ExpectedDesired: *body.ExpectedVersion, ExpectedRevision: *body.StateRevision,
		Secrets: body.Secrets, ConfirmEscalation: body.ConfirmEscalation,
	})
	s.writeConfigOutcome(w, r, t, "adopt", *body.ExpectedVersion, 0, outcome, err)
}

// deviceConfigStrip drafts a stored version without the fields the Agent does
// not declare. Credentials stay on the Hub: the draft refers to them by version.
func (s *Server) deviceConfigStrip(w http.ResponseWriter, r *http.Request) {
	t, ok := s.configTarget(w, r)
	var body configVersionBody
	if !ok || !readConfigJSON(w, r, &body, "version") {
		return
	}
	ctx := r.Context()
	snap, err := s.configs.ConfigSnapshotOwned(ctx, t.deviceID, t.owner)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	if snap.Generation == "" || snap.Generation != expectedGeneration(r) {
		s.writeConfigError(w, r, store.ErrDeviceChanged)
		return
	}
	if snap.DesiredVersion != *body.ExpectedVersion || snap.StateRevision != *body.StateRevision {
		s.writeConfigError(w, r, store.ErrConfigStale)
		return
	}
	stored, err := s.configs.ConfigVersionOwned(ctx, t.deviceID, t.owner, body.Version)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	if snap.Capabilities == nil {
		writeError(w, r, http.StatusConflict, "no_config_report")
		return
	}
	plan, err := tunnelhub.PlanForVersion(snap, stored.Content, nil)
	if err != nil {
		s.writeConfigError(w, r, err)
		return
	}
	stripped := stored.Content.WithoutFields(plan.Unsupported)
	draft := editConfig{Workspace: stripped.Workspace, Files: stripped.Files, Search: stripped.Search,
		Terminal: editTerminal{Shell: stripped.Terminal.Shell, LoginEnv: stripped.Terminal.LoginEnv, Env: map[string]editEnv{}}}
	meta := map[string]envMetaView{}
	if len(stripped.Terminal.Env) > 0 {
		versions, err := s.relatedVersions(ctx, t, tunnelhub.ConfigSnapshot{}, stored)
		if err != nil {
			s.writeConfigError(w, r, err)
			return
		}
		meta = envOrigins(stripped.Terminal.Env, versions, stored)
	}
	for name, value := range stripped.Terminal.Env {
		if config.PureEnvRef(value) {
			ref := value
			draft.Terminal.Env[name] = editEnv{Value: &ref}
		} else {
			draft.Terminal.Env[name] = editEnv{FromVersion: body.Version}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Config  editConfig             `json:"config"`
		Removed []string               `json:"removed"`
		EnvMeta map[string]envMetaView `json:"envMeta"`
	}{Config: draft, Removed: nonNil(plan.Unsupported), EnvMeta: meta})
}
