package hub

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type ConfigController struct {
	*deviceAccess
	onEvent func(owner, id, status string, revision int64)
}

// The device gate protects the report and delivery for this connection.
type configSession struct {
	exchange        Exchange[proto.ConfigAck]
	delivery        configDelivery
	capabilities    proto.AgentCapabilities
	reportedVersion int64
	reportedHash    string
}

func (s *configSession) init(report *proto.AgentConfigReport) {
	s.capabilities = report.Capabilities
	s.reportedVersion, s.reportedHash = report.State.ConfigVersion, report.State.ContentHash
}

// configDelivery binds an active exchange to what the Hub sent. The device
// gate protects updates to this value and to the durable delivery attempt.
type configDelivery struct {
	call    *ExchangeCall[proto.ConfigAck]
	hash    string
	version int64
}

var (
	ErrNoConfigReport   = errors.New("device has not reported its configuration")
	ErrConfigReadOnly   = errors.New("device configuration is read-only")
	ErrConfigNeedsAgent = errors.New("configuration needs a connected agent to resolve the current state")
	ErrAdoptUnavailable = errors.New("no reported configuration to adopt")
	ErrConfigEscalation = errors.New("configuration escalation must be confirmed")
)

// UnsupportedFieldsError lists fields in a configuration that the Agent did not declare.
type UnsupportedFieldsError struct{ Fields []string }

func (e *UnsupportedFieldsError) Error() string {
	return fmt.Sprintf("agent does not support %v", e.Fields)
}

// SecretsRequiredError lists hashed environment values that must be entered again.
type SecretsRequiredError struct{ Names []string }

func (e *SecretsRequiredError) Error() string { return fmt.Sprintf("values required for %v", e.Names) }

// ConfigSnapshot projects the durable configuration facts and current connection.
type ConfigSnapshot struct {
	ConfigAccess
	DeviceID          string
	Generation        string
	Online            bool
	Platform          string
	StateRevision     int64
	Status            string
	DesiredVersion    int64
	AppliedVersion    int64
	ReportedVersion   int64
	ReportedHash      string
	ManagedState      string
	Degraded          *proto.DegradedDetail
	StartupConfig     *config.ReportedConfig
	Fallbacks         []proto.FieldFallback
	Reported          *config.ReportedConfig
	LocalRestrictions *config.LocalRestrictions
	Capabilities      *proto.AgentCapabilities
	IsolatedPaths     []string
	ReportedAt        *time.Time
	Attempt           *ConfigAttempt
}

func (c *ConfigController) lockOwned(ctx context.Context, id, owner string) (store.Device, func(), error) {
	unlock, err := c.gates.Lock(ctx, id)
	if err != nil {
		return store.Device{}, nil, err
	}
	row, err := c.db.DeviceOwned(ctx, id, owner)
	if err != nil {
		unlock()
		return store.Device{}, nil, err
	}
	return row, unlock, nil
}

func EvaluateConfigSummary(summary store.ConfigSummary, pending bool) ConfigVerdict {
	st := summary.State
	return EvaluateConfig(ConfigFacts{
		Desired: st.DesiredVersion, Applied: st.AppliedVersion, DesiredBaseHash: st.DesiredBaseHash,
		Attempt: ConfigAttempt{Version: st.AttemptVersion, State: st.AttemptState},
		Report: proto.AgentConfigState{
			ManagedState: st.ManagedState, ConfigVersion: st.ReportedVersion, ContentHash: st.ReportedHash,
		},
		Hash: map[int64]string{st.ReportedVersion: summary.VersionHash}, InFlight: pending,
	})
}

func (c *ConfigController) verdict(ctx context.Context, st store.ConfigState, s *Session) (ConfigVerdict, error) {
	summary := store.ConfigSummary{State: st}
	if v := st.ReportedVersion; st.ManagedState == proto.ManagedOK && v > 0 &&
		(v == st.DesiredVersion || v == st.AppliedVersion) {
		hash, err := c.db.ConfigVersionHash(ctx, st.DeviceID, v)
		if err != nil && !errors.Is(err, store.ErrInvalid) {
			return ConfigVerdict{}, err
		}
		summary.VersionHash = hash
	}
	pending := s != nil && s.config.delivery.version == st.DesiredVersion && s.config.exchange.Pending()
	return EvaluateConfigSummary(summary, pending), nil
}

func (c *ConfigController) snapshotLocked(ctx context.Context, row store.Device, s *Session) (ConfigSnapshot, error) {
	st, err := c.db.ConfigState(ctx, row.ID)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	verdict, err := c.verdict(ctx, st, s)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	snap := ConfigSnapshot{
		ConfigAccess: ConfigAccessFor(row.Enabled, s != nil, st.ReportedConfig != nil && st.Capabilities != nil, st.ManagedState, verdict.Status),
		DeviceID:     row.ID, Generation: row.Generation, Online: s != nil, StateRevision: st.StateRevision, Status: verdict.Status,
		DesiredVersion: st.DesiredVersion, AppliedVersion: st.AppliedVersion, ReportedVersion: st.ReportedVersion,
		ReportedHash: st.ReportedHash, ManagedState: st.ManagedState, Degraded: st.Degraded, StartupConfig: st.StartupConfig,
		Fallbacks: st.Fallbacks, Reported: st.ReportedConfig, LocalRestrictions: st.LocalRestrictions,
		Capabilities: st.Capabilities, IsolatedPaths: st.IsolatedPaths, ReportedAt: st.ReportedAt,
	}
	if row.Agent != nil {
		snap.Platform = row.Agent.OS
	}
	if snap.CanRead {
		// Agent capabilities come from registration. After a shell change, a
		// startup-only shell must disappear from both the picker and the planner.
		caseFold := device.CaseFoldPlatform(snap.Platform) || device.IsWindowsHostPath(snap.Reported.Workspace)
		snap.Capabilities.Shells = slices.DeleteFunc(snap.Capabilities.Shells, func(shell device.Shell) bool {
			return shell.Source == proto.StartupShellSource && !config.ShellPathEqual(shell.Path, snap.Reported.Terminal.Shell, caseFold)
		})
	}
	if st.AttemptVersion > 0 {
		snap.Attempt = &ConfigAttempt{
			Version: st.AttemptVersion, State: st.AttemptState, At: st.AttemptAt, Error: st.AttemptError,
		}
	}
	return snap, nil
}

// ConfigSnapshotOwned reads the configuration state of an owned device.
func (c *ConfigController) ConfigSnapshotOwned(ctx context.Context, id, owner string) (ConfigSnapshot, error) {
	row, unlock, err := c.lockOwned(ctx, id, owner)
	if err != nil {
		return ConfigSnapshot{}, err
	}
	defer unlock()
	return c.snapshotLocked(ctx, row, c.registry.sessionFor(row))
}

// ConfigPlan is the Hub's judgment of a candidate configuration.
type ConfigPlan struct {
	Errors         config.ValidationError
	Unsupported    []string
	Missing        []string
	Escalations    []config.Escalation
	Changes        []config.Change
	MatchesDesired bool
	Candidate      config.ManagedConfig
	CandidateHash  string
}

func (p ConfigPlan) Err() error {
	if len(p.Unsupported) > 0 {
		return &UnsupportedFieldsError{Fields: p.Unsupported}
	}
	if len(p.Errors) > 0 {
		return p.Errors
	}
	return nil
}

// planConfig checks content against what the Agent reported and compares it to
// what the Agent runs now. rawFields, if known, lists fields present in stored content.
func planConfig(snap ConfigSnapshot, content config.ManagedConfig, rawFields []string, origins map[string]int64, reported store.ConfigVersion) (ConfigPlan, error) {
	if snap.Reported == nil || snap.Capabilities == nil {
		return ConfigPlan{}, ErrNoConfigReport
	}
	plan := ConfigPlan{Candidate: content.Normalize()}
	plan.CandidateHash = plan.Candidate.Hash()
	caps := *snap.Capabilities
	windows := device.IsWindowsHostPath(snap.Reported.Workspace)
	caseFold := windows || device.CaseFoldPlatform(snap.Platform)
	if err := config.ValidateManagedForPlatform(content, snap.Platform); err != nil && !errors.As(err, &plan.Errors) {
		return ConfigPlan{}, err
	}
	if len(plan.Errors) == 0 {
		if device.IsWindowsHostPath(content.Workspace) != windows {
			plan.Errors = append(plan.Errors, config.FieldError{Field: "workspace", Code: config.CodePlatform, Message: "path style does not match the device"})
		}
		if err := snap.LocalRestrictions.CheckManagedForPlatform(content, snap.Platform); err != nil {
			verr, ok := errors.AsType[config.ValidationError](err)
			if !ok {
				return ConfigPlan{}, err
			}
			plan.Errors = append(plan.Errors, verr...)
		}
		if shell := plan.Candidate.Terminal.Shell; shell != "" {
			i := slices.IndexFunc(caps.Shells, func(s device.Shell) bool { return config.ShellPathEqual(s.Path, shell, caseFold) })
			if i < 0 || !caps.Shells[i].Supported {
				plan.Errors = append(plan.Errors, config.FieldError{Field: "terminal.shell", Code: config.CodeShellMissing, Message: "shell is not a supported shell on this device"})
			}
		}
		for _, p := range snap.IsolatedPaths {
			isolated := device.CleanHostPath(p)
			roots := plan.Candidate.Files.AllowedRoots
			if len(roots) == 0 {
				roots = []string{plan.Candidate.Workspace}
			} else if device.PathWithinFold(isolated, plan.Candidate.Workspace, caseFold) {
				plan.Errors = append(plan.Errors, config.FieldError{Field: "workspace", Code: config.CodeIsolatedPath, Message: "workspace is inside an Agent control path: " + p})
			}
			for _, root := range roots {
				if device.PathWithinFold(root, isolated, caseFold) || device.PathWithinFold(isolated, root, caseFold) {
					plan.Errors = append(plan.Errors, config.FieldError{Field: "files.allowed_roots", Code: config.CodeIsolatedPath, Message: "Agent control path is reachable by file tools: " + p})
					break
				}
			}
		}
	}
	plan.Unsupported = unsupportedFields(content, caps)
	if caps.ConfigSchema == config.ManagedSchema && rawFields != nil {
		for _, f := range caps.ManagedFields {
			if !slices.Contains(rawFields, f.Name) {
				plan.Missing = append(plan.Missing, f.Name)
			}
		}
	}
	next := plan.Candidate.Report()
	current := reportForComparison(snap, next, origins, reported)
	plan.Escalations = config.EscalationsForPlatform(current, next, snap.Platform)
	plan.Changes = config.DiffForPlatform(current, next, snap.Platform)
	return plan, nil
}

// reportForComparison compares literal values only when the reported version
// and the candidate are known to carry the same write. A new write or a value
// copied from another origin must not disclose whether a literal matches.
func reportForComparison(snap ConfigSnapshot, next config.ReportedConfig, origins map[string]int64, reported store.ConfigVersion) config.ReportedConfig {
	if reported.Version != snap.ReportedVersion || reported.Hash == "" || reported.Hash != snap.ReportedHash {
		reported = store.ConfigVersion{}
	}
	return configWithKnownEnvOrigins(*snap.Reported, next, origins, reported)
}

// configWithKnownEnvOrigins prevents comparisons from disclosing equivalent
// literals across different writes, including when checking the desired state.
func configWithKnownEnvOrigins(current, next config.ReportedConfig, origins map[string]int64, version store.ConfigVersion) config.ReportedConfig {
	current.Terminal.Env = maps.Clone(current.Terminal.Env)
	for name, env := range next.Terminal.Env {
		if env.Hash == "" {
			continue
		}
		if version.Version > 0 && origins[name] > 0 && origins[name] == versionEnvOrigin(version, name) {
			continue
		}
		if prior, ok := current.Terminal.Env[name]; ok {
			prior.Hash = ""
			current.Terminal.Env[name] = prior
		}
	}
	return current
}

func versionEnvOrigin(v store.ConfigVersion, name string) int64 {
	if origin := v.EnvOrigins[name]; origin > 0 {
		return origin
	}
	return v.Version
}

func literalEnvOrigins(source store.ConfigVersion) map[string]int64 {
	origins := make(map[string]int64, len(source.Content.Terminal.Env))
	for name, value := range source.Content.Terminal.Env {
		if !config.PureEnvRef(value) {
			origins[name] = versionEnvOrigin(source, name)
		}
	}
	return origins
}

func (c *ConfigController) reportedConfigVersion(ctx context.Context, snap ConfigSnapshot) (store.ConfigVersion, error) {
	if snap.ReportedVersion == 0 {
		return store.ConfigVersion{}, nil
	}
	v, err := c.db.ConfigVersion(ctx, snap.DeviceID, snap.ReportedVersion)
	if errors.Is(err, store.ErrInvalid) {
		return store.ConfigVersion{}, nil
	}
	return v, err
}

// ConfigVersionChanges describes a stored version against the device report.
func ConfigVersionChanges(snap ConfigSnapshot, v store.ConfigVersion, next config.ReportedConfig, reported store.ConfigVersion) []config.Change {
	if snap.Reported == nil {
		return nil
	}
	return config.DiffForPlatform(reportForComparison(snap, next, literalEnvOrigins(v), reported), next, snap.Platform)
}

// PlanForVersion judges a stored version against what the Agent declares, for
// previews and for dropping fields the Agent lacks.
func PlanForVersion(snap ConfigSnapshot, content config.ManagedConfig, rawFields []string) (ConfigPlan, error) {
	return planConfig(snap, content, rawFields, nil, store.ConfigVersion{})
}

// ConfigResolver fills submitted configuration values from retained versions.
// The loader is scoped to the authorized device and is valid only during resolve.
type ConfigResolver func(loadVersion func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error)

func (c *ConfigController) resolve(ctx context.Context, id string, resolve ConfigResolver) (config.ManagedConfig, map[string]int64, error) {
	return resolve(func(v int64) (store.ConfigVersion, error) {
		return c.db.ConfigVersion(ctx, id, v)
	})
}

// PlanConfigAtVersion resolves and checks an edit under the device gate.
func (c *ConfigController) PlanConfigAtVersion(ctx context.Context, ref store.DeviceRef, owner string, expectedDesired, expectedRevision int64, resolve ConfigResolver) (ConfigPlan, error) {
	if resolve == nil {
		return ConfigPlan{}, store.ErrInvalid
	}
	return c.planAtVersion(ctx, ref, owner, expectedDesired, expectedRevision, func(_ ConfigSnapshot, loadVersion func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		return resolve(loadVersion)
	})
}

// PlanRollbackAtVersion checks a stored version for rollback under the device gate.
func (c *ConfigController) PlanRollbackAtVersion(ctx context.Context, ref store.DeviceRef, owner string, expectedDesired, expectedRevision, sourceVersion int64) (ConfigPlan, error) {
	if sourceVersion <= 0 {
		return ConfigPlan{}, store.ErrInvalid
	}
	return c.planAtVersion(ctx, ref, owner, expectedDesired, expectedRevision, func(_ ConfigSnapshot, loadVersion func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		v, err := loadVersion(sourceVersion)
		if err != nil {
			return config.ManagedConfig{}, nil, err
		}
		return v.Content, literalEnvOrigins(v), nil
	})
}

// PlanAdoptAtVersion checks adopting the latest host report under the device gate.
func (c *ConfigController) PlanAdoptAtVersion(ctx context.Context, ref store.DeviceRef, owner string, expectedDesired, expectedRevision int64, secrets map[string]string) (ConfigPlan, error) {
	return c.planAtVersion(ctx, ref, owner, expectedDesired, expectedRevision, func(snap ConfigSnapshot, _ func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error) {
		if snap.Reported == nil {
			return config.ManagedConfig{}, nil, ErrAdoptUnavailable
		}
		filled := maps.Clone(secrets)
		if filled == nil {
			filled = make(map[string]string)
		}
		for _, name := range snap.Reported.SecretEnvNames() {
			if _, ok := filled[name]; !ok {
				filled[name] = ""
			}
		}
		content, _ := snap.Reported.Managed(filled)
		return content, nil, nil
	})
}

func (c *ConfigController) planAtVersion(ctx context.Context, ref store.DeviceRef, owner string, expectedDesired, expectedRevision int64, resolve func(ConfigSnapshot, func(int64) (store.ConfigVersion, error)) (config.ManagedConfig, map[string]int64, error)) (ConfigPlan, error) {
	id := ref.ID
	if resolve == nil || expectedDesired < 0 || expectedRevision < 0 {
		return ConfigPlan{}, store.ErrInvalid
	}
	row, unlock, err := c.lockOwned(ctx, id, owner)
	if err != nil {
		return ConfigPlan{}, err
	}
	defer unlock()

	if ref.Generation == "" || row.Generation != ref.Generation {
		return ConfigPlan{}, store.ErrDeviceChanged
	}
	snap, err := c.snapshotLocked(ctx, row, c.registry.sessionFor(row))
	if err != nil {
		return ConfigPlan{}, err
	}
	if snap.DesiredVersion != expectedDesired || snap.StateRevision != expectedRevision {
		return ConfigPlan{}, store.ErrConfigStale
	}
	content, origins, resolveErr := resolve(snap, func(v int64) (store.ConfigVersion, error) {
		return c.db.ConfigVersion(ctx, id, v)
	})
	current, err := c.db.ConfigState(ctx, id)
	if err != nil {
		return ConfigPlan{}, err
	}
	if current.DesiredVersion != expectedDesired || current.StateRevision != expectedRevision {
		return ConfigPlan{}, store.ErrConfigStale
	}
	if resolveErr != nil {
		return ConfigPlan{}, resolveErr
	}
	reported, err := c.reportedConfigVersion(ctx, snap)
	if err != nil {
		return ConfigPlan{}, err
	}
	plan, err := planConfig(snap, content, nil, origins, reported)
	if err != nil || plan.Err() != nil || expectedDesired == 0 {
		return plan, err
	}

	desired := reported
	if desired.Version != expectedDesired {
		desired, err = c.db.ConfigVersion(ctx, id, expectedDesired)
		if err != nil {
			return ConfigPlan{}, err
		}
	}
	next := plan.Candidate.Report()
	plan.MatchesDesired = len(config.DiffForPlatform(configWithKnownEnvOrigins(desired.Content.Report(), next, origins, desired), next, snap.Platform)) == 0
	return plan, nil
}

// PublishRequest makes a new configuration from literal or resolved content.
type PublishRequest struct {
	DeviceID           string
	ExpectedGeneration string
	Actor              store.Actor
	ExpectedDesired    int64
	ExpectedRevision   int64
	Content            config.ManagedConfig
	EnvOrigins         map[string]int64
	Resolve            ConfigResolver
	ConfirmEscalation  bool
}

type RollbackRequest struct {
	DeviceID           string
	ExpectedGeneration string
	Actor              store.Actor
	ExpectedDesired    int64
	ExpectedRevision   int64
	SourceVersion      int64
	ConfirmEscalation  bool
}

// AdoptRequest makes a version from the latest report and the supplied secrets.
type AdoptRequest struct {
	DeviceID           string
	ExpectedGeneration string
	Actor              store.Actor
	ExpectedDesired    int64
	ExpectedRevision   int64
	Secrets            map[string]string
	ConfirmEscalation  bool
}

type PublishOutcome struct {
	Version       int64
	StateRevision int64
	Status        string
	Result        string
	Errors        []config.FieldError
	Message       string
	StaleSessions int
	Plan          ConfigPlan
}

type configPublication struct {
	PublishRequest
	source        string
	sourceVersion int64
	secrets       map[string]string
}

func (c *ConfigController) Publish(ctx context.Context, req PublishRequest) (PublishOutcome, error) {
	return c.publish(ctx, configPublication{PublishRequest: req, source: store.ConfigSourcePublished})
}

func (c *ConfigController) Rollback(ctx context.Context, req RollbackRequest) (PublishOutcome, error) {
	return c.publish(ctx, configPublication{
		PublishRequest: PublishRequest{DeviceID: req.DeviceID, ExpectedGeneration: req.ExpectedGeneration, Actor: req.Actor,
			ExpectedDesired: req.ExpectedDesired, ExpectedRevision: req.ExpectedRevision, ConfirmEscalation: req.ConfirmEscalation},
		source: store.ConfigSourceRollback, sourceVersion: req.SourceVersion,
	})
}

func (c *ConfigController) Adopt(ctx context.Context, req AdoptRequest) (PublishOutcome, error) {
	return c.publish(ctx, configPublication{
		PublishRequest: PublishRequest{DeviceID: req.DeviceID, ExpectedGeneration: req.ExpectedGeneration, Actor: req.Actor,
			ExpectedDesired: req.ExpectedDesired, ExpectedRevision: req.ExpectedRevision, ConfirmEscalation: req.ConfirmEscalation},
		source: store.ConfigSourceAdopted, secrets: req.Secrets,
	})
}

func (c *ConfigController) publicationContent(ctx context.Context, snap ConfigSnapshot, req configPublication) (config.ManagedConfig, map[string]int64, error) {
	switch req.source {
	case store.ConfigSourceRollback:
		v, err := c.db.ConfigVersion(ctx, req.DeviceID, req.sourceVersion)
		if err != nil {
			return config.ManagedConfig{}, nil, err
		}
		return v.Content, literalEnvOrigins(v), nil
	case store.ConfigSourceAdopted:
		if snap.Reported == nil {
			return config.ManagedConfig{}, nil, ErrAdoptUnavailable
		}
		content, missing := snap.Reported.Managed(req.secrets)
		if len(missing) > 0 {
			return config.ManagedConfig{}, nil, &SecretsRequiredError{Names: missing}
		}
		return content, nil, nil
	default:
		if req.Resolve != nil {
			return c.resolve(ctx, req.DeviceID, req.Resolve)
		}
		return req.Content, req.EnvOrigins, nil
	}
}

// publish keeps planning, the compare-and-swap, and initial enqueue within the
// same device gate. The acknowledgement can then acquire that gate independently.
func (c *ConfigController) publish(ctx context.Context, req configPublication) (PublishOutcome, error) {
	if req.ExpectedDesired < 0 || req.ExpectedRevision < 0 {
		return PublishOutcome{}, store.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, proto.ConfigApplyTimeout+5*time.Second)
	defer cancel()
	row, unlock, err := c.lockOwned(ctx, req.DeviceID, req.Actor.UserID)
	if err != nil {
		return PublishOutcome{}, err
	}
	s := c.registry.sessionFor(row)
	outcome, call, err := c.publishLocked(ctx, row, s, req)
	unlock()
	if err != nil {
		return outcome, err
	}
	c.notify(ctx, row.OwnerUserID, row.ID)
	c.reconciler.Enqueue(row.ID)
	if call == nil {
		return outcome, nil
	}

	ack, waitErr := call.Wait(ctx)
	if waitErr == nil {
		outcome.Result, outcome.Errors, outcome.Message = ack.Result, ack.Errors, ack.Message
		outcome.StaleSessions = ack.StaleSessions
	} else {
		outcome.Result = configDeliveryResult(waitErr)
	}
	outcome.Status = configAckStatus(outcome.Result)
	c.refreshOutcome(ctx, row, s, call, &outcome)
	return outcome, nil
}

func (c *ConfigController) publishLocked(ctx context.Context, row store.Device, s *Session, req configPublication) (PublishOutcome, *ExchangeCall[proto.ConfigAck], error) {
	if req.ExpectedGeneration == "" || row.Generation != req.ExpectedGeneration {
		return PublishOutcome{}, nil, store.ErrDeviceChanged
	}
	snap, err := c.snapshotLocked(ctx, row, s)
	if err != nil {
		return PublishOutcome{}, nil, err
	}
	if snap.DesiredVersion != req.ExpectedDesired || snap.StateRevision != req.ExpectedRevision {
		return PublishOutcome{}, nil, store.ErrConfigStale
	}
	if s != nil && s.config.exchange.Pending() {
		return PublishOutcome{}, nil, proto.ErrConfigBusy
	}
	if !snap.CanRead {
		return PublishOutcome{}, nil, ErrNoConfigReport
	}
	if snap.RequiresOnline && (s == nil || !s.route.CanDispatch()) {
		return PublishOutcome{}, nil, ErrConfigNeedsAgent
	}
	if !snap.CanEdit {
		return PublishOutcome{}, nil, ErrConfigReadOnly
	}
	content, origins, err := c.publicationContent(ctx, snap, req)
	if err != nil {
		return PublishOutcome{}, nil, err
	}
	reported, err := c.reportedConfigVersion(ctx, snap)
	if err != nil {
		return PublishOutcome{}, nil, err
	}
	plan, err := planConfig(snap, content, nil, origins, reported)
	if err != nil {
		return PublishOutcome{}, nil, err
	}
	if err := plan.Err(); err != nil {
		return PublishOutcome{Plan: plan}, nil, err
	}
	if len(plan.Escalations) > 0 && !req.ConfirmEscalation {
		return PublishOutcome{Plan: plan}, nil, ErrConfigEscalation
	}
	ref := store.DeviceRef{ID: req.DeviceID, Generation: req.ExpectedGeneration}
	version, err := c.db.PublishConfigVersion(ctx, ref, req.ExpectedDesired, req.ExpectedRevision, store.NewConfigVersion{
		Schema: config.ManagedSchema, Content: plan.Candidate, Source: req.source, SourceVersion: req.sourceVersion, EnvOrigins: origins,
	}, req.Actor)
	if err != nil {
		return PublishOutcome{Plan: plan}, nil, err
	}

	outcome := PublishOutcome{Version: version.Version, StateRevision: snap.StateRevision + 1, Status: ConfigStatusQueued, Plan: plan}
	if s == nil || !s.route.CanDispatch() {
		return outcome, nil, nil
	}
	call, err := c.deliverLocked(ctx, s, version, snap.ReportedHash)
	if err == nil {
		// MarkAttemptSent follows a successful enqueue and advances the revision.
		outcome.StateRevision++
		return outcome, call, nil
	}
	outcome.Result = configDeliveryResult(err)
	outcome.Status = configAckStatus(outcome.Result)
	c.retryDelivery(s, outcome.Result)
	if after, readErr := c.snapshotLocked(ctx, row, s); readErr == nil && after.DesiredVersion == outcome.Version {
		outcome.StateRevision = after.StateRevision
		outcome.Status = after.Status
	}
	return outcome, nil, nil
}

func configDeliveryResult(err error) string {
	switch {
	case errors.Is(err, ErrExchangeBusy):
		return proto.ConfigBusy
	case errors.Is(err, ErrExchangeUnconfirmed):
		return proto.ConfigUnconfirmed
	case errors.Is(err, ErrExchangeUnavailable):
		return proto.ConfigUnavailable
	default:
		return proto.ConfigErrorResult(err)
	}
}

func configAckStatus(result string) string {
	switch result {
	case proto.ConfigOK:
		return ConfigStatusApplied
	case proto.ConfigUnconfirmed:
		return ConfigStatusUnconfirmed
	case proto.ConfigConflict:
		return ConfigStatusConflict
	case proto.ConfigBusy, proto.ConfigUnavailable:
		return ConfigStatusQueued
	default:
		return ConfigStatusRejected
	}
}

// refreshOutcome retrieves the revision observed after this publication's
// delivery. Only the current, definitively unsent exchange may clear sent.
func (c *ConfigController) refreshOutcome(ctx context.Context, device store.Device, s *Session, call *ExchangeCall[proto.ConfigAck], out *PublishOutcome) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	row, unlock, err := c.lockOwned(ctx, device.ID, device.OwnerUserID)
	if err != nil {
		return
	}
	if row.Generation != device.Generation {
		unlock()
		return
	}
	current := c.registry.sessionFor(row)
	st, err := c.db.ConfigState(ctx, row.ID)
	if err != nil || st.DesiredVersion != out.Version {
		unlock()
		return
	}
	settled := false
	if current == s && s.config.delivery.call == call {
		settled, err = c.settleUnsent(ctx, s, st)
		if err == nil && settled {
			c.retryDelivery(s, proto.ConfigUnavailable)
			st.AttemptState = ""
			st.StateRevision++
		}
	}
	out.StateRevision = st.StateRevision
	if verdict, err := c.verdict(ctx, st, current); err == nil {
		out.Status = verdict.Status
	}
	unlock()
	if settled {
		c.notify(ctx, row.OwnerUserID, row.ID)
	}
}

// settleUnsent clears sent only after the exchange guarantees that its writer
// skipped the frame. Callers still hold the gate for the same active Session.
func (c *ConfigController) settleUnsent(ctx context.Context, s *Session, st store.ConfigState) (bool, error) {
	delivery := s.config.delivery
	if delivery.call == nil || !delivery.call.unsent() || st.DesiredVersion != delivery.version {
		return false, nil
	}
	if st.AttemptVersion != delivery.version || st.AttemptState != store.ConfigAttemptSent {
		return false, nil
	}
	if err := c.db.SettleConfigAttempt(ctx, s.Device.ID, delivery.version, nil); err != nil {
		return false, err
	}
	s.config.delivery = configDelivery{}
	return true, nil
}

// deliverLocked safely enqueues a publication for a verified Session. The
// exchange keeps an already written frame available for a late acknowledgement.
func (c *ConfigController) deliverLocked(ctx context.Context, s *Session, v store.ConfigVersion, baseHash string) (*ExchangeCall[proto.ConfigAck], error) {
	if s.config.reportedHash == "" {
		return nil, ErrExchangeUnavailable
	}
	var failure *store.ConfigFailure
	var rejection error
	if unsupported := unsupportedFields(v.Content, s.config.capabilities); len(unsupported) > 0 {
		rejection = proto.ErrConfigRejected
		failure = &store.ConfigFailure{Result: "unsupported_fields", Message: fmt.Sprint(unsupported)}
	} else if v.Version <= s.config.reportedVersion || baseHash != s.config.reportedHash {
		rejection = proto.ErrConfigConflict
		failure = &store.ConfigFailure{Result: proto.ConfigConflict}
	}
	if failure != nil {
		if err := c.db.SettleConfigAttempt(ctx, s.Device.ID, v.Version, failure); err != nil {
			return nil, err
		}
		return nil, rejection
	}

	publish := proto.ConfigPublish{
		ConfigVersion: v.Version, BaseVersion: s.config.reportedVersion, BaseHash: baseHash,
		ConfigSchema: v.Schema, ContentHash: v.Hash, Content: v.Content,
	}
	call, err := s.config.exchange.Begin(s.Ctx, s, proto.KindConfigSet, publish)
	if err != nil {
		return nil, err
	}
	s.config.delivery = configDelivery{call: call, version: v.Version, hash: v.Hash}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := c.db.MarkAttemptSent(writeCtx, s.Device.ID, v.Version); err != nil {
		c.log.WarnContext(writeCtx, "device configuration delivery attempt was not saved", "device_id", s.Device.ID, "error", SafeErrorSummary(err))
		s.CancelWithReason("event_error", nil)
		return nil, errors.Join(ErrExchangeUnconfirmed, err)
	}
	return call, nil
}

func (c *ConfigController) notify(ctx context.Context, owner, id string) {
	if c.onEvent == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	// A failed read emits an invalidation with an empty status and revision.
	snap, _ := c.ConfigSnapshotOwned(ctx, id, owner)
	c.onEvent(owner, id, snap.Status, snap.StateRevision)
}

func (c *ConfigController) retryDelivery(s *Session, result string) {
	if result == proto.ConfigBusy || result == proto.ConfigUnavailable {
		c.reconciler.retryConfig(s.Device.ID, s.Epoch, reconcileRetryReason(result))
	}
}

// onAckLocked commits observations before updating the routing snapshot or
// releasing the waiter. The server has fenced the session under the device gate.
func (c *ConfigController) onAckLocked(s *Session, id string, ack proto.ConfigAck) bool {
	delivery := s.config.delivery
	installed := ack.Result == proto.ConfigOK || ack.Result == proto.ConfigUnconfirmed
	if delivery.call == nil || delivery.call.id != id || device.IsWindowsHostPath(ack.State.Effective.Workspace) != (s.Device.Agent.OS == "windows") ||
		installed && (ack.State.ConfigVersion != delivery.version || ack.State.ContentHash != delivery.hash) {
		return false
	}
	ack = c.scrubAck(ack)
	ctx, cancel := context.WithTimeout(s.Ctx, 5*time.Second)
	defer cancel()
	if !s.config.exchange.Complete(id, ack, func() error {
		if err := c.db.RecordAck(ctx, s.Device.ID, s.Device.Owner, s.Device.TokenHash, delivery.version, ack); err != nil {
			c.log.WarnContext(ctx, "device configuration result was not saved", "device_id", s.Device.ID, "error", SafeErrorSummary(err))
			return err
		}
		s.config.reportedVersion, s.config.reportedHash = ack.State.ConfigVersion, ack.State.ContentHash
		if ack.AppliedPaths != nil {
			s.setPaths(*ack.AppliedPaths)
		}
		return nil
	}) {
		return false
	}

	s.config.delivery = configDelivery{}
	c.retryDelivery(s, ack.Result)
	c.log.InfoContext(ctx, "device configuration result", "event", "audit", "audit_type", "device.config.apply",
		"device_id", s.Device.ID, "owner_user_id", s.Device.Owner, "auth_type", "device_token",
		"config_version", delivery.version, "outcome", ack.Result, "stale_sessions", ack.StaleSessions)
	return true
}

func (c *ConfigController) scrubAck(ack proto.ConfigAck) proto.ConfigAck {
	redactor := c.redactor
	ack.Message = limits.TruncateValidUTF8(redactor.Scrub(ack.Message), 1024)
	ack.Errors = slices.Clone(ack.Errors)
	for i, e := range ack.Errors {
		ack.Errors[i].Field = limits.TruncateValidUTF8(redactor.Scrub(e.Field), proto.MaxConfigErrorFieldBytes)
		ack.Errors[i].Message = limits.TruncateValidUTF8(redactor.Scrub(e.Message), proto.MaxConfigErrorMessageBytes)
		if redactor.Scrub(e.Code) != e.Code {
			ack.Errors[i].Code = "redacted"
		}
	}
	return ack
}

// auditRegistration logs divergence only after the registration report commits.
func (c *ConfigController) auditRegistration(ctx context.Context, s *Session) {
	st, err := c.db.ConfigState(ctx, s.Device.ID)
	if err != nil {
		return
	}
	verdict, err := c.verdict(ctx, st, nil)
	if err == nil && verdict.Status == ConfigStatusDiverged {
		c.log.InfoContext(ctx, "device configuration diverged", "event", "audit", "audit_type", "device.config.diverged",
			"device_id", s.Device.ID, "owner_user_id", s.Device.Owner, "auth_type", "device_token", "outcome", verdict.Status,
			"managed_state", st.ManagedState, "reported_version", st.ReportedVersion, "desired_version", st.DesiredVersion)
	}
}

func (c *ConfigController) reconcileLocked(ctx context.Context, s *Session) (reconcileOutcome, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := c.db.ConfigState(ctx, s.Device.ID)
	if err != nil {
		return reconcileNoop, err
	}
	settled, err := c.settleUnsent(ctx, s, st)
	if err != nil {
		return reconcileNoop, err
	}
	if settled {
		return reconcileNoop, ErrExchangeUnavailable
	}
	verdict, err := c.verdict(ctx, st, s)
	if err != nil {
		return reconcileNoop, err
	}
	if !verdict.Deliver || !s.route.CanDispatch() {
		return reconcileNoop, nil
	}
	v, err := c.db.ConfigVersion(ctx, s.Device.ID, st.DesiredVersion)
	if err != nil {
		return reconcileNoop, err
	}
	if _, err := c.deliverLocked(ctx, s, v, st.ReportedHash); err != nil {
		if errors.Is(err, proto.ErrConfigRejected) || errors.Is(err, proto.ErrConfigConflict) {
			return reconcileSettled, nil
		}
		return reconcileNoop, err
	}
	return reconcileDelivered, nil
}

func unsupportedFields(content config.ManagedConfig, caps proto.AgentCapabilities) []string {
	fields := content.UsedFields()
	if caps.ConfigSchema == config.ManagedSchema {
		fields = slices.DeleteFunc(fields, caps.SupportsField)
	}
	if len(fields) == 0 {
		return nil
	}
	return fields
}
