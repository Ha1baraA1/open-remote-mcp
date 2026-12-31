package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

const (
	ConfigAttemptSent     = "sent"
	ConfigAttemptRejected = "rejected"
	ConfigAttemptConflict = "conflict"
)

type ConfigFailure struct {
	Result  string              `json:"result"`
	Errors  []config.FieldError `json:"errors,omitempty"`
	Message string              `json:"message,omitempty"`
}

type ConfigState struct {
	DeviceID          string
	DesiredVersion    int64
	DesiredBaseHash   string
	AppliedVersion    int64
	ReportedVersion   int64
	ReportedHash      string
	ReportedConfig    *config.ReportedConfig
	StartupConfig     *config.ReportedConfig
	ManagedState      string
	Degraded          *proto.DegradedDetail
	Fallbacks         []proto.FieldFallback
	Capabilities      *proto.AgentCapabilities
	LocalRestrictions *config.LocalRestrictions
	ReportedAt        *time.Time
	IsolatedPaths     []string
	AttemptVersion    int64
	AttemptState      string
	AttemptError      *ConfigFailure
	AttemptAt         *time.Time
	StateRevision     int64
}

const configStateColumns = `desired_version, desired_base_hash, applied_version, reported_version, reported_hash, reported_config, startup_config,
	managed_state, degraded_json, fallbacks_json, capabilities_json, local_restrictions_json, reported_at,
	isolated_paths_json, attempt_version, attempt_state, attempt_error_json, attempt_at, state_revision`

func (s *Store) ConfigState(ctx context.Context, id string) (ConfigState, error) {
	st := ConfigState{DeviceID: id}
	if !ValidDeviceID(id) {
		return ConfigState{}, ErrInvalid
	}
	var reported, startup, degraded, capabilities, restrictions sql.NullString
	var reportedAt, attemptAt sql.NullInt64
	var fallbacks, isolatedPaths, attemptError string
	err := s.view(ctx, func(tx readTx) error {
		return tx.QueryRowContext(ctx, `SELECT `+configStateColumns+` FROM device_config_state WHERE device_id = $1`, id).
			Scan(&st.DesiredVersion, &st.DesiredBaseHash, &st.AppliedVersion, &st.ReportedVersion, &st.ReportedHash, &reported, &startup,
				&st.ManagedState, &degraded, &fallbacks, &capabilities, &restrictions, &reportedAt,
				&isolatedPaths, &st.AttemptVersion, &st.AttemptState, &attemptError, &attemptAt, &st.StateRevision)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return ConfigState{}, err
	}
	ring, identity := s.secretRing.Load(), configStateIdentity(id)
	if err := st.openHashes(ring); err != nil {
		return ConfigState{}, err
	}
	if st.ReportedConfig, err = openReportedConfig(ring, identity, "reported_config", reported); err != nil {
		return ConfigState{}, err
	}
	if st.StartupConfig, err = openReportedConfig(ring, identity, "startup_config", startup); err != nil {
		return ConfigState{}, err
	}
	for _, item := range []struct {
		raw string
		dst any
	}{
		{degraded.String, &st.Degraded}, {fallbacks, &st.Fallbacks}, {capabilities.String, &st.Capabilities},
		{restrictions.String, &st.LocalRestrictions}, {isolatedPaths, &st.IsolatedPaths}, {attemptError, &st.AttemptError},
	} {
		if item.raw != "" {
			if err := json.Unmarshal([]byte(item.raw), item.dst); err != nil {
				return ConfigState{}, err
			}
		}
	}
	st.ReportedAt, st.AttemptAt = optionalTime(reportedAt), optionalTime(attemptAt)
	return st, nil
}

func (st *ConfigState) openHashes(ring *secretbox.Keyring) error {
	identity := configStateIdentity(st.DeviceID)
	var err error
	if st.DesiredBaseHash, err = openConfigHash(ring, identity, "desired_base_hash", st.DesiredBaseHash); err != nil {
		return err
	}
	st.ReportedHash, err = openConfigHash(ring, identity, "reported_hash", st.ReportedHash)
	return err
}

type ConfigSummary struct {
	State       ConfigState
	VersionHash string
	HasReport   bool
}

// ConfigSummariesOwned reads the facts for the Console without loading
// configuration payloads or making separate requests for every device.
func (s *Store) ConfigSummariesOwned(ctx context.Context, owner, id string) (map[DeviceRef]ConfigSummary, error) {
	out := make(map[DeviceRef]ConfigSummary)
	err := s.view(ctx, func(tx readTx) error {
		rows, err := tx.QueryContext(ctx, `SELECT d.id, d.generation,
			s.desired_version, s.desired_base_hash, s.applied_version, s.reported_version, s.reported_hash,
			s.managed_state, s.attempt_version, s.attempt_state, COALESCE(v.content_hash, ''),
			s.reported_config IS NOT NULL AND s.capabilities_json IS NOT NULL
			FROM devices d JOIN device_config_state s ON s.device_id = d.id
			LEFT JOIN device_config_versions v ON v.device_id = s.device_id AND v.config_version = s.reported_version
			WHERE d.owner_user_id = $1 AND (d.id = $2 OR $2 = '')`, owner, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		ring := s.secretRing.Load()
		for rows.Next() {
			var ref DeviceRef
			var summary ConfigSummary
			st := &summary.State
			if err := rows.Scan(&ref.ID, &ref.Generation, &st.DesiredVersion, &st.DesiredBaseHash,
				&st.AppliedVersion, &st.ReportedVersion, &st.ReportedHash, &st.ManagedState,
				&st.AttemptVersion, &st.AttemptState, &summary.VersionHash, &summary.HasReport); err != nil {
				return err
			}
			st.DeviceID = ref.ID
			if err := st.openHashes(ring); err != nil {
				return err
			}
			summary.VersionHash, err = openConfigHash(ring, configVersionIdentity(ref.ID, st.ReportedVersion), "content_hash", summary.VersionHash)
			if err != nil {
				return err
			}
			out[ref] = summary
		}
		return rows.Err()
	})
	return out, err
}

func openReportedConfig(ring *secretbox.Keyring, identity, field string, value sql.NullString) (*config.ReportedConfig, error) {
	if !value.Valid {
		return nil, nil
	}
	raw, err := openConfigJSON(ring, identity, field, []byte(value.String))
	if err != nil {
		return nil, err
	}
	var result config.ReportedConfig
	if err := json.Unmarshal(raw, &result); err != nil || !result.Valid() {
		return nil, ErrConfigEncryption
	}
	return &result, nil
}

func ensureConfigState(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO device_config_state (device_id) VALUES ($1) ON CONFLICT (device_id) DO NOTHING`, id)
	return err
}

var configSecretsShared = txPlan{Locks: []lockReq{{lockConfigSecrets, modeShared}}}

// RecordReport commits registration facts and configuration observations together.
func (s *Store) RecordReport(ctx context.Context, owner, tokenHash string, report proto.Register) error {
	if owner == "" || !validTokenHash(tokenHash) || !report.Valid() {
		return ErrInvalid
	}
	return s.update(ctx, configSecretsShared, func(tx *sql.Tx, now time.Time) error {
		id := report.DeviceID
		if err := s.lockDevice(ctx, tx, DeviceRef{ID: id}, owner, tokenHash); err != nil {
			return err
		}
		desired, err := configDesiredTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if report.Config.PersistenceUnconfirmed {
			desired = 0
		}
		ring := s.secretRing.Load()
		if err := recordConfigObservation(ctx, tx, ring, id, desired, report.Config.State, now); err != nil {
			return err
		}
		if err := saveConfigRegistration(ctx, tx, report, owner, tokenHash, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE device_config_state SET
			capabilities_json = $1, local_restrictions_json = $2, isolated_paths_json = $3,
			attempt_version = CASE WHEN attempt_state = 'sent' THEN 0 ELSE attempt_version END,
			attempt_error_json = CASE WHEN attempt_state = 'sent' THEN '' ELSE attempt_error_json END,
			attempt_at = CASE WHEN attempt_state = 'sent' THEN NULL ELSE attempt_at END,
			attempt_state = CASE WHEN attempt_state = 'sent' THEN '' ELSE attempt_state END
			WHERE device_id = $4`, jsonParam{report.Config.Capabilities}, jsonParam{report.Config.LocalRestrictions}, jsonArray(report.IsolatedPaths), id)
		return err
	})
}

func saveConfigRegistration(ctx context.Context, tx *sql.Tx, report proto.Register, owner, tokenHash string, now time.Time) error {
	facts := report.Facts
	capabilities := facts.Capabilities
	if capabilities == nil {
		capabilities = []device.CapabilityManifest{}
	}
	return changedOne(tx.ExecContext(ctx, `UPDATE devices SET workspace = $1, shell = $2, allowed_roots_json = $3,
		disabled_tools_json = $4, ask_tools_json = $5, capabilities_json = $6, agent_info_json = $7, host_env_json = $8, last_seen_at = $9, updated_at = $9
		WHERE id = $10 AND token_hash = $11 AND enabled = TRUE AND owner_user_id = $12
		AND EXISTS (SELECT 1 FROM users WHERE user_id = $12 AND status = 'active')`,
		facts.Workspace, facts.Shell, jsonArray(facts.AllowedRoots), jsonArray(facts.DisabledTools), jsonArray(facts.AskTools),
		jsonParam{capabilities}, jsonParam{report.Agent}, jsonParam{report.HostEnv}, now.UnixNano(), report.DeviceID, tokenHash, owner))
}

// RecordAck records effective observations even after the target changes.
// An OK acknowledgement can advance the durable version. Only the current
// target's acknowledgement may change its delivery attempt.
func (s *Store) RecordAck(ctx context.Context, id, owner, tokenHash string, version int64, ack proto.ConfigAck) error {
	if !ValidDeviceID(id) || owner == "" || !validTokenHash(tokenHash) || version <= 0 || !ack.Valid() {
		return ErrInvalid
	}
	return s.update(ctx, configSecretsShared, func(tx *sql.Tx, now time.Time) error {
		if err := s.lockDevice(ctx, tx, DeviceRef{ID: id}, owner, tokenHash); err != nil {
			return err
		}
		if err := ensureConfigState(ctx, tx, id); err != nil {
			return err
		}
		var appliedCandidate int64
		if ack.Result == proto.ConfigOK {
			appliedCandidate = version
		}
		if err := recordConfigObservation(ctx, tx, s.secretRing.Load(), id, appliedCandidate, ack.State, now); err != nil {
			return err
		}
		if paths := ack.AppliedPaths; paths != nil {
			if err := changedOne(tx.ExecContext(ctx, `UPDATE devices SET workspace = $1, shell = $2, allowed_roots_json = $3, updated_at = $4
				WHERE id = $5 AND token_hash = $6 AND enabled = TRUE AND owner_user_id = $7
				AND EXISTS (SELECT 1 FROM users WHERE user_id = $7 AND status = 'active')`,
				paths.Workspace, paths.Shell, jsonArray(paths.AllowedRoots), now.UnixNano(), id, tokenHash, owner)); err != nil {
				return err
			}
		}
		return setConfigAttempt(ctx, tx, id, version, &ConfigFailure{Result: ack.Result, Message: ack.Message, Errors: ack.Errors}, now, false)
	})
}

func configDesiredTx(ctx context.Context, tx *sql.Tx, id string) (int64, error) {
	if err := ensureConfigState(ctx, tx, id); err != nil {
		return 0, err
	}
	var desired int64
	err := tx.QueryRowContext(ctx, `SELECT desired_version FROM device_config_state WHERE device_id = $1`, id).Scan(&desired)
	return desired, err
}

func recordConfigObservation(ctx context.Context, tx *sql.Tx, ring *secretbox.Keyring, id string, candidate int64, report proto.AgentConfigState, now time.Time) error {
	var applied int64
	if candidate > 0 && report.ManagedState == proto.ManagedOK && report.ConfigVersion == candidate {
		hash, err := queryConfigVersionHash(ctx, tx, ring, id, candidate)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if hash == report.ContentHash {
			applied = candidate
		}
	}
	identity := configStateIdentity(id)
	hash, err := sealConfigHash(ring, identity, "reported_hash", report.ContentHash)
	if err != nil {
		return err
	}
	effective, err := sealReportedConfig(ring, identity, "reported_config", &report.Effective)
	if err != nil {
		return err
	}
	startup, err := sealReportedConfig(ring, identity, "startup_config", report.StartupConfig)
	if err != nil {
		return err
	}
	redactor := config.BuiltinRedactor()
	fallbacks := slices.Clone(report.Fallbacks)
	for i, fallback := range fallbacks {
		fallback.Field = redactor.Scrub(fallback.Field)
		fallback.Configured = redactor.Scrub(fallback.Configured)
		fallback.Effective = redactor.Scrub(fallback.Effective)
		fallbacks[i] = fallback
	}
	var degraded *proto.DegradedDetail
	if report.Degraded != nil {
		detail := *report.Degraded
		detail.Message = redactor.Scrub(detail.Message)
		detail.Errors = scrubConfigErrors(redactor, detail.Errors)
		degraded = &detail
	}
	_, err = tx.ExecContext(ctx, `UPDATE device_config_state SET
		applied_version = CASE WHEN applied_version < $1 THEN $1 ELSE applied_version END,
		reported_version = $2, reported_hash = $3, reported_config = $4, startup_config = $5,
		managed_state = $6, degraded_json = $7, fallbacks_json = $8, reported_at = $9,
		state_revision = state_revision + 1 WHERE device_id = $10`,
		applied, report.ConfigVersion, hash, effective, startup, report.ManagedState, jsonParam{degraded}, jsonArray(fallbacks), now.UnixNano(), id)
	return err
}

func scrubConfigErrors(redactor *config.Redactor, fields []config.FieldError) []config.FieldError {
	clean := slices.Clone(fields)
	for i, field := range clean {
		field.Field = redactor.Scrub(field.Field)
		field.Code = redactor.Scrub(field.Code)
		field.Message = redactor.Scrub(field.Message)
		clean[i] = field
	}
	return clean
}

func sealReportedConfig(ring *secretbox.Keyring, identity, field string, value *config.ReportedConfig) (any, error) {
	if value == nil {
		return nil, nil
	}
	return sealConfigValue(ring, identity, field, value)
}

func sealConfigValue(ring *secretbox.Keyring, identity, field string, value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return sealConfigJSON(ring, identity, field, raw)
}

// RecordRuntime updates only the runtime isolation boundary.
func (s *Store) RecordRuntime(ctx context.Context, id string, isolatedPaths []string) error {
	if !ValidDeviceID(id) || len(isolatedPaths) > device.MaxIsolatedPaths {
		return ErrInvalid
	}
	for _, path := range isolatedPaths {
		if !device.ValidHostPath(path) || device.IsWindowsHostPath(path) != device.IsWindowsHostPath(isolatedPaths[0]) {
			return ErrInvalid
		}
	}
	return s.update(ctx, txPlan{}, func(tx *sql.Tx, _ time.Time) error {
		return changedOne(tx.ExecContext(ctx, `INSERT INTO device_config_state (device_id, isolated_paths_json, state_revision)
			SELECT id, $2, 1 FROM devices WHERE id = $1
			ON CONFLICT (device_id) DO UPDATE SET isolated_paths_json = excluded.isolated_paths_json,
				state_revision = device_config_state.state_revision + 1`, id, jsonArray(isolatedPaths)))
	})
}

// MarkAttemptSent records an enqueued delivery for the still-desired version.
func (s *Store) MarkAttemptSent(ctx context.Context, id string, version int64) error {
	if !ValidDeviceID(id) || version <= 0 {
		return ErrInvalid
	}
	return s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		_, err := tx.ExecContext(ctx, `UPDATE device_config_state SET attempt_version = $1, attempt_state = 'sent',
			attempt_error_json = '', attempt_at = $2, state_revision = state_revision + 1
			WHERE device_id = $3 AND desired_version = $1`, version, now.UnixNano(), id)
		return err
	})
}

// SettleConfigAttempt records a terminal local failure or clears a retryable attempt.
func (s *Store) SettleConfigAttempt(ctx context.Context, id string, version int64, failure *ConfigFailure) error {
	if !ValidDeviceID(id) || version <= 0 {
		return ErrInvalid
	}
	return s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		return setConfigAttempt(ctx, tx, id, version, failure, now, true)
	})
}

func setConfigAttempt(ctx context.Context, tx *sql.Tx, id string, version int64, failure *ConfigFailure, now time.Time, advanceRevision bool) error {
	var attemptVersion int64
	var attemptAt any
	var state string
	var encoded any = ""
	if failure != nil {
		switch failure.Result {
		case proto.ConfigOK, proto.ConfigBusy, proto.ConfigUnavailable:
		case proto.ConfigUnconfirmed:
			return nil
		case proto.ConfigConflict:
			state = ConfigAttemptConflict
		default:
			state = ConfigAttemptRejected
		}
		if state != "" {
			attemptVersion, attemptAt = version, now.UnixNano()
			redactor := config.BuiltinRedactor()
			encoded = jsonParam{ConfigFailure{
				Result: redactor.Scrub(failure.Result), Message: redactor.Scrub(failure.Message),
				Errors: scrubConfigErrors(redactor, failure.Errors),
			}}
		}
	}
	revision := 0
	if advanceRevision {
		revision = 1
	}
	_, err := tx.ExecContext(ctx, `UPDATE device_config_state SET attempt_version = $1, attempt_state = $2,
		attempt_error_json = $3, attempt_at = $4, state_revision = state_revision + $5
		WHERE device_id = $6 AND desired_version = $7`, attemptVersion, state, encoded, attemptAt, revision, id, version)
	return err
}
