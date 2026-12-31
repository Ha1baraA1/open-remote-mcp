package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
)

// MaxConfigVersions is the number of recent versions retained per device.
// The desired and applied versions are protected from pruning.
const MaxConfigVersions = 100

const (
	ConfigSourcePublished = "published"
	ConfigSourceRollback  = "rollback"
	ConfigSourceAdopted   = "adopted"
)

var (
	ErrConfigStale            = errors.New("device configuration changed")
	ErrConfigVersionExhausted = errors.New("device configuration version exhausted")
)

type ConfigVersionSummary struct {
	DeviceID      string
	Version       int64
	Schema        int
	Source        string
	SourceVersion int64
	CreatedBy     string
	CreatedAt     time.Time
	ChangeSummary []config.Change
}

type ConfigVersion struct {
	ConfigVersionSummary
	Hash       string
	Content    config.ManagedConfig
	EnvOrigins map[string]int64
}

type NewConfigVersion struct {
	Schema        int
	Content       config.ManagedConfig
	EnvOrigins    map[string]int64 // An origin of zero denotes the new version.
	Source        string
	SourceVersion int64
}

const configVersionSummaryColumns = `device_id, config_version, config_schema, source, source_version, created_by, created_at, change_summary_json`
const configVersionColumns = configVersionSummaryColumns + `, content, content_hash, env_origins_json`

type storedConfigSummary struct {
	value   ConfigVersionSummary
	created int64
	changes string
}

func (v *storedConfigSummary) destinations() []any {
	s := &v.value
	return []any{&s.DeviceID, &s.Version, &s.Schema, &s.Source, &s.SourceVersion, &s.CreatedBy, &v.created, &v.changes}
}

func (v storedConfigSummary) open(ring *secretbox.Keyring) (ConfigVersionSummary, error) {
	s := v.value
	s.CreatedAt = time.Unix(0, v.created).UTC()
	identity := configVersionIdentity(s.DeviceID, s.Version)
	raw, err := openConfigJSON(ring, identity, "change_summary", []byte(v.changes))
	if err != nil {
		return ConfigVersionSummary{}, err
	}
	if err := json.Unmarshal(raw, &s.ChangeSummary); err != nil {
		return ConfigVersionSummary{}, ErrConfigEncryption
	}
	for _, change := range s.ChangeSummary {
		if change.Before != nil || change.After != nil {
			return ConfigVersionSummary{}, ErrConfigEncryption
		}
	}
	return s, nil
}

type storedConfigVersion struct {
	storedConfigSummary
	content, hash, origins string
}

func (v *storedConfigVersion) scan(row scanner) error {
	return row.Scan(append(v.destinations(), &v.content, &v.hash, &v.origins)...)
}

func (v storedConfigVersion) open(ring *secretbox.Keyring) (ConfigVersion, error) {
	summary, err := v.storedConfigSummary.open(ring)
	if err != nil {
		return ConfigVersion{}, err
	}
	identity := configVersionIdentity(summary.DeviceID, summary.Version)
	content, err := decodeStoredManagedConfig(ring, identity, v.content)
	if err != nil {
		return ConfigVersion{}, err
	}
	hash, err := openConfigHash(ring, identity, "content_hash", v.hash)
	if err != nil {
		return ConfigVersion{}, err
	}
	origins, err := openConfigOrigins(ring, identity, v.origins)
	if err != nil {
		return ConfigVersion{}, err
	}
	return ConfigVersion{ConfigVersionSummary: summary, Content: content, Hash: hash, EnvOrigins: origins}, nil
}

// PublishConfigVersion appends a version if the device, desired version and state
// revision still match the facts used to plan the publication.
func (s *Store) PublishConfigVersion(ctx context.Context, ref DeviceRef, expectedDesired, expectedRevision int64, nv NewConfigVersion, actor Actor) (ConfigVersion, error) {
	id := ref.ID
	if !ValidDeviceID(id) || expectedDesired < 0 || expectedRevision < 0 ||
		nv.Schema <= 0 || nv.Schema > math.MaxInt32 || !validConfigSource(nv.Source, nv.SourceVersion) || nv.Content.Validate() != nil {
		return ConfigVersion{}, ErrInvalid
	}
	nv.Content = nv.Content.Normalize()
	content, err := json.Marshal(nv.Content)
	if err != nil {
		return ConfigVersion{}, err
	}
	sum := sha256.Sum256(content)
	hash := hex.EncodeToString(sum[:])
	actor.RequireReauth = true
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeShared}, {lockConfigSecrets, modeShared}}}
	var created ConfigVersion
	err = s.updateAs(ctx, plan, &actor, func(tx *sql.Tx, now time.Time) error {
		if err := s.lockDevice(ctx, tx, ref, actor.UserID, ""); err != nil {
			return err
		}
		if err := ensureConfigState(ctx, tx, id); err != nil {
			return err
		}
		var applied, reported int64
		var reportedHash string
		err := tx.QueryRowContext(ctx, `SELECT applied_version, reported_version, reported_hash FROM device_config_state
			WHERE device_id = $1 AND desired_version = $2 AND state_revision = $3
			AND EXISTS (SELECT 1 FROM devices WHERE id = $1 AND enabled = TRUE)`,
			id, expectedDesired, expectedRevision).Scan(&applied, &reported, &reportedHash)
		if err != nil {
			return onNoRows(err, ErrConfigStale)
		}
		ring := s.secretRing.Load()
		if ring == nil {
			if err := checkPlainManagedConfig(nv.Content); err != nil {
				return err
			}
		}
		latest, prior, priorOrigins, err := latestManagedConfig(ctx, tx, ring, id)
		if err != nil {
			return err
		}
		if max(latest, reported) == math.MaxInt64 {
			return ErrConfigVersionExhausted
		}
		next := max(latest, reported) + 1
		origins, err := configEnvOrigins(nv.Content.Terminal.Env, nv.EnvOrigins, next)
		if err != nil {
			return err
		}
		changes := config.Diff(summaryConfig(prior, priorOrigins), summaryConfig(nv.Content, origins))
		for i := range changes {
			changes[i].Before, changes[i].After = nil, nil
		}
		if changes == nil {
			changes = []config.Change{}
		}
		// The next registration replaces reported_hash. Keep the preview's
		// baseline with the desired version so a queued write cannot rebase itself.
		identity := configStateIdentity(id)
		base, err := openConfigHash(ring, identity, "reported_hash", reportedHash)
		if err != nil {
			return err
		}
		storedBase, err := sealConfigHash(ring, identity, "desired_base_hash", base)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE device_config_state SET desired_version = $1, desired_base_hash = $5, attempt_version = 0,
			attempt_state = '', attempt_error_json = '', attempt_at = NULL, state_revision = state_revision + 1
			WHERE device_id = $2 AND desired_version = $3 AND state_revision = $4`, next, id, expectedDesired, expectedRevision, storedBase)
		if err := changedOne(res, err); err != nil {
			if errors.Is(err, ErrInvalid) {
				return ErrConfigStale
			}
			return err
		}
		created = ConfigVersion{ConfigVersionSummary: ConfigVersionSummary{
			DeviceID: id, Version: next, Schema: nv.Schema, Source: nv.Source, SourceVersion: nv.SourceVersion,
			CreatedBy: actor.UserID, CreatedAt: now, ChangeSummary: changes,
		}, Content: nv.Content, Hash: hash, EnvOrigins: origins}
		if err := insertConfigVersion(ctx, tx, ring, created, content); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM device_config_versions WHERE device_id = $1 AND config_version NOT IN ($2, $3)
			AND config_version NOT IN (SELECT config_version FROM device_config_versions WHERE device_id = $1 ORDER BY config_version DESC LIMIT $4)`,
			id, next, applied, MaxConfigVersions)
		return err
	})
	if err != nil {
		return ConfigVersion{}, err
	}
	return created, nil
}

func validConfigSource(source string, version int64) bool {
	switch source {
	case ConfigSourcePublished, ConfigSourceAdopted:
		return version == 0
	case ConfigSourceRollback:
		return version > 0
	default:
		return false
	}
}

func configEnvOrigins(env map[string]string, input map[string]int64, next int64) (map[string]int64, error) {
	origins := make(map[string]int64, len(env))
	for name, version := range input {
		value, ok := env[name]
		if !ok || config.PureEnvRef(value) || version < 0 || version >= next {
			return nil, ErrInvalid
		}
		if version == 0 {
			version = next
		}
		origins[name] = version
	}
	for name, value := range env {
		if origins[name] == 0 && !config.PureEnvRef(value) {
			origins[name] = next
		}
	}
	return origins, nil
}

// Compare the provenance of literal environment values so change summaries
// cannot reveal whether a newly entered value was equal to a previous secret.
func summaryConfig(content config.ManagedConfig, origins map[string]int64) config.ReportedConfig {
	report := content.Report()
	for name, origin := range origins {
		report.Terminal.Env[name] = config.ReportedEnv{Hash: strconv.FormatInt(origin, 10)}
	}
	return report
}

func openConfigOrigins(ring *secretbox.Keyring, identity, stored string) (map[string]int64, error) {
	raw, err := openConfigJSON(ring, identity, "env_origins", []byte(stored))
	if err != nil {
		return nil, err
	}
	var origins map[string]int64
	if err := json.Unmarshal(raw, &origins); err != nil {
		return nil, ErrConfigEncryption
	}
	return origins, nil
}

func latestManagedConfig(ctx context.Context, tx *sql.Tx, ring *secretbox.Keyring, id string) (int64, config.ManagedConfig, map[string]int64, error) {
	var version int64
	var value, origins string
	err := tx.QueryRowContext(ctx, `SELECT config_version, content, env_origins_json FROM device_config_versions WHERE device_id = $1
		ORDER BY config_version DESC LIMIT 1`, id).Scan(&version, &value, &origins)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, config.ManagedConfig{}, nil, nil
	}
	if err != nil {
		return 0, config.ManagedConfig{}, nil, err
	}
	identity := configVersionIdentity(id, version)
	content, err := decodeStoredManagedConfig(ring, identity, value)
	if err != nil {
		return 0, config.ManagedConfig{}, nil, err
	}
	provenance, err := openConfigOrigins(ring, identity, origins)
	return version, content, provenance, err
}

func decodeStoredManagedConfig(ring *secretbox.Keyring, identity, value string) (config.ManagedConfig, error) {
	raw, err := openConfigJSON(ring, identity, "content", []byte(value))
	if err != nil {
		return config.ManagedConfig{}, err
	}
	content, err := config.DecodeManaged(raw)
	if err != nil || content.Validate() != nil {
		return config.ManagedConfig{}, ErrConfigEncryption
	}
	return content, nil
}

func insertConfigVersion(ctx context.Context, tx *sql.Tx, ring *secretbox.Keyring, v ConfigVersion, content []byte) error {
	identity := configVersionIdentity(v.DeviceID, v.Version)
	storedContent, err := sealConfigJSON(ring, identity, "content", content)
	if err != nil {
		return err
	}
	hash, err := sealConfigHash(ring, identity, "content_hash", v.Hash)
	if err != nil {
		return err
	}
	storedOrigins, err := sealConfigValue(ring, identity, "env_origins", v.EnvOrigins)
	if err != nil {
		return err
	}
	storedChanges, err := sealConfigValue(ring, identity, "change_summary", v.ChangeSummary)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO device_config_versions (`+configVersionColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, v.DeviceID, v.Version, v.Schema, v.Source,
		v.SourceVersion, v.CreatedBy, v.CreatedAt.UnixNano(), storedChanges, storedContent, hash, storedOrigins)
	return err
}

func (s *Store) ConfigVersion(ctx context.Context, id string, version int64) (ConfigVersion, error) {
	if !ValidDeviceID(id) || version <= 0 {
		return ConfigVersion{}, ErrInvalid
	}
	var stored storedConfigVersion
	err := s.view(ctx, func(tx readTx) error {
		return stored.scan(tx.QueryRowContext(ctx, `SELECT `+configVersionColumns+` FROM device_config_versions
			WHERE device_id = $1 AND config_version = $2`, id, version))
	})
	if err != nil {
		return ConfigVersion{}, onNoRows(err, ErrInvalid)
	}
	return stored.open(s.secretRing.Load())
}

// ConfigVersionsByID retrieves only retained versions selected for a detail view.
func (s *Store) ConfigVersionsByID(ctx context.Context, id string, versions []int64) ([]ConfigVersion, error) {
	if !ValidDeviceID(id) || len(versions) > config.MaxManagedEnv+2 {
		return nil, ErrInvalid
	}
	if len(versions) == 0 {
		return []ConfigVersion{}, nil
	}
	args := make([]any, 1, len(versions)+1)
	args[0] = id
	for _, version := range versions {
		if version <= 0 {
			return nil, ErrInvalid
		}
		args = append(args, version)
	}
	return readSnapshot(ctx, s, func(tx readTx) ([]ConfigVersion, error) {
		ring := s.secretRing.Load()
		scan := func(source scanner) (ConfigVersion, error) {
			var row storedConfigVersion
			if err := row.scan(source); err != nil {
				return ConfigVersion{}, err
			}
			return row.open(ring)
		}
		return appendRows(ctx, tx, make([]ConfigVersion, 0, len(versions)), scan, `SELECT `+configVersionColumns+` FROM device_config_versions
			WHERE device_id = $1 AND config_version IN `+placeholderTuple(2, len(versions))+` ORDER BY config_version DESC`, args...)
	})
}

func queryConfigVersionHash(ctx context.Context, tx readTx, ring *secretbox.Keyring, id string, version int64) (string, error) {
	var stored string
	err := tx.QueryRowContext(ctx, `SELECT content_hash FROM device_config_versions WHERE device_id = $1 AND config_version = $2`,
		id, version).Scan(&stored)
	if err != nil {
		return "", err
	}
	return openConfigHash(ring, configVersionIdentity(id, version), "content_hash", stored)
}

// ConfigVersionHash retrieves the hash without reading the version's content.
func (s *Store) ConfigVersionHash(ctx context.Context, id string, version int64) (string, error) {
	if !ValidDeviceID(id) || version <= 0 {
		return "", ErrInvalid
	}
	var hash string
	err := s.view(ctx, func(tx readTx) error {
		var err error
		hash, err = queryConfigVersionHash(ctx, tx, s.secretRing.Load(), id, version)
		return err
	})
	return hash, onNoRows(err, ErrInvalid)
}

// ConfigVersions lists summaries newest first without reading the managed content.
func (s *Store) ConfigVersions(ctx context.Context, id string) ([]ConfigVersionSummary, error) {
	if !ValidDeviceID(id) {
		return nil, ErrInvalid
	}
	scan := func(row scanner) (storedConfigSummary, error) {
		var summary storedConfigSummary
		err := row.Scan(summary.destinations()...)
		return summary, err
	}
	stored, err := readSnapshot(ctx, s, func(tx readTx) ([]storedConfigSummary, error) {
		return appendRows(ctx, tx, nil, scan, `SELECT `+configVersionSummaryColumns+` FROM device_config_versions
			WHERE device_id = $1 ORDER BY config_version DESC`, id)
	})
	if err != nil {
		return nil, err
	}
	ring := s.secretRing.Load()
	versions := make([]ConfigVersionSummary, 0, len(stored))
	for _, row := range stored {
		summary, err := row.open(ring)
		if err != nil {
			return nil, err
		}
		versions = append(versions, summary)
	}
	return versions, nil
}
