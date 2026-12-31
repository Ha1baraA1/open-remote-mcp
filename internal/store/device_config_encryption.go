package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

var (
	// ErrConfigEncryptionKeyRequired means a secret cannot be stored or opened
	// without REMOTE_MCP_SECRET_ENCRYPTION_KEY.
	ErrConfigEncryptionKeyRequired = errors.New("database secrets require REMOTE_MCP_SECRET_ENCRYPTION_KEY")
	// ErrConfigEncryption indicates that a database secret failed verification.
	ErrConfigEncryption = errors.New("database secret encryption failed; check REMOTE_MCP_SECRET_ENCRYPTION_KEY")
)

const (
	configEncryptionDomain = "device-config"
	secretBatchSize        = 64
)

type secretKind int

const (
	secretJSON secretKind = iota
	secretText
)

type secretKey struct {
	id      string
	version int64
}

func (k secretKey) args(keyCount int) []any {
	if keyCount == 2 {
		return []any{k.id, k.version}
	}
	return []any{k.id}
}

type secretColumn struct {
	Table, Column string
	Key           []string
	Domain, Field string
	Identity      func(secretKey) string
	Kind          secretKind
}

// Keep device configuration tables in the order of their schema foreign keys.
var secretColumns = []secretColumn{
	configVersionSecret("content", "content", secretJSON),
	configVersionSecret("content_hash", "content_hash", secretText),
	configVersionSecret("env_origins_json", "env_origins", secretJSON),
	configVersionSecret("change_summary_json", "change_summary", secretJSON),
	configStateSecret("reported_hash", secretText),
	configStateSecret("desired_base_hash", secretText),
	configStateSecret("reported_config", secretJSON),
	configStateSecret("startup_config", secretJSON),
	{
		Table: "oidc_providers", Column: "client_secret_enc", Key: []string{"provider_id"},
		Domain: "oidc-provider", Field: "client_secret", Kind: secretText,
		Identity: func(k secretKey) string { return "oidc_providers:" + k.id },
	},
	{
		Table: "approval_upstream", Column: "api_key_enc", Key: []string{"id"},
		Domain: approvalKeyDomain, Field: approvalKeyField, Kind: secretText,
		Identity: func(k secretKey) string { return approvalKeyIdentity(k.id) },
	},
}

func configVersionSecret(column, field string, kind secretKind) secretColumn {
	return secretColumn{
		Table: "device_config_versions", Column: column, Key: []string{"device_id", "config_version"},
		Domain: configEncryptionDomain, Field: field, Kind: kind,
		Identity: func(k secretKey) string { return configVersionIdentity(k.id, k.version) },
	}
}

func configStateSecret(column string, kind secretKind) secretColumn {
	return secretColumn{
		Table: "device_config_state", Column: column, Key: []string{"device_id"},
		Domain: configEncryptionDomain, Field: column, Kind: kind,
		Identity: func(k secretKey) string { return configStateIdentity(k.id) },
	}
}

func configVersionIdentity(id string, version int64) string {
	return fmt.Sprintf("device_config_versions:%s:%d", id, version)
}

func configStateIdentity(id string) string { return "device_config_state:" + id }

func sealConfigJSON(ring *secretbox.Keyring, identity, field string, raw []byte) (string, error) {
	if !json.Valid(raw) {
		return "", ErrInvalid
	}
	if ring == nil {
		return string(raw), nil
	}
	sealed, err := ring.Seal(configEncryptionDomain, identity, field, raw)
	if err != nil {
		return "", configEncryptionError(err)
	}
	return wrapSecretJSON(sealed), nil
}

func openConfigJSON(ring *secretbox.Keyring, identity, field string, raw []byte) ([]byte, error) {
	envelope, err := configJSONEnvelope(raw)
	if err != nil {
		return nil, err
	}
	if envelope == "" {
		if ring != nil {
			return nil, ErrConfigEncryption
		}
		return raw, nil
	}
	if ring == nil {
		return nil, ErrConfigEncryptionKeyRequired
	}
	opened, _, err := ring.Open(configEncryptionDomain, identity, field, envelope)
	if err != nil {
		return nil, configEncryptionError(err)
	}
	if !json.Valid(opened) {
		return nil, ErrConfigEncryption
	}
	return opened, nil
}

func wrapSecretJSON(envelope string) string {
	encoded, _ := json.Marshal(envelope)
	return string(encoded)
}

func configJSONEnvelope(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if !json.Valid(trimmed) {
		return "", ErrConfigEncryption
	}
	if trimmed[0] != '"' {
		return "", nil
	}
	var envelope string
	if json.Unmarshal(trimmed, &envelope) != nil || !strings.HasPrefix(envelope, "enc:") {
		return "", ErrConfigEncryption
	}
	return envelope, nil
}

func sealConfigHash(ring *secretbox.Keyring, identity, field, hash string) (string, error) {
	if ring == nil || hash == "" {
		return hash, nil
	}
	sealed, err := ring.Seal(configEncryptionDomain, identity, field, []byte(hash))
	if err != nil {
		return "", configEncryptionError(err)
	}
	return sealed, nil
}

func openConfigHash(ring *secretbox.Keyring, identity, field, hash string) (string, error) {
	if hash == "" {
		return "", nil
	}
	if !strings.HasPrefix(hash, "enc:") {
		if ring != nil {
			return "", ErrConfigEncryption
		}
		return hash, nil
	}
	if ring == nil {
		return "", ErrConfigEncryptionKeyRequired
	}
	opened, _, err := ring.Open(configEncryptionDomain, identity, field, hash)
	if err != nil {
		return "", configEncryptionError(err)
	}
	return string(opened), nil
}

func configEncryptionError(err error) error {
	var unknown *secretbox.UnknownKeyError
	if errors.As(err, &unknown) {
		return fmt.Errorf("%w: %w", ErrConfigEncryption, unknown)
	}
	return ErrConfigEncryption
}

func checkPlainManagedConfig(cfg config.ManagedConfig) error {
	for _, value := range cfg.Terminal.Env {
		if !config.PureEnvRef(value) {
			return ErrConfigEncryptionKeyRequired
		}
	}
	return nil
}

func checkPlainConfigJSON(field string, raw []byte) error {
	switch field {
	case "content":
		cfg, err := config.DecodeManaged(raw)
		if err != nil {
			return ErrInvalid
		}
		return checkPlainManagedConfig(cfg)
	case "env_origins":
		var origins map[string]int64
		if json.Unmarshal(raw, &origins) != nil {
			return ErrInvalid
		}
	case "change_summary":
		var changes []struct {
			Field string `json:"field"`
			Op    string `json:"op"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&changes) != nil {
			return ErrInvalid
		}
	case "reported_config", "startup_config":
		var report config.ReportedConfig
		if err := strictjson.DecodeBytes(raw, &report, strictjson.Options{}); err != nil {
			return ErrInvalid
		}
		for _, env := range report.Terminal.Env {
			if env.Ref != "" && !config.PureEnvRef(env.Ref) || env.Hash != "" && !validSecretHash(env.Hash) {
				return ErrConfigEncryptionKeyRequired
			}
		}
	}
	return nil
}

func validSecretHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	var decoded [32]byte
	_, err := hex.Decode(decoded[:], []byte(hash))
	return err == nil
}

type secretFailure struct {
	location string
	reason   error
	kid      string
}

type secretFailures map[secretFailure]int

func (f secretFailures) err() error {
	if len(f) == 0 {
		return nil
	}
	diagnostics := make([]error, 0, len(f))
	for failure, count := range f {
		cause := failure.reason
		if failure.kid != "" {
			cause = configEncryptionError(&secretbox.UnknownKeyError{KID: failure.kid})
		}
		diagnostics = append(diagnostics, fmt.Errorf("%s: %d affected rows: %w", failure.location, count, cause))
	}
	slices.SortFunc(diagnostics, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return &databaseSecretDiagnostics{errors.Join(diagnostics...)}
}

// VerifyAndUpgradeSecrets validates all encrypted columns and rotates historical
// keys in one transaction. It must run before the Store serves requests.
func (s *Store) VerifyAndUpgradeSecrets(ctx context.Context, ring *secretbox.Keyring) error {
	tables := make(map[string][]secretColumn)
	var tableNames []string
	for _, column := range secretColumns {
		if len(tables[column.Table]) == 0 {
			tableNames = append(tableNames, column.Table)
		}
		tables[column.Table] = append(tables[column.Table], column)
	}
	failures := make(secretFailures)
	rewrapped := make(map[string]int)
	plan := txPlan{Locks: []lockReq{{lockConfigSecrets, modeExclusive}}}
	err := s.update(ctx, plan, func(tx *sql.Tx, _ time.Time) error {
		for _, table := range tableNames {
			count, err := upgradeSecretTable(ctx, tx, ring, tables[table], failures)
			if err != nil {
				return err
			}
			rewrapped[table] = count
		}
		return failures.err()
	})
	if err != nil {
		var diagnostics *databaseSecretDiagnostics
		if errors.As(err, &diagnostics) {
			return diagnostics
		}
		return SanitizeDBError("verify database secrets", err)
	}
	s.secretRing.Store(ring)
	if ring != nil {
		for _, table := range tableNames {
			slog.InfoContext(ctx, "database secrets rewrapped", "table", table, "rows", rewrapped[table], "kid", ring.PrimaryKID())
		}
	}
	return nil
}

type secretRow struct {
	key    secretKey
	values []sql.NullString
}

func upgradeSecretTable(ctx context.Context, tx *sql.Tx, ring *secretbox.Keyring, columns []secretColumn, failures secretFailures) (int, error) {
	source := columns[0]
	names := slices.Clone(source.Key)
	for _, column := range columns {
		names = append(names, column.Column)
	}
	keyCount := len(source.Key)
	keys := strings.Join(source.Key, ", ")
	keyTuple := "(" + keys + ")"
	base := "SELECT " + strings.Join(names, ", ") + " FROM " + source.Table
	order := " ORDER BY " + keys + " LIMIT " + strconv.Itoa(secretBatchSize)
	query := base + order
	var after []any
	var rewrapped int
	for {
		batch, err := readSecretBatch(ctx, tx, query, after, keyCount, len(columns))
		if err != nil {
			return 0, err
		}
		for _, row := range batch {
			changed, err := upgradeSecretRow(ctx, tx, ring, row, columns, keyTuple, failures)
			if err != nil {
				return 0, err
			}
			if changed {
				rewrapped++
			}
		}
		if len(batch) < secretBatchSize {
			return rewrapped, nil
		}
		after = batch[len(batch)-1].key.args(keyCount)
		query = base + " WHERE " + keyTuple + " > " + placeholderTuple(1, keyCount) + order
	}
}

func readSecretBatch(ctx context.Context, tx *sql.Tx, query string, args []any, keyCount, columnCount int) ([]secretRow, error) {
	scan := func(source scanner) (secretRow, error) {
		row := secretRow{values: make([]sql.NullString, columnCount)}
		dst := make([]any, 0, keyCount+columnCount)
		dst = append(dst, &row.key.id)
		if keyCount == 2 {
			dst = append(dst, &row.key.version)
		}
		for i := range row.values {
			dst = append(dst, &row.values[i])
		}
		err := source.Scan(dst...)
		return row, err
	}
	return appendRows(ctx, tx, make([]secretRow, 0, secretBatchSize), scan, query, args...)
}

func upgradeSecretRow(ctx context.Context, tx *sql.Tx, ring *secretbox.Keyring, row secretRow, columns []secretColumn, keyTuple string, failures secretFailures) (bool, error) {
	source := columns[0]
	identity := source.Identity(row.key)
	var sets []string
	var args []any
	var rewrapped bool
	var unknownKIDs []string
	for i, column := range columns {
		raw := row.values[i]
		if !raw.Valid || raw.String == "" && (column.Field == "reported_hash" || column.Field == "desired_base_hash" || column.Field == approvalKeyField) {
			continue
		}
		out, rotated, err := column.upgrade(ring, identity, raw.String)
		if err != nil {
			var unknown *secretbox.UnknownKeyError
			switch {
			case errors.As(err, &unknown):
				if !slices.Contains(unknownKIDs, unknown.KID) {
					unknownKIDs = append(unknownKIDs, unknown.KID)
					failures[secretFailure{location: source.Table, kid: unknown.KID}]++
				}
			case errors.Is(err, ErrConfigEncryptionKeyRequired):
				failures[secretFailure{location: source.Table + ":" + column.Column, reason: ErrConfigEncryptionKeyRequired}]++
			default:
				failures[secretFailure{location: source.Table + ":" + column.Column, reason: ErrConfigEncryption}]++
			}
			continue
		}
		if out != raw.String {
			args = append(args, out)
			sets = append(sets, column.Column+" = $"+strconv.Itoa(len(args)))
			rewrapped = rewrapped || rotated
		}
	}
	if len(failures) != 0 || len(sets) == 0 {
		return false, nil
	}
	q := "UPDATE " + source.Table + " SET " + strings.Join(sets, ", ") +
		" WHERE " + keyTuple + " = " + placeholderTuple(len(args)+1, len(source.Key))
	args = append(args, row.key.args(len(source.Key))...)
	_, err := tx.ExecContext(ctx, q, args...)
	return rewrapped, err
}

func (column secretColumn) upgrade(ring *secretbox.Keyring, identity, raw string) (string, bool, error) {
	var envelope string
	if column.Kind == secretJSON {
		var err error
		envelope, err = configJSONEnvelope([]byte(raw))
		if err != nil {
			return "", false, err
		}
	} else if strings.HasPrefix(raw, "enc:") {
		envelope = raw
	} else if column.Domain == approvalKeyDomain {
		// This column was introduced encrypted and has no legacy plaintext.
		return "", false, ErrConfigEncryption
	}
	if ring == nil {
		if envelope != "" || column.Domain == "oidc-provider" {
			return "", false, ErrConfigEncryptionKeyRequired
		}
		if column.Kind == secretJSON {
			if err := checkPlainConfigJSON(column.Field, []byte(raw)); err != nil {
				return "", false, err
			}
		} else if !validSecretHash(raw) {
			return "", false, ErrConfigEncryption
		}
		return raw, false, nil
	}
	var sealed string
	var rotated bool
	var err error
	if envelope != "" {
		if column.Kind == secretJSON {
			sealed, rotated, err = column.rewrapJSON(ring, identity, envelope)
		} else {
			sealed, rotated, err = ring.Rewrap(column.Domain, identity, column.Field, envelope)
		}
		if !rotated && err == nil {
			return raw, false, nil
		}
	} else {
		sealed, err = ring.Seal(column.Domain, identity, column.Field, []byte(raw))
	}
	if err != nil {
		return "", false, configEncryptionError(err)
	}
	if column.Kind == secretJSON {
		sealed = wrapSecretJSON(sealed)
	}
	return sealed, rotated, nil
}

func (column secretColumn) rewrapJSON(ring *secretbox.Keyring, identity, envelope string) (string, bool, error) {
	plaintext, kid, err := ring.Open(column.Domain, identity, column.Field, envelope)
	if err != nil {
		return "", false, err
	}
	if !json.Valid(plaintext) {
		return "", false, ErrConfigEncryption
	}
	if kid == ring.PrimaryKID() {
		return envelope, false, nil
	}
	sealed, err := ring.Seal(column.Domain, identity, column.Field, plaintext)
	return sealed, err == nil, err
}
