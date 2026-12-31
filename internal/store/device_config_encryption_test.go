package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func configTestRing(t *testing.T, key byte, previous ...byte) *secretbox.Keyring {
	t.Helper()
	roots := make([][]byte, 0, len(previous))
	for _, prior := range previous {
		roots = append(roots, bytes.Repeat([]byte{prior}, 32))
	}
	ring, err := secretbox.NewKeyring(bytes.Repeat([]byte{key}, 32), roots...)
	testutil.NoError(t, err)
	return ring
}

const (
	secretConfigPlain   = `{"workspace":"/w","terminal":{"env":{"TOKEN":"config-secret-value"}}}`
	nonsecretConfigRaw  = `{"workspace":"/w","terminal":{"env":{"TOKEN":"${env:SOURCE}"}}}`
	secretHashPlain     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	reportHashPlain     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	reportedConfig      = `{"workspace":"/reported","terminal":{"env":{"TOKEN":{"ref":"${env:SOURCE}"}}}}`
	startupConfig       = `{"workspace":"/startup","terminal":{"env":{"TOKEN":{"hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}}}`
	envOriginsPlain     = `{"TOKEN":0}`
	changeSummaryPlain  = `[{"field":"terminal.env.TOKEN","op":"change"}]`
	oidcSecretPlain     = "oidc-client-secret-value"
	approvalSecretPlain = "auto-approval-api-key"
)

type secretFixture struct {
	table, column string
	domain        string
	identity      string
	field         string
	plain         string
	json          bool
}

func secretFixtures() []secretFixture {
	return []secretFixture{
		{"device_config_versions", "content", "device-config", "device_config_versions:pc:1", "content", secretConfigPlain, true},
		{"device_config_versions", "content_hash", "device-config", "device_config_versions:pc:1", "content_hash", secretHashPlain, false},
		{"device_config_versions", "env_origins_json", "device-config", "device_config_versions:pc:1", "env_origins", envOriginsPlain, true},
		{"device_config_versions", "change_summary_json", "device-config", "device_config_versions:pc:1", "change_summary", changeSummaryPlain, true},
		{"device_config_state", "reported_hash", "device-config", "device_config_state:pc", "reported_hash", reportHashPlain, false},
		{"device_config_state", "desired_base_hash", "device-config", "device_config_state:pc", "desired_base_hash", secretHashPlain, false},
		{"device_config_state", "reported_config", "device-config", "device_config_state:pc", "reported_config", reportedConfig, true},
		{"device_config_state", "startup_config", "device-config", "device_config_state:pc", "startup_config", startupConfig, true},
		{"oidc_providers", "client_secret_enc", "oidc-provider", "oidc_providers:example", "client_secret", oidcSecretPlain, false},
		{"approval_upstream", "api_key_enc", "approval-upstream", "approval_upstream:gateway", "api_key", approvalSecretPlain, false},
	}
}

func seedSecretConfigVersion(t *testing.T, db *Store, version int64, content, hash string) {
	t.Helper()
	mustExec(t, db.db, `INSERT INTO device_config_versions
		(device_id, config_version, config_schema, content, content_hash, env_origins_json, change_summary_json, source, created_by, created_at)
		SELECT id, $1, 1, $2, $3, $4, $5, 'published', owner_user_id, 1 FROM devices WHERE id = 'pc'`,
		version, content, hash, envOriginsPlain, changeSummaryPlain)
}

func seedSecretConfigState(t *testing.T, db *Store) {
	t.Helper()
	mustExec(t, db.db, `INSERT INTO device_config_state (device_id, reported_hash, reported_config, startup_config, desired_base_hash, state_revision)
		VALUES ('pc', $1, $2, $3, $4, 1)
		ON CONFLICT (device_id) DO UPDATE SET reported_hash = excluded.reported_hash, desired_base_hash = excluded.desired_base_hash,
			reported_config = excluded.reported_config, startup_config = excluded.startup_config,
			state_revision = excluded.state_revision`,
		reportHashPlain, reportedConfig, startupConfig, secretHashPlain)
}

func seedSecretOIDCProvider(t *testing.T, db *Store, ciphertext, env any) {
	t.Helper()
	mustExec(t, db.db, `INSERT INTO oidc_providers
		(provider_id, display_name, issuer, client_id, client_secret_enc, client_secret_env, created_at, updated_at)
		VALUES ('example', 'Example', 'https://example.test', 'client', $1, $2, 1, 1)`, ciphertext, env)
}

func seedSecretApprovalUpstream(t *testing.T, db *Store, owner string, ring *secretbox.Keyring) {
	t.Helper()
	key, err := ring.Seal("approval-upstream", "approval_upstream:gateway", "api_key", []byte(approvalSecretPlain))
	testutil.NoError(t, err)
	mustExec(t, db.db, `INSERT INTO approval_upstream (id, owner_user_id, name, active, protocol, base_url, model, timeout_seconds, api_key_enc, revision)
		VALUES ('gateway', $1, 'Primary', true, 'openai_responses', 'https://upstream.example.test', 'test', 3, $2, 'revision')`, owner, key)
}

func readSecretFixtures(t *testing.T, db *Store) []string {
	t.Helper()
	var values []string
	for _, fixture := range secretFixtures() {
		var value string
		query := "SELECT " + fixture.column + " FROM " + fixture.table
		testutil.NoError(t, db.db.QueryRowContext(t.Context(), query).Scan(&value))
		values = append(values, value)
	}
	return values
}

func assertSecretFixturesOpen(t *testing.T, values []string, ring *secretbox.Keyring) {
	t.Helper()
	for i, fixture := range secretFixtures() {
		encoded := values[i]
		if strings.Contains(encoded, fixture.plain) {
			t.Fatalf("%s.%s contains plaintext", fixture.table, fixture.column)
		}
		if fixture.json {
			if err := json.Unmarshal([]byte(encoded), &encoded); err != nil {
				t.Fatalf("%s.%s is not JSON-wrapped: %v", fixture.table, fixture.column, err)
			}
		}
		opened, kid, err := ring.Open(fixture.domain, fixture.identity, fixture.field, encoded)
		if err != nil || string(opened) != fixture.plain || kid != ring.PrimaryKID() {
			t.Fatalf("%s.%s did not round-trip with the primary key: %v", fixture.table, fixture.column, err)
		}
	}
}

func TestSecretsColumnsMatchSchema(t *testing.T) {
	dsn := postgresTestDSN(t)
	db := openTestStore(t, dsn)
	query := `SELECT table_name, column_name, data_type
			FROM information_schema.columns WHERE table_schema = current_schema()`
	rows, err := db.db.QueryContext(t.Context(), query)
	testutil.NoError(t, err)
	defer rows.Close()
	type columnName struct{ table, column string }
	registered := make(map[columnName]bool)
	for _, column := range secretColumns {
		name := columnName{column.Table, column.Column}
		testutil.Requiref(t, !registered[name], "duplicate protected column: %v", name)
		registered[name] = true
	}
	if len(registered) != len(secretFixtures()) {
		t.Fatalf("protected column count = %d, want %d", len(registered), len(secretFixtures()))
	}
	for _, fixture := range secretFixtures() {
		if !registered[columnName{fixture.table, fixture.column}] {
			t.Fatalf("missing protected column: %s.%s", fixture.table, fixture.column)
		}
	}
	seen := make(map[columnName]bool)
	for rows.Next() {
		var name columnName
		var dataType string
		testutil.NoError(t, rows.Scan(&name.table, &name.column, &dataType))
		if registered[name] {
			if !strings.EqualFold(dataType, "text") {
				t.Fatalf("%s.%s type = %s, want TEXT", name.table, name.column, dataType)
			}
			seen[name] = true
		} else if strings.HasSuffix(name.column, "_enc") {
			t.Fatalf("unregistered encrypted column: %v", name)
		}
	}
	testutil.NoError(t, rows.Err())
	for name := range registered {
		testutil.Requiref(t, seen[name], "protected column does not exist: %v", name)
	}
}

func TestSecretsUpgradeAndRotateAllColumns(t *testing.T) {
	dsn := postgresTestDSN(t)
	db := openTestStore(t, dsn)
	owner, _, _ := newStoreConfigDevice(t, db, "pc")
	seedSecretConfigVersion(t, db, 1, secretConfigPlain, secretHashPlain)
	seedSecretConfigState(t, db)
	seedSecretOIDCProvider(t, db, oidcSecretPlain, nil)

	old := configTestRing(t, 1)
	seedSecretApprovalUpstream(t, db, owner, old)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(t.Context(), old))
	original := readSecretFixtures(t, db)
	assertSecretFixturesOpen(t, original, old)

	// Startup with no key reports every protected column, including those
	// with a JSON string wrapper or no _enc suffix.
	err := db.VerifyAndUpgradeSecrets(t.Context(), nil)
	testutil.Requiref(t, errors.Is(err, ErrConfigEncryptionKeyRequired), "startup without the root key: %v", err)
	for _, fixture := range secretFixtures() {
		if !strings.Contains(err.Error(), fixture.table+":"+fixture.column) {
			t.Fatalf("missing no-key diagnostic for %s.%s: %v", fixture.table, fixture.column, err)
		}
	}

	next := configTestRing(t, 2, 1)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(t.Context(), next))
	rotated := readSecretFixtures(t, db)
	assertSecretFixturesOpen(t, rotated, configTestRing(t, 2))
	for i, value := range rotated {
		if value == original[i] {
			t.Fatalf("column %s was not rotated", secretFixtures()[i].column)
		}
	}
	if err := db.VerifyAndUpgradeSecrets(t.Context(), configTestRing(t, 2)); err != nil {
		t.Fatalf("retiring the previous key: %v", err)
	}
	testutil.Require(t, slices.Equal(rotated, readSecretFixtures(t, db)), "startup rewrote ciphertext already using the primary key")

	version, err := db.ConfigVersion(t.Context(), "pc", 1)
	if err != nil || version.Hash != secretHashPlain || version.Content.Terminal.Env["TOKEN"] != "config-secret-value" {
		t.Fatalf("version failed to round-trip after rotating: %v", err)
	}
	state, err := db.ConfigState(t.Context(), "pc")
	if err != nil || state.ReportedHash != reportHashPlain ||
		state.ReportedConfig == nil || state.ReportedConfig.Workspace != "/reported" ||
		state.StartupConfig == nil || state.StartupConfig.Workspace != "/startup" {
		t.Fatalf("effective and startup configuration failed to round-trip after rotating: %v", err)
	}
	mustExec(t, db.db, `UPDATE device_config_versions SET content = $1 WHERE device_id = 'pc'`, secretConfigPlain)
	if _, err := db.ConfigVersion(t.Context(), "pc", 1); !errors.Is(err, ErrConfigEncryption) {
		t.Fatalf("normal read with a ring accepted plaintext: %v", err)
	}
}

func TestSecretsUpgradeRollsBackAcrossBatches(t *testing.T) {
	dsn := postgresTestDSN(t)
	db := openTestStore(t, dsn)
	newStoreConfigDevice(t, db, "pc")
	active := configTestRing(t, 3)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(t.Context(), active))
	missing := configTestRing(t, 4)
	proposed := configTestRing(t, 5, 3)
	const unknownVersion = int64(65)
	const brokenVersion = int64(66)
	for version := int64(1); version < unknownVersion; version++ {
		seedSecretConfigVersion(t, db, version, secretConfigPlain, secretHashPlain)
	}
	seal := func(ring *secretbox.Keyring, version int64, field, plaintext string) string {
		t.Helper()
		identity := fmt.Sprintf("device_config_versions:pc:%d", version)
		ciphertext, err := ring.Seal("device-config", identity, field, []byte(plaintext))
		testutil.NoError(t, err)
		return ciphertext
	}
	// Two columns in the same row share a missing key, and the next row
	// contains a known-key ciphertext authenticated for another record.
	unknownContent := wrapSecretJSON(seal(missing, unknownVersion, "content", secretConfigPlain))
	unknownHash := seal(missing, unknownVersion, "content_hash", secretHashPlain)
	seedSecretConfigVersion(t, db, unknownVersion, unknownContent, unknownHash)
	brokenContent := wrapSecretJSON(seal(active, 1, "content", secretConfigPlain))
	seedSecretConfigVersion(t, db, brokenVersion, brokenContent, secretHashPlain)
	providerSecret, err := missing.Seal("oidc-provider", "oidc_providers:example", "client_secret", []byte(oidcSecretPlain))
	testutil.NoError(t, err)
	seedSecretOIDCProvider(t, db, providerSecret, nil)

	err = db.VerifyAndUpgradeSecrets(t.Context(), proposed)
	var unknown *secretbox.UnknownKeyError
	if !errors.Is(err, ErrConfigEncryption) || !errors.As(err, &unknown) || unknown.KID != missing.PrimaryKID() {
		t.Fatalf("missing key diagnostics: %v", err)
	}
	sanitized := SanitizeDBError("startup", fmt.Errorf("%s: %w", secretConfigPlain, err))
	testutil.Require(t, sanitized.Error() == "startup: "+err.Error(), "startup lost verified diagnostics or disclosed protected configuration")
	for _, want := range []string{
		"device_config_versions: 1 affected rows",
		"oidc_providers: 1 affected rows",
		"device_config_versions:content: 1 affected rows",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in diagnostics: %v", want, err)
		}
	}
	for _, sensitive := range []string{"config-secret-value", oidcSecretPlain, unknownContent, brokenContent, providerSecret, "example"} {
		testutil.Require(t, !strings.Contains(err.Error(), sensitive), "verification error disclosed a record identifier or secret")
	}
	var first string
	testutil.NoError(t, db.db.QueryRowContext(t.Context(), `SELECT content FROM device_config_versions WHERE config_version = 1`).Scan(&first))
	testutil.Require(t, first == secretConfigPlain, "a failed later batch changed an earlier batch")
	testutil.Require(t, db.secretRing.Load() == active, "a failed verification published the proposed keyring")

	mustExec(t, db.db, `UPDATE device_config_versions SET content = $1 WHERE config_version = $2`,
		wrapSecretJSON(seal(active, brokenVersion, "content", secretConfigPlain)), brokenVersion)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(t.Context(), configTestRing(t, 5, 3, 4)))
	if err := db.VerifyAndUpgradeSecrets(t.Context(), configTestRing(t, 5)); err != nil {
		t.Fatalf("retiring both previous roots after a multipage upgrade: %v", err)
	}
	version, err := db.ConfigVersion(t.Context(), "pc", brokenVersion)
	if err != nil || version.Content.Terminal.Env["TOKEN"] != "config-secret-value" {
		t.Fatalf("version after the first page failed to round-trip: %v", err)
	}
}

func TestSecretsPlaintextWithoutKey(t *testing.T) {
	dsn := postgresTestDSN(t)
	db := openTestStore(t, dsn)
	newStoreConfigDevice(t, db, "pc")
	seedSecretConfigVersion(t, db, 1, nonsecretConfigRaw, secretHashPlain)
	seedSecretConfigState(t, db)
	seedSecretOIDCProvider(t, db, nil, "EXAMPLE_OIDC_SECRET")
	if err := db.VerifyAndUpgradeSecrets(t.Context(), nil); err != nil {
		t.Fatalf("startup with only nonsecret plaintext: %v", err)
	}

	for _, tc := range []struct {
		table, column string
		safe, secret  string
	}{
		{"device_config_versions", "content", nonsecretConfigRaw, secretConfigPlain},
		{"device_config_state", "reported_config", reportedConfig, `{"terminal":{"env":{"TOKEN":{"ref":"unsafe-literal"}}}}`},
		{"device_config_state", "startup_config", startupConfig, `{"terminal":{"env":{"TOKEN":{"hash":"unsafe-literal"}}}}`},
	} {
		t.Run(tc.column, func(t *testing.T) {
			query := "UPDATE " + tc.table + " SET " + tc.column + " = $1"
			mustExec(t, db.db, query, tc.secret)
			err := db.VerifyAndUpgradeSecrets(t.Context(), nil)
			if !errors.Is(err, ErrConfigEncryptionKeyRequired) || !strings.Contains(err.Error(), tc.table+":"+tc.column) {
				t.Fatalf("startup with a literal secret and no key: %v", err)
			}
			mustExec(t, db.db, query, tc.safe)
		})
	}
	mustExec(t, db.db, `UPDATE oidc_providers SET client_secret_enc = $1, client_secret_env = NULL`, oidcSecretPlain)
	err := db.VerifyAndUpgradeSecrets(t.Context(), nil)
	if !errors.Is(err, ErrConfigEncryptionKeyRequired) || !strings.Contains(err.Error(), "oidc_providers:client_secret_enc") {
		t.Fatalf("startup with a literal OIDC client secret and no key: %v", err)
	}
}

func TestSecretsPublishConfigWithoutKey(t *testing.T) {
	dsn := postgresTestDSN(t)
	db := openTestStore(t, dsn)
	_, _, actor := newStoreConfigDevice(t, db, "pc")
	publish := func(env map[string]string) (ConfigVersion, error) {
		return db.PublishConfigVersion(t.Context(), testDeviceRef(t, db, "pc"), 0, 0, NewConfigVersion{
			Schema:  config.ManagedSchema,
			Content: config.ManagedConfig{Workspace: "/w", Terminal: config.TerminalConfig{Env: env}},
			Source:  ConfigSourcePublished,
		}, actor)
	}
	for _, value := range []string{"config-secret-value", "", "prefix-${env:SOURCE}"} {
		if _, err := publish(map[string]string{"TOKEN": value}); !errors.Is(err, ErrConfigEncryptionKeyRequired) {
			t.Fatalf("publication accepted a literal value with no key: %v", err)
		}
	}
	version, err := publish(map[string]string{"http_proxy": "${env:LOWER}", "HTTP_PROXY": "${env:UPPER}"})
	testutil.Requiref(t, err == nil, "publication with pure references failed: %v", err)
	got, err := db.ConfigVersion(t.Context(), "pc", version.Version)
	if err != nil || got.Content.Terminal.Env["http_proxy"] != "${env:LOWER}" ||
		got.Content.Terminal.Env["HTTP_PROXY"] != "${env:UPPER}" {
		t.Fatalf("pure references and environment name case did not round-trip: %v", err)
	}
}
