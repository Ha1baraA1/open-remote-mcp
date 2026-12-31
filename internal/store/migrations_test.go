package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/jackc/pgx/v5/pgconn"
)

func openRawSchemaDB(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func schemaColumn(t *testing.T, s *Store, table, column string) (string, bool, bool) {
	t.Helper()
	var typ string
	var notNull, hasDefault bool
	query := `SELECT format_type(a.atttypid, a.atttypmod), a.attnotnull, a.atthasdef FROM pg_attribute a
			WHERE a.attrelid = to_regclass($1) AND a.attname = $2 AND a.attnum > 0 AND NOT a.attisdropped`
	if err := s.db.QueryRowContext(t.Context(), query, table, column).Scan(&typ, &notNull, &hasDefault); err != nil {
		t.Fatalf("inspect %s.%s: %v", table, column, err)
	}
	return typ, notNull, hasDefault
}

func assertDispatchClaimColumn(t *testing.T, s *Store) {
	t.Helper()
	typ, notNull, hasDefault := schemaColumn(t, s, "tool_jobs", "dispatch_claim_id")
	if !strings.EqualFold(typ, "text") || notNull || hasDefault {
		t.Fatalf("dispatch claim column must be nullable TEXT with no default: type=%q not_null=%v has_default=%v", typ, notNull, hasDefault)
	}
}

func assertJSONTextColumns(t *testing.T, s *Store) {
	t.Helper()
	for _, tc := range []struct{ table, column string }{
		{"tool_call_history", "result_json"},
		{"tool_jobs", "args_json"},
		{"tool_jobs", "args_preview_json"},
		{"tool_jobs", "args_shape_json"},
		{"tool_jobs", "approval_scope_json"},
		{"tool_jobs", "result_json"},
		{"devices", "allowed_roots_json"},
		{"devices", "capabilities_json"},
		{"device_config_versions", "content"},
		{"device_config_state", "reported_config"},
		{"oidc_providers", "scopes"},
		{"oauth_clients", "redirect_uris"},
		{"access_tokens", "device_scope"},
		{"oauth_auth_codes", "device_scope"},
		{"oauth_grants", "device_scope"},
	} {
		typ, notNull, hasDefault := schemaColumn(t, s, tc.table, tc.column)
		if !strings.EqualFold(typ, "text") {
			t.Errorf("%s.%s type = %s, want TEXT", tc.table, tc.column, typ)
		}
		if tc.column == "device_scope" && (!notNull || hasDefault) {
			t.Errorf("%s.%s must be NOT NULL with no DEFAULT: not_null=%v has_default=%v", tc.table, tc.column, notNull, hasDefault)
		}
	}
}

func assertInitialMigration(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var count int
	var initial, targetSummary, syncCallResult int64
	err := db.QueryRowContext(t.Context(), `SELECT COUNT(*),
		MAX(applied_at) FILTER (WHERE version = 1 AND migration = 'initial'),
		MAX(applied_at) FILTER (WHERE version = 2 AND migration = 'execution_target_summary'),
		MAX(applied_at) FILTER (WHERE version = 3 AND migration = 'sync_call_result')
		FROM schema_migrations`).Scan(&count, &initial, &targetSummary, &syncCallResult)
	if err != nil || count != 3 || initial <= 0 || targetSummary <= 0 || syncCallResult <= 0 {
		t.Fatalf("migration markers = %d, initial = %d, execution_target_summary = %d, sync_call_result = %d: %v",
			count, initial, targetSummary, syncCallResult, err)
	}
	return initial
}

func TestSchemaFreshAndReopen(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	s, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	for _, table := range []string{
		"users", "oidc_providers", "user_oidc_identities", "oidc_auth_flows", "password_reset_tokens",
		"devices", "device_output_redaction", "user_contexts", "device_contexts", "device_review_rules", "access_tokens", "tool_call_history", "tool_jobs", "job_submission_keys", "console_sessions", "oauth_auth_flows", "oauth_auth_codes",
		"oauth_refresh_tokens", "oauth_grants", "oauth_clients", "oauth_cimd_metadata", "tool_policies",
		"device_config_versions", "device_config_state", "approval_upstream", "approval_rule_set", "tool_approvals",
	} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("fresh %s count = %d: %v", table, count, err)
		}
	}
	appliedAt := assertInitialMigration(t, s.db)
	assertDispatchClaimColumn(t, s)
	assertJSONTextColumns(t, s)
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM system_state WHERE key IN ('token_epoch', 'paused', 'allow_self_registration') AND value = '0'`).Scan(&count); err != nil || count != 3 {
		t.Fatalf("initial state keys = %d: %v", count, err)
	}
	mustExec(t, s.db, `INSERT INTO oauth_clients
		(client_id,client_secret_hash,client_name,redirect_uris,token_endpoint_auth_method,grant_types,is_static,created_at)
		VALUES ('client','','Client','["https://client.example/callback"]','none','["authorization_code"]',FALSE,1)`)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO oauth_auth_flows
		(id,client_id,redirect_uri,state,code_challenge,scope,resource,binding_hash,phase,created_at,expires_at)
		VALUES ('local-1','client','https://client.example/callback','','challenge','','','binding','login',1,2),
		       ('local-2','client','https://client.example/callback','','challenge','','','binding','login',1,2)`); err != nil {
		t.Fatalf("create local OAuth flows with nullable OIDC fields: %v", err)
	}
	admin := bootstrapTestAdmin(t, s)
	if _, err := s.CreateDeviceOwned(ctx, "agent", "Persistent Agent", admin.ID); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, s.SetSelfRegistrationEnabled(ctx, true))
	testutil.NoError(t, s.Close())
	reopened, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer reopened.Close()
	if reopenedAt := assertInitialMigration(t, reopened.db); reopenedAt != appliedAt {
		t.Fatalf("reopen changed the initial migration timestamp: got %d, want %d", reopenedAt, appliedAt)
	}
	if d, err := reopened.DeviceOwned(ctx, "agent", admin.ID); err != nil || d.Description != "Persistent Agent" {
		t.Fatalf("reopen lost the owned device: %v", err)
	}
	if enabled, err := reopened.SelfRegistrationEnabled(ctx); err != nil || !enabled {
		t.Fatalf("reopen reset self-registration: %v", err)
	}
}

func TestUnversionedSchemaRejected(t *testing.T) {
	for _, tc := range []struct {
		table, kind       string
		emptyVersionTable bool
	}{
		{table: "devices", kind: "table"},
		{table: "tool_call_history", kind: "table"},
		{table: "user_contexts", kind: "table"},
		{table: "device_contexts", kind: "view"},
		{table: "device_review_rules", kind: "table"},
		{table: "system_state", kind: "table", emptyVersionTable: true},
		{table: "device_config_versions", kind: "table"},
		{table: "device_config_versions", kind: "view", emptyVersionTable: true},
		{table: "device_config_state", kind: "table", emptyVersionTable: true},
		{table: "device_config_state", kind: "view"},
		{table: "approval_upstream", kind: "table"},
		{table: "approval_rule_set", kind: "table"},
		{table: "tool_approvals", kind: "table"},
	} {
		t.Run(tc.table+"/"+tc.kind, func(t *testing.T) {
			dsn := postgresTestDSN(t)
			ctx := t.Context()
			raw := openRawSchemaDB(t, dsn)
			source := tc.table
			if tc.kind == "view" {
				source = "legacy_config_data"
			}
			mustExec(t, raw, `CREATE TABLE `+source+` (payload TEXT NOT NULL)`)
			mustExec(t, raw, `INSERT INTO `+source+` VALUES ('retained')`)
			if tc.kind == "view" {
				mustExec(t, raw, `CREATE VIEW `+tc.table+` AS SELECT payload FROM `+source)
			}
			if tc.emptyVersionTable {
				mustExec(t, raw, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, migration TEXT NOT NULL, applied_at BIGINT NOT NULL)`)
			}
			if reopened, err := Open(ctx, dsn); !errors.Is(err, ErrIncompatibleSchema) || !strings.Contains(err.Error(), tc.table) {
				if reopened != nil {
					_ = reopened.Close()
				}
				t.Fatalf("legacy schema must produce an actionable error for %s: %v", tc.table, err)
			}
			var payload string
			if err := raw.QueryRowContext(ctx, `SELECT payload FROM `+tc.table).Scan(&payload); err != nil || payload != "retained" {
				t.Fatalf("startup modified legacy data: %v", err)
			}
			var count int
			testutil.Require(t, raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count) != nil, "startup partially applied the baseline")
			err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count)
			if tc.emptyVersionTable && (err != nil || count != 0) || !tc.emptyVersionTable && err == nil {
				t.Fatalf("startup changed the legacy version marker: count = %d: %v", count, err)
			}
		})
	}
}

func TestInitialMigrationRollsBackOnDDLFailure(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	raw := openRawSchemaDB(t, dsn)
	mustExec(t, raw, `CREATE TABLE existing_records (payload TEXT NOT NULL)`)
	mustExec(t, raw, `CREATE INDEX tool_jobs_active_idx ON existing_records (payload)`)
	if s, err := Open(ctx, dsn); err == nil {
		_ = s.Close()
		t.Fatal("initialization succeeded despite a conflicting index")
	}
	for _, table := range []string{"schema_migrations", "users"} {
		var count int
		if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&count); err == nil {
			t.Fatalf("failed initialization left the %s table behind", table)
		}
	}
	mustExec(t, raw, `DROP INDEX tool_jobs_active_idx`)
	s, err := Open(ctx, dsn)
	testutil.Requiref(t, err == nil, "retry initialization after removing the conflict: %v", err)
	defer s.Close()
	assertInitialMigration(t, s.db)
}

func TestSchemaVersionGuard(t *testing.T) {
	type testCase struct {
		name      string
		versions  []int
		migration string
		legacy    bool
	}
	tests := []testCase{
		{name: "two_column_layout", versions: []int{1}, legacy: true},
		{name: "zero_version", versions: []int{0}, migration: "initial"},
		{name: "future_version", versions: []int{2}, migration: "future"},
		{name: "missing_initial", versions: []int{2}, migration: "initial"},
		{name: "unknown_migration", versions: []int{1}, migration: "unknown"},
		{name: "extra_version", versions: []int{1, 2}, migration: "initial"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dsn := postgresTestDSN(t)
			ctx := t.Context()
			raw := openRawSchemaDB(t, dsn)
			if tc.legacy {
				mustExec(t, raw, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at BIGINT NOT NULL)`)
			} else {
				mustExec(t, raw, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, migration TEXT NOT NULL, applied_at BIGINT NOT NULL)`)
			}
			for i, version := range tc.versions {
				if tc.legacy {
					mustExec(t, raw, `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`, version, i+1)
				} else {
					mustExec(t, raw, `INSERT INTO schema_migrations (version, migration, applied_at) VALUES ($1, $2, $3)`, version, tc.migration, i+1)
				}
			}
			mustExec(t, raw, `CREATE TABLE tool_jobs (job_id TEXT PRIMARY KEY, args_json TEXT NOT NULL)`)
			const legacyArgs = `{"path":"notes.txt"}`
			mustExec(t, raw, `INSERT INTO tool_jobs (job_id, args_json) VALUES ('legacy-job', $1)`, legacyArgs)

			s, err := Open(ctx, dsn)
			if s != nil {
				_ = s.Close()
			}
			testutil.Requiref(t, errors.Is(err, ErrIncompatibleSchema), "expected incompatible schema error, got %v", err)
			var count int
			if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil || count != len(tc.versions) {
				t.Fatalf("startup changed the marker count: %d, %v", count, err)
			}
			for i, version := range tc.versions {
				var appliedAt int
				if err := raw.QueryRowContext(ctx, `SELECT applied_at FROM schema_migrations WHERE version = $1`, version).Scan(&appliedAt); err != nil || appliedAt != i+1 {
					t.Fatalf("startup changed marker %d: applied_at = %d, %v", version, appliedAt, err)
				}
			}
			var args string
			if err := raw.QueryRowContext(ctx, `SELECT args_json FROM tool_jobs WHERE job_id = 'legacy-job'`).Scan(&args); err != nil || args != legacyArgs {
				t.Fatalf("startup changed legacy job: args = %q, %v", args, err)
			}
			if err := raw.QueryRowContext(ctx, `SELECT dispatch_claim_id FROM tool_jobs`).Scan(new(sql.NullString)); err == nil {
				t.Fatal("startup added the dispatch claim column")
			}
			testutil.Require(t, raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count) != nil, "startup partially applied the baseline")
		})
	}
}

func TestResourceOwnerConstraints(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	owner := bootstrapTestAdmin(t, s)
	for _, tc := range []struct {
		table, insert string
	}{
		{"devices", `INSERT INTO devices (id,owner_user_id,description,token_hash,enabled,workspace,shell,created_at,updated_at)
			VALUES ('agent',$1,'Agent','hash',TRUE,'','',1,1)`},
		{"access_tokens", `INSERT INTO access_tokens (token_id,owner_user_id,token_hash,grant_id,name,device_scope,token_epoch,created_at)
			VALUES ('pat',$1,'hash','pat:grant','PAT','{"mode":"all","devices":{}}',0,1)`},
		{"tool_call_history", `INSERT INTO tool_call_history (call_id,owner_user_id,tool_name,auth_type,grant_id,client_id,request_id,duration_ms,created_at,expires_at)
			VALUES ('call_1',$1,'ping','oauth','grant','client','request',1,1,2)`},
		{"tool_jobs", `INSERT INTO tool_jobs (job_id,owner_user_id,device_id,tool_name,args_json,args_bytes,status,
			auth_type,grant_id,client_id,token_epoch,user_epoch,request_id,device_token_hash,timeout_seconds,created_at,expires_at)
			VALUES ('job',$1,'agent','read_file','{}',2,'succeeded','oauth','grant','client',0,1,'request','hash',60,1,2)`},
		{"tool_approvals", `INSERT INTO tool_approvals (id,owner_user_id,device_id,tool_name,client_id,request_id,created_at,human_timeout_seconds)
			VALUES ('call_1',$1,'agent','read_file','client','request',1,60)`},
		{"approval_upstream", `INSERT INTO approval_upstream (id,owner_user_id,name,active,protocol,base_url,model,timeout_seconds,revision)
			VALUES ('gateway',$1,'Primary',true,'openai_responses','https://example.test','model',3,'rev')`},
		{"device_contexts", `INSERT INTO device_contexts (device_id,owner_user_id,generation,context,updated_at)
			VALUES ('agent',$1,'generation','Context',1)`},
		{"device_review_rules", `INSERT INTO device_review_rules (device_id,owner_user_id,generation,revision,instructions,updated_at)
			VALUES ('agent',$1,'generation','rev','Escalate writes',1)`},
	} {
		t.Run(tc.table, func(t *testing.T) {
			_, err := s.db.ExecContext(ctx, tc.insert, nil)
			assertPostgresConstraint(t, err, "23502")
			_, err = s.db.ExecContext(ctx, tc.insert, "usr_absent")
			assertPostgresConstraint(t, err, "23503")
			mustExec(t, s.db, tc.insert, owner.ID)
			_, err = s.db.ExecContext(ctx, `UPDATE `+tc.table+` SET owner_user_id = NULL`)
			assertPostgresConstraint(t, err, "23502")
		})
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO user_contexts (user_id, instructions, updated_at) VALUES ($1, 'Instructions', 1)`, "usr_absent"); err == nil {
		t.Fatal("user_contexts accepted a missing user")
	} else {
		assertPostgresConstraint(t, err, "23503")
	}
	mustExec(t, s.db, `INSERT INTO user_contexts (user_id, instructions, updated_at) VALUES ($1, 'Instructions', 1)`, owner.ID)
	var epoch int
	if err := s.db.QueryRowContext(ctx, `SELECT user_epoch FROM access_tokens WHERE token_id = 'pat'`).Scan(&epoch); err != nil || epoch != 1 {
		t.Fatalf("PAT user_epoch default = %d: %v", epoch, err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT subject FROM access_tokens`).Scan(new(string)); err == nil {
		t.Fatal("PAT schema still has a legacy subject column")
	}
}

func TestMigrateV1ToV2ExecutionTargetSummary(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	s, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	owner := bootstrapTestAdmin(t, s)
	mustExec(t, s.db, `INSERT INTO devices (id,owner_user_id,description,token_hash,enabled,workspace,shell,created_at,updated_at)
		VALUES ('agent',$1,'Agent','hash',TRUE,'','',1,1)`, owner.ID)
	mustExec(t, s.db, `INSERT INTO tool_call_history (call_id,owner_user_id,device_id,tool_name,auth_type,grant_id,client_id,request_id,duration_ms,created_at,expires_at)
		VALUES ('call_v1',$1,'agent','run_command','oauth','grant','client','req',12,10,100)`, owner.ID)
	mustExec(t, s.db, `INSERT INTO tool_jobs (job_id,owner_user_id,device_id,tool_name,args_json,args_bytes,status,
		auth_type,grant_id,client_id,token_epoch,user_epoch,request_id,device_token_hash,timeout_seconds,created_at,expires_at)
		VALUES ('job_v1',$1,'agent','read_file','{}',2,'succeeded','oauth','grant','client',0,1,'req','hash',60,10,100)`, owner.ID)
	// Simulate a pre-002 v1 schema snapshot and verify Open upgrades it through v3 in place.
	mustExec(t, s.db, `ALTER TABLE tool_call_history DROP COLUMN result_json, DROP COLUMN result_bytes`)
	mustExec(t, s.db, `ALTER TABLE tool_call_history DROP COLUMN target_summary`)
	mustExec(t, s.db, `ALTER TABLE tool_jobs DROP COLUMN target_summary`)
	mustExec(t, s.db, `DELETE FROM schema_migrations WHERE version IN (2, 3)`)
	testutil.NoError(t, s.Close())

	upgraded, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer upgraded.Close()
	assertInitialMigration(t, upgraded.db)

	var callSummary, jobSummary string
	var callResult sql.NullString
	var callResultBytes int64
	testutil.NoError(t, upgraded.db.QueryRowContext(ctx, `SELECT target_summary, result_json, result_bytes FROM tool_call_history WHERE call_id = 'call_v1'`).Scan(&callSummary, &callResult, &callResultBytes))
	testutil.NoError(t, upgraded.db.QueryRowContext(ctx, `SELECT target_summary FROM tool_jobs WHERE job_id = 'job_v1'`).Scan(&jobSummary))
	if callSummary != "" || jobSummary != "" || callResult.Valid || callResultBytes != 0 {
		t.Fatalf("expected clean defaults on pre-existing v1 rows, got call=%q job=%q result=%+v bytes=%d",
			callSummary, jobSummary, callResult, callResultBytes)
	}
	mustExec(t, upgraded.db, `UPDATE tool_call_history SET target_summary = $1 WHERE call_id = 'call_v1'`, strings.Repeat("x", 4096))
	_, err = upgraded.db.ExecContext(ctx, `UPDATE tool_call_history SET target_summary = $1 WHERE call_id = 'call_v1'`, strings.Repeat("x", 16385))
	assertPostgresConstraint(t, err, "23514")
	_, err = upgraded.db.ExecContext(ctx, `UPDATE tool_call_history SET result_bytes = -1 WHERE call_id = 'call_v1'`)
	assertPostgresConstraint(t, err, "23514")
	_, err = upgraded.db.ExecContext(ctx, `UPDATE tool_jobs SET target_summary = $1 WHERE job_id = 'job_v1'`, strings.Repeat("x", 16385))
	assertPostgresConstraint(t, err, "23514")
}

func assertPostgresConstraint(t *testing.T, err error, pgCode string) {
	t.Helper()
	var pgErr *pgconn.PgError
	testutil.Requiref(t, errors.As(err, &pgErr) && pgErr.Code == pgCode, "expected PostgreSQL constraint %s: %v", pgCode, err)
}

func TestOIDCProviderSchemaConstraints(t *testing.T) {
	s := postgresTestStore(t)
	for _, tc := range []struct {
		id       string
		enc, env any
	}{
		{"Invalid-ID", nil, "ENV"}, {"-invalid", nil, "ENV"}, {strings.Repeat("a", 33), nil, "ENV"},
		{"empty-env", nil, ""}, {"empty-enc", "", nil}, {"both", "encrypted", "ENV"}, {"neither", nil, nil},
	} {
		_, err := s.db.ExecContext(t.Context(), `INSERT INTO oidc_providers (provider_id,display_name,issuer,client_id,client_secret_enc,client_secret_env,created_at,updated_at) VALUES ($1,'Provider','https://example.test','client',$2,$3,1,1)`, tc.id, tc.enc, tc.env)
		if err == nil {
			t.Errorf("invalid provider accepted: %+v", tc)
		}
	}
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO oidc_providers (provider_id,display_name,issuer,client_id,client_secret_env,created_at,updated_at) VALUES ('sso','Provider','https://example.test','client','REMOTE_MCP_OIDC_SECRET_TEST',1,1)`); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalSchemaConstraints(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	for _, values := range []string{
		"('*','read_file','auto','',NULL,NULL)",
		"('*','read_file','ask','allow',NULL,NULL)",
		"('*','session_send','auto','deny',NULL,NULL)",
		"('agent','session_send','auto','allow',NULL,NULL)",
		"('agent','read_file','allow','',30,NULL)",
		"('agent','read_file','','',NULL,NULL)",
		"('*','read_file','','',30,NULL)",
		"('*','read_file','ask','',91,NULL)",
		"('agent','read_file','ask','',NULL,86401)",
		"('*','cap.k3s_logs','ask','',NULL,NULL)",
	} {
		_, err := s.db.ExecContext(ctx, `INSERT INTO tool_policies
			(device_id,tool_name,mode,on_timeout,sync_human_timeout_seconds,async_human_timeout_seconds) VALUES `+values)
		assertPostgresConstraint(t, err, "23514")
	}
	mustExec(t, s.db, `INSERT INTO tool_policies
		(device_id,tool_name,mode,on_timeout,sync_human_timeout_seconds,async_human_timeout_seconds)
		VALUES ('*','read_file','auto','allow',90,86400), ('agent','read_file','','',1,NULL),
		('*','run_command','auto','deny',NULL,NULL), ('agent','run_command','auto','allow',30,600),
		('agent','cap.k3s_logs','auto','deny',NULL,NULL)`)
}

func TestApprovalUpstreamConstraints(t *testing.T) {
	s := postgresTestStore(t)
	mustExec(t, s.db, `INSERT INTO users (user_id,display_name,role,status,created_at,updated_at)
		VALUES ('a','A','user','active',1,1), ('b','B','user','active',1,1)`)
	const insert = `INSERT INTO approval_upstream (id,owner_user_id,name,active,protocol,base_url,model,timeout_seconds,revision)
		VALUES ($1,$2,$3,$4,$5,'https://example.test','model',$6,'rev')`
	mustExec(t, s.db, insert, "a1", "a", "Primary", true, "openai_responses", 1)
	mustExec(t, s.db, insert, "a2", "a", "Backup", false, "openai_chat_completions", 3)
	mustExec(t, s.db, insert, "b1", "b", "Primary", true, "anthropic_messages", 15)
	mustExec(t, s.db, `INSERT INTO approval_rule_set (owner_user_id,id,name,instructions,revision)
		VALUES ('a','rules','Rules','Review writes','rev')`)
	mustExec(t, s.db, `UPDATE approval_upstream SET rule_set_id = 'rules' WHERE id = 'a1'`)
	_, err := s.db.ExecContext(t.Context(), `UPDATE approval_upstream SET rule_set_id = 'rules' WHERE id = 'b1'`)
	assertPostgresConstraint(t, err, "23503")
	_, err = s.db.ExecContext(t.Context(), `DELETE FROM approval_rule_set WHERE owner_user_id = 'a' AND id = 'rules'`)
	assertPostgresConstraint(t, err, "23503")
	for _, tc := range []struct {
		id, owner, name string
		active          bool
		protocol        string
		timeout         int
		code            string
	}{
		{"new", "a", "New", true, "openai_responses", 1, "23505"},
		{"new", "a", "Backup", false, "openai_responses", 1, "23505"},
		{"", "a", "New", false, "openai_responses", 1, "23514"},
		{"new", "a", "", false, "openai_responses", 1, "23514"},
		{"new", "a", "New", false, "unknown", 1, "23514"},
		{"new", "a", "New", false, "anthropic_messages", 16, "23514"},
	} {
		_, err := s.db.ExecContext(t.Context(), insert, tc.id, tc.owner, tc.name, tc.active, tc.protocol, tc.timeout)
		assertPostgresConstraint(t, err, tc.code)
	}
}
