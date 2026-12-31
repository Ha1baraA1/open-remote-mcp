package schema

import (
	"context"
	"database/sql"
	"time"
)

func initializeBaseline(ctx context.Context, tx *sql.Tx, now time.Time) error {
	for _, statement := range initialSchema() {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO system_state (key, value, updated_at) VALUES
		('token_epoch', '0', $1), ('paused', '0', $1), ('allow_self_registration', '0', $1)`, now.UnixNano()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, migration, applied_at) VALUES (1, $1, $2)`,
		migrations[0], now.UnixNano())
	return err
}

func initialSchema() []string {
	// Subtract the permitted alphabet with SQL functions shared by both engines.
	providerChars := "provider_id"
	for _, char := range "abcdefghijklmnopqrstuvwxyz0123456789-" {
		providerChars = "replace(" + providerChars + ", '" + string(char) + "', '')"
	}
	return []string{
		`CREATE TABLE users (
			user_id TEXT PRIMARY KEY, username TEXT, username_normalized TEXT UNIQUE,
			display_name TEXT NOT NULL, password_hash TEXT,
			role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
			status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
			session_epoch BIGINT NOT NULL DEFAULT 1, token_epoch BIGINT NOT NULL DEFAULT 1,
			proxy_username TEXT, proxy_username_normalized TEXT UNIQUE,
			created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL, disabled_at BIGINT
		)`,
		`CREATE TABLE oidc_providers (
			provider_id TEXT PRIMARY KEY CHECK (length(provider_id) BETWEEN 1 AND 32
				AND substr(provider_id, 1, 1) <> '-' AND length(` + providerChars + `) = 0), display_name TEXT NOT NULL, issuer TEXT NOT NULL, client_id TEXT NOT NULL,
			client_secret_enc TEXT, client_secret_env TEXT,
			scopes TEXT NOT NULL DEFAULT '["openid"]',
			groups_claim TEXT NOT NULL DEFAULT 'groups', username_claim TEXT NOT NULL DEFAULT 'preferred_username',
			allowed_groups TEXT NOT NULL DEFAULT '[]',
			allowed_emails TEXT NOT NULL DEFAULT '[]',
			enabled BOOLEAN NOT NULL DEFAULT TRUE, enabled_for_console BOOLEAN NOT NULL DEFAULT TRUE,
			enabled_for_oauth BOOLEAN NOT NULL DEFAULT TRUE, allow_signup BOOLEAN NOT NULL DEFAULT FALSE,
			config_version BIGINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL,
			CHECK ((client_secret_enc IS NOT NULL AND client_secret_enc <> '' AND client_secret_env IS NULL) OR
			       (client_secret_enc IS NULL AND client_secret_env IS NOT NULL AND client_secret_env <> ''))
		)`,
		`CREATE TABLE user_oidc_identities (
			issuer TEXT NOT NULL, subject TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(user_id),
			provider_id TEXT NOT NULL REFERENCES oidc_providers(provider_id), email TEXT NOT NULL DEFAULT '',
			display_name TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, last_login_at BIGINT,
			console_login_version BIGINT CHECK (console_login_version > 0),
			PRIMARY KEY (issuer, subject)
		)`,
		`CREATE TABLE oidc_auth_flows (
			flow_id TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('login', 'bind', 'reauth')),
			provider_id TEXT NOT NULL REFERENCES oidc_providers(provider_id), user_id TEXT REFERENCES users(user_id),
			session_hash TEXT, browser_binding_hash TEXT NOT NULL, state TEXT NOT NULL UNIQUE, nonce TEXT NOT NULL,
			pkce_verifier TEXT NOT NULL, next_path TEXT NOT NULL DEFAULT '/devices',
			provider_version BIGINT NOT NULL, user_session_epoch BIGINT,
			created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL
		)`,
		`CREATE TABLE password_reset_tokens (
			token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(user_id),
			purpose TEXT NOT NULL CHECK (purpose IN ('activate', 'reset')), created_by TEXT NOT NULL,
			created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, used_at BIGINT
		)`,
		`CREATE TABLE console_sessions (
			session_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(user_id),
			auth_method TEXT NOT NULL CHECK (auth_method IN ('password', 'oidc')),
			session_epoch BIGINT NOT NULL, reauthenticated_at BIGINT NOT NULL,
			created_at BIGINT NOT NULL, last_seen_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, revoked_at BIGINT
		)`,
		`CREATE TABLE devices (
			id                  TEXT PRIMARY KEY,
			generation          TEXT NOT NULL DEFAULT '',
			owner_user_id       TEXT NOT NULL REFERENCES users(user_id),
			description         TEXT NOT NULL,
			token_hash          TEXT NOT NULL UNIQUE,
			enabled             BOOLEAN NOT NULL,
			mcp_hidden          BOOLEAN NOT NULL DEFAULT FALSE,
			workspace           TEXT NOT NULL DEFAULT '',
			shell               TEXT NOT NULL DEFAULT '',
			allowed_roots_json  TEXT NOT NULL DEFAULT '[]',
			disabled_tools_json TEXT NOT NULL DEFAULT '[]',
			ask_tools_json      TEXT NOT NULL DEFAULT '[]',
			capabilities_json   TEXT NOT NULL DEFAULT '[]',
			agent_info_json     TEXT,
			agent_update_json   TEXT,
			host_env_json       TEXT,
			last_seen_at        BIGINT,
			created_at          BIGINT NOT NULL,
			updated_at          BIGINT NOT NULL
		)`,
		`CREATE TABLE device_output_redaction (
			device_id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL REFERENCES users(user_id),
			generation TEXT NOT NULL, settings_json TEXT NOT NULL
		)`,
		`CREATE TABLE user_contexts (
			user_id TEXT PRIMARY KEY REFERENCES users(user_id),
			instructions TEXT NOT NULL, updated_at BIGINT NOT NULL
		)`,
		`CREATE TABLE device_contexts (
			device_id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL REFERENCES users(user_id),
			generation TEXT NOT NULL, context TEXT NOT NULL, updated_at BIGINT NOT NULL
		)`,
		`CREATE TABLE device_review_rules (
			device_id     TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
			owner_user_id TEXT NOT NULL REFERENCES users(user_id),
			generation    TEXT NOT NULL,
			revision      TEXT NOT NULL,
			instructions  TEXT NOT NULL CHECK (
				char_length(instructions) BETWEEN 1 AND 500
				AND instructions ~ '[^[:space:]]'
			),
			updated_at    BIGINT NOT NULL
		)`,
		`CREATE TABLE device_config_versions (
			device_id           TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			config_version      BIGINT NOT NULL CHECK (config_version > 0),
			config_schema       INTEGER NOT NULL CHECK (config_schema > 0),
			content             TEXT NOT NULL,
			content_hash        TEXT NOT NULL,
			env_origins_json    TEXT NOT NULL,
			change_summary_json TEXT NOT NULL,
			source              TEXT NOT NULL CHECK (source IN ('published', 'rollback', 'adopted')),
			source_version      BIGINT NOT NULL DEFAULT 0 CHECK ((source = 'rollback') = (source_version > 0)),
			created_by          TEXT NOT NULL REFERENCES users(user_id),
			created_at          BIGINT NOT NULL,
			PRIMARY KEY (device_id, config_version)
		)`,
		`CREATE TABLE device_config_state (
			device_id               TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,

			desired_version         BIGINT NOT NULL DEFAULT 0 CHECK (desired_version >= 0),
			desired_base_hash       TEXT NOT NULL DEFAULT '',

			applied_version         BIGINT NOT NULL DEFAULT 0 CHECK (applied_version >= 0),
			reported_version        BIGINT NOT NULL DEFAULT 0 CHECK (reported_version >= 0),
			reported_hash           TEXT NOT NULL DEFAULT '',
			reported_config         TEXT,
			startup_config          TEXT,
			managed_state           TEXT NOT NULL DEFAULT '' CHECK (managed_state IN ('', 'ok', 'absent', 'reset', 'ignored', 'incompatible')),
			degraded_json           TEXT,
			fallbacks_json          TEXT NOT NULL DEFAULT '[]',
			capabilities_json       TEXT,
			local_restrictions_json TEXT,
			reported_at             BIGINT,

			isolated_paths_json     TEXT NOT NULL DEFAULT '[]',

			attempt_version         BIGINT NOT NULL DEFAULT 0 CHECK (attempt_version >= 0),
			attempt_state           TEXT NOT NULL DEFAULT '' CHECK (attempt_state IN ('', 'sent', 'rejected', 'conflict')),
			attempt_error_json      TEXT NOT NULL DEFAULT '',
			attempt_at              BIGINT,

			state_revision          BIGINT NOT NULL DEFAULT 0 CHECK (state_revision >= 0)
		)`,
		`CREATE TABLE tool_policies (
			device_id                   TEXT NOT NULL,
			tool_name                   TEXT NOT NULL,
			mode                        TEXT NOT NULL CHECK (mode IN ('', 'allow', 'auto', 'ask', 'deny')),
			on_timeout                  TEXT NOT NULL DEFAULT '',
			sync_human_timeout_seconds  INTEGER CHECK (sync_human_timeout_seconds BETWEEN 1 AND 90),
			async_human_timeout_seconds INTEGER CHECK (async_human_timeout_seconds BETWEEN 1 AND 86400),
			PRIMARY KEY (device_id, tool_name),
			CONSTRAINT tool_policies_auto_check CHECK (
				(mode = 'auto' AND on_timeout IN ('allow', 'deny') AND tool_name <> 'session_send')
				OR (mode <> 'auto' AND on_timeout = '')
			),
			CHECK (mode NOT IN ('allow', 'deny') OR
				(sync_human_timeout_seconds IS NULL AND async_human_timeout_seconds IS NULL)),
			CHECK (mode <> '' OR (device_id <> '*' AND
				(sync_human_timeout_seconds IS NOT NULL OR async_human_timeout_seconds IS NOT NULL))),
			CONSTRAINT tool_policies_capability_scope_check
				CHECK (NOT starts_with(tool_name, 'cap.') OR device_id <> '*')
		)`,
		`CREATE TABLE approval_rule_set (
			owner_user_id TEXT NOT NULL REFERENCES users(user_id),
			id            TEXT NOT NULL CHECK (id <> ''),
			name          TEXT NOT NULL CHECK (btrim(name) <> ''),
			instructions  TEXT NOT NULL CHECK (
				char_length(instructions) BETWEEN 1 AND 2000 AND instructions ~ '[^[:space:]]'
			),
			revision      TEXT NOT NULL CHECK (revision <> ''),
			PRIMARY KEY (owner_user_id, id),
			UNIQUE (owner_user_id, name)
		)`,
		`CREATE TABLE approval_upstream (
			id              TEXT PRIMARY KEY CHECK (id <> ''),
			owner_user_id   TEXT NOT NULL REFERENCES users(user_id),
			name            TEXT NOT NULL CHECK (btrim(name) <> ''),
			active          BOOLEAN NOT NULL,
			protocol        TEXT NOT NULL CHECK (protocol IN ('openai_chat_completions', 'openai_responses', 'anthropic_messages')),
			base_url        TEXT NOT NULL CHECK (base_url <> ''),
			model           TEXT NOT NULL CHECK (model <> ''),
			timeout_seconds INTEGER NOT NULL CHECK (timeout_seconds BETWEEN 1 AND 15),
			api_key_enc     TEXT NOT NULL DEFAULT '',
			revision        TEXT NOT NULL CHECK (revision <> ''),
			rule_set_id     TEXT,
			UNIQUE (owner_user_id, name),
			FOREIGN KEY (owner_user_id, rule_set_id) REFERENCES approval_rule_set (owner_user_id, id)
		)`,
		`CREATE TABLE tool_approvals (
			id                    TEXT PRIMARY KEY,
			owner_user_id         TEXT NOT NULL REFERENCES users(user_id),
			device_id             TEXT NOT NULL,
			tool_name             TEXT NOT NULL,
			client_id             TEXT NOT NULL,
			request_id            TEXT NOT NULL,
			created_at            BIGINT NOT NULL,
			human_timeout_seconds INTEGER NOT NULL CHECK (human_timeout_seconds BETWEEN 1 AND 86400),
			on_timeout            TEXT NOT NULL DEFAULT '' CHECK (on_timeout IN ('', 'allow', 'deny')),
			upstream_name         TEXT NOT NULL DEFAULT '',
			model                 TEXT NOT NULL DEFAULT '',
			model_decision        TEXT NOT NULL DEFAULT '',
			reason_code           TEXT NOT NULL DEFAULT '',
			human_started_at      BIGINT,
			source                TEXT NOT NULL DEFAULT '',
			outcome               TEXT NOT NULL DEFAULT '',
			decided_by            TEXT NOT NULL DEFAULT '',
			resolved_at           BIGINT,
			CONSTRAINT tool_approvals_decision_reason_check CHECK (
				(model_decision = '' AND reason_code IN ('', 'not_configured', 'input_restricted',
					'model_timeout', 'invalid_output', 'upstream_unavailable', 'interrupted',
					'upstream_connection', 'upstream_tls', 'upstream_auth', 'upstream_forbidden',
					'upstream_not_found', 'upstream_rate_limited', 'upstream_bad_request', 'upstream_server_error'))
				OR (model_decision = 'approve' AND reason_code = 'within_policy')
				OR (model_decision = 'deny' AND reason_code = 'outside_scope')
				OR (model_decision = 'escalate' AND reason_code IN ('destructive_action', 'ambiguous_effect',
					'injection_suspected', 'insufficient_context'))
			),
			CHECK ((outcome = '') = (resolved_at IS NULL)),
			CHECK ((source = 'human') = (decided_by <> '')),
			CHECK ((source = '' AND outcome IN ('', 'cancelled', 'invalidated', 'failed'))
				OR (source IN ('auto', 'human') AND outcome IN ('approved', 'denied'))
				OR (source = 'timeout' AND outcome IN ('approved', 'denied', 'expired')))
		)`,
		`CREATE TABLE IF NOT EXISTS tool_call_history (
			call_id        TEXT PRIMARY KEY,
			owner_user_id  TEXT NOT NULL REFERENCES users(user_id),
			device_id      TEXT NOT NULL DEFAULT '',
			tool_name      TEXT NOT NULL,
			auth_type      TEXT NOT NULL CHECK (auth_type IN ('oauth', 'pat')),
			grant_id       TEXT NOT NULL,
			client_id      TEXT NOT NULL,
			request_id     TEXT NOT NULL,
			outcome_source TEXT NOT NULL DEFAULT '',
			outcome_reason TEXT NOT NULL DEFAULT '',
			error_code     TEXT NOT NULL DEFAULT '',
			exit_code      INTEGER,
			is_error       BOOLEAN NOT NULL DEFAULT FALSE,
			truncated      BOOLEAN NOT NULL DEFAULT FALSE,
			redacted       BOOLEAN NOT NULL DEFAULT FALSE,
			duration_ms    BIGINT NOT NULL CHECK (duration_ms >= 0),
			created_at     BIGINT NOT NULL,
			expires_at     BIGINT NOT NULL
		)`,
		`CREATE TABLE tool_jobs (
			job_id              TEXT PRIMARY KEY,
			owner_user_id       TEXT NOT NULL REFERENCES users(user_id),
			device_id           TEXT NOT NULL,
			tool_name           TEXT NOT NULL,
			args_json           TEXT NOT NULL,
			args_preview_json   TEXT,
			args_shape_json     TEXT NOT NULL DEFAULT '{}',
			args_bytes          BIGINT NOT NULL CHECK (args_bytes >= 0),
			status              TEXT NOT NULL CHECK (status IN (
			  'pending_approval', 'queued', 'running', 'orphaned',
			  'succeeded', 'failed', 'cancelled', 'denied', 'approval_timeout'
			)),
			auth_type           TEXT NOT NULL CHECK (auth_type IN ('oauth', 'pat')),
			grant_id            TEXT NOT NULL,
			client_id           TEXT NOT NULL,
			token_epoch         BIGINT NOT NULL CHECK (token_epoch >= 0),
			user_epoch          BIGINT NOT NULL CHECK (user_epoch >= 1),
			request_id          TEXT NOT NULL,
			device_token_hash   TEXT NOT NULL DEFAULT '',
			trace_parent        TEXT NOT NULL DEFAULT '',
			approval_expires_at BIGINT,
			approval_scope_json TEXT,
			approval_source     TEXT NOT NULL DEFAULT '' CHECK (approval_source IN ('', 'auto', 'human', 'timeout')),
			approved_by         TEXT NOT NULL DEFAULT '',
			approved_at         BIGINT,
			queued_at           BIGINT,
			queued_expires_at   BIGINT,
			timeout_seconds     INTEGER NOT NULL CHECK (timeout_seconds > 0),
			result_json         TEXT,
			is_error            BOOLEAN NOT NULL DEFAULT FALSE,
			error_code          TEXT NOT NULL DEFAULT '',
			exit_code           INTEGER,
			exec_ms             BIGINT,
			process_ms          BIGINT,
			result_bytes        BIGINT NOT NULL DEFAULT 0 CHECK (result_bytes >= 0),
			orphaned_at         BIGINT,
			created_at          BIGINT NOT NULL,
			started_at          BIGINT,
			finished_at         BIGINT,
			expires_at          BIGINT NOT NULL,
			revision            BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
			dispatch_claim_id   TEXT,
			CHECK (status <> 'pending_approval' OR approval_scope_json IS NOT NULL),
			CONSTRAINT tool_jobs_approved_scope_check CHECK (
				status NOT IN ('queued', 'running', 'orphaned') OR approval_source = '' OR approval_scope_json IS NOT NULL
			)
		)`,
		`CREATE TABLE job_submission_keys (
			key_hash TEXT PRIMARY KEY, request_hash TEXT NOT NULL,
			job_id TEXT NOT NULL UNIQUE REFERENCES tool_jobs(job_id) ON DELETE CASCADE
		)`,
		`CREATE TABLE access_tokens (
			token_id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, grant_id TEXT NOT NULL UNIQUE,
			name TEXT NOT NULL, owner_user_id TEXT NOT NULL REFERENCES users(user_id),
			device_scope TEXT NOT NULL,
			allowed_tools TEXT NOT NULL DEFAULT '[]',
			token_epoch BIGINT NOT NULL, user_epoch BIGINT NOT NULL DEFAULT 1, created_at BIGINT NOT NULL,
			expires_at BIGINT, last_used_at BIGINT, revoked_at BIGINT
		)`,
		`CREATE TABLE oauth_clients (
			client_id TEXT PRIMARY KEY, client_secret_hash TEXT NOT NULL,
			client_name TEXT NOT NULL, redirect_uris TEXT NOT NULL,
			token_endpoint_auth_method TEXT NOT NULL, grant_types TEXT NOT NULL,
			is_static BOOLEAN NOT NULL, created_at BIGINT NOT NULL,
			first_authorized_at BIGINT, last_used_at BIGINT, revoked_at BIGINT
		)`,
		`CREATE TABLE oauth_cimd_metadata (
			client_id TEXT PRIMARY KEY REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			expires_at BIGINT NOT NULL CHECK (expires_at >= 0), revision BIGINT NOT NULL CHECK (revision > 0)
		)`,
		`CREATE TABLE oauth_auth_flows (
			id                    TEXT PRIMARY KEY,
			client_id             TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			redirect_uri          TEXT NOT NULL,
			state                 TEXT NOT NULL,
			code_challenge        TEXT NOT NULL,
			scope                 TEXT NOT NULL,
			resource              TEXT NOT NULL,
			binding_hash          TEXT NOT NULL,
			phase                 TEXT NOT NULL CHECK (phase IN ('login', 'oidc_reserved', 'oidc_redirected', 'oidc_callback', 'consent')),
			revision              BIGINT NOT NULL DEFAULT 0,
			password_attempts     INTEGER NOT NULL DEFAULT 0,
			oidc_provider_id      TEXT,
			oidc_provider_version BIGINT NOT NULL DEFAULT 0,
			oidc_state_hash       TEXT UNIQUE,
			oidc_nonce            TEXT,
			callback_claim_hash   TEXT,
			user_id               TEXT REFERENCES users(user_id),
			user_epoch            BIGINT,
			user_email            TEXT NOT NULL DEFAULT '',
			consent_csrf_hash     TEXT,
			created_at            BIGINT NOT NULL,
			authenticated_at      BIGINT,
			expires_at            BIGINT NOT NULL
		)`,
		`CREATE TABLE oauth_auth_codes (
			code_hash      TEXT PRIMARY KEY,
			client_id      TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
			user_id        TEXT NOT NULL REFERENCES users(user_id),
			user_epoch     BIGINT NOT NULL DEFAULT 1,
			user_email     TEXT NOT NULL DEFAULT '',
			redirect_uri   TEXT NOT NULL,
			code_challenge TEXT NOT NULL,
			scope          TEXT NOT NULL,
			resource       TEXT NOT NULL,
			device_scope   TEXT NOT NULL,
			used_at        BIGINT,
			used_grant_id  TEXT,
			expires_at     BIGINT NOT NULL,
			CHECK ((used_at IS NULL) = (used_grant_id IS NULL))
		)`,
		`CREATE TABLE oauth_grants (
			grant_id            TEXT PRIMARY KEY,
			client_id           TEXT NOT NULL REFERENCES oauth_clients(client_id),
			user_id             TEXT NOT NULL REFERENCES users(user_id),
			user_epoch          BIGINT NOT NULL,
			user_email          TEXT NOT NULL DEFAULT '',
			scope               TEXT NOT NULL,
			resource            TEXT NOT NULL,
			device_scope        TEXT NOT NULL,
			refreshable         BOOLEAN NOT NULL,
			issued_at           BIGINT NOT NULL,
			last_issued_at      BIGINT NOT NULL,
			access_valid_until  BIGINT NOT NULL,
			refresh_expires_at  BIGINT,
			absolute_expires_at BIGINT NOT NULL,
			revoked_at          BIGINT
		)`,
		`CREATE TABLE oauth_refresh_tokens (
			token_hash       TEXT PRIMARY KEY,
			grant_id         TEXT NOT NULL REFERENCES oauth_grants(grant_id) ON DELETE CASCADE,
			issued_at        BIGINT NOT NULL,
			expires_at       BIGINT NOT NULL,
			rotated_at       BIGINT,
			replaced_by_hash TEXT
		)`,
		`CREATE TABLE system_state (
			key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at BIGINT NOT NULL
		)`,
		`CREATE INDEX user_oidc_identities_user_id_idx ON user_oidc_identities (user_id)`,
		`CREATE INDEX user_oidc_identities_provider_id_idx ON user_oidc_identities (provider_id)`,
		`CREATE INDEX oidc_auth_flows_expires_at_idx ON oidc_auth_flows (expires_at)`,
		`CREATE INDEX password_reset_tokens_user_id_idx ON password_reset_tokens (user_id)`,
		`CREATE INDEX password_reset_tokens_expires_at_idx ON password_reset_tokens (expires_at)`,
		`CREATE INDEX console_sessions_expires_at_idx ON console_sessions (expires_at)`,
		`CREATE INDEX console_sessions_revoked_at_idx ON console_sessions (revoked_at) WHERE revoked_at IS NOT NULL`,
		`CREATE INDEX console_sessions_user_id_idx ON console_sessions (user_id)`,
		`CREATE INDEX devices_owner_idx ON devices (owner_user_id, id)`,
		`CREATE UNIQUE INDEX approval_upstream_one_active_idx ON approval_upstream (owner_user_id) WHERE active`,
		`CREATE INDEX tool_approvals_owner_idx ON tool_approvals (owner_user_id, resolved_at DESC, id DESC)
			WHERE resolved_at IS NOT NULL`,
		`CREATE INDEX tool_approvals_retention_idx ON tool_approvals (resolved_at) WHERE resolved_at IS NOT NULL`,
		`CREATE INDEX tool_approvals_sync_request_idx ON tool_approvals (owner_user_id, request_id)
			WHERE resolved_at IS NOT NULL AND NOT starts_with(id, 'job_')`,
		`CREATE INDEX IF NOT EXISTS tool_call_history_owner_idx
			ON tool_call_history (owner_user_id, created_at DESC, call_id DESC)`,
		`CREATE INDEX IF NOT EXISTS tool_call_history_created_at_idx
			ON tool_call_history (created_at DESC, call_id DESC)`,
		`CREATE INDEX IF NOT EXISTS tool_call_history_expiry_idx
			ON tool_call_history (expires_at)`,
		`CREATE INDEX tool_jobs_active_idx ON tool_jobs (status, created_at, job_id)
			WHERE status IN ('pending_approval', 'queued', 'running', 'orphaned')`,
		`CREATE INDEX tool_jobs_device_running_idx ON tool_jobs (device_id) WHERE status = 'running'`,
		`CREATE INDEX tool_jobs_owner_idx ON tool_jobs (owner_user_id, created_at DESC, job_id DESC)`,
		`CREATE INDEX tool_jobs_grant_idx ON tool_jobs (grant_id, created_at DESC, job_id DESC)`,
		`CREATE INDEX tool_jobs_finished_retention_idx ON tool_jobs (finished_at DESC, job_id DESC)
			WHERE status IN ('succeeded', 'failed', 'cancelled', 'denied', 'approval_timeout')`,
		`CREATE INDEX tool_jobs_expiry_idx ON tool_jobs (expires_at)
			WHERE status IN ('succeeded', 'failed', 'cancelled', 'denied', 'approval_timeout')`,
		`CREATE INDEX access_tokens_revoked_at_created_at_idx ON access_tokens (revoked_at, created_at DESC)`,
		`CREATE INDEX access_tokens_expires_at_idx ON access_tokens (expires_at) WHERE expires_at IS NOT NULL`,
		`CREATE INDEX access_tokens_owner_user_id_revoked_at_created_at_idx ON access_tokens (owner_user_id, revoked_at, created_at DESC)`,
		`CREATE INDEX oauth_clients_is_static_first_authorized_at_created_at_idx ON oauth_clients (is_static, first_authorized_at, created_at)`,
		`CREATE INDEX oauth_auth_flows_expires_at_idx ON oauth_auth_flows (expires_at)`,
		`CREATE INDEX oauth_auth_codes_expires_at_idx ON oauth_auth_codes (expires_at)`,
		`CREATE INDEX oauth_grants_user_id_revoked_at_idx ON oauth_grants (user_id, revoked_at)`,
		`CREATE INDEX oauth_grants_client_id_idx ON oauth_grants (client_id)`,
		`CREATE INDEX oauth_grants_absolute_expires_at_idx ON oauth_grants (absolute_expires_at)`,
		`CREATE INDEX oauth_refresh_tokens_grant_id_idx ON oauth_refresh_tokens (grant_id)`,
	}
}
