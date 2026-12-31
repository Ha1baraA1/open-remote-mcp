package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

func narrowsOIDCGroupFilter(old, next OIDCProvider) bool {
	if len(next.AllowedGroups) == 0 {
		return false
	}
	if len(old.AllowedGroups) == 0 || old.GroupsClaim != next.GroupsClaim {
		return true
	}
	for _, group := range old.AllowedGroups {
		if !slices.Contains(next.AllowedGroups, group) {
			return true
		}
	}
	return false
}

func retainsOIDCConsoleVerification(old, next OIDCProvider) bool {
	return old.AllowsPurpose("login", false) && next.AllowsPurpose("login", false) &&
		old.Issuer == next.Issuer && old.ClientID == next.ClientID && slices.Equal(old.Scopes, next.Scopes) &&
		old.ClientSecretEnv == next.ClientSecretEnv && old.ClientSecretEncrypted == next.ClientSecretEncrypted &&
		!narrowsOIDCGroupFilter(old, next)
}

func hasVerifiedAdminPasswordTx(ctx context.Context, tx *sql.Tx) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT username_normalized,password_hash FROM users
		WHERE status='active' AND role='admin' AND username_normalized IS NOT NULL AND password_hash IS NOT NULL`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var username, hash string
		if err := rows.Scan(&username, &hash); err != nil {
			return false, err
		}
		if normalized, err := config.NormalizeUsername(username); err != nil || username != normalized {
			continue
		}
		if _, err := config.ParsePasswordHash(hash); err == nil {
			return true, nil
		}
	}
	return false, rows.Err()
}

func hasIndependentAdminLoginTx(ctx context.Context, tx *sql.Tx, changedProvider string) (bool, error) {
	if ok, err := hasVerifiedAdminPasswordTx(ctx, tx); ok || err != nil {
		return ok, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT i.email, p.allowed_emails
		FROM users u JOIN user_oidc_identities i ON u.user_id=i.user_id
		JOIN oidc_providers p ON i.provider_id=p.provider_id AND i.issuer=p.issuer
		WHERE u.status='active' AND u.role='admin' AND p.enabled=TRUE AND p.enabled_for_console=TRUE
		AND p.provider_id<>$1 AND i.console_login_version=p.config_version`, changedProvider)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		var allowedEmails []byte
		if err := rows.Scan(&email, &allowedEmails); err != nil {
			return false, err
		}
		var p OIDCProvider
		if err := json.Unmarshal(allowedEmails, &p.AllowedEmails); err != nil {
			return false, ErrInvalid
		}
		if p.AllowsVerifiedEmail(email) {
			return true, nil
		}
	}
	return false, rows.Err()
}
