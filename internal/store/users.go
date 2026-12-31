package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
)

type User struct {
	ID, Username, DisplayName, Role, Status, ProxyUsername string
	PasswordHash                                           string `json:"-"`
	SessionEpoch, TokenEpoch                               int64
	CreatedAt, UpdatedAt                                   time.Time
	DisabledAt                                             *time.Time
}

var ErrBootstrapInitialized = fmt.Errorf("administrator bootstrap already initialized: %w", ErrInvalid)

const userMetadataColumns = `user_id, username, display_name, role, status, session_epoch, token_epoch, proxy_username, created_at, updated_at, disabled_at`
const userColumns = userMetadataColumns + `, password_hash`

func scanUser(row scanner) (User, error) {
	var u User
	var username, hash, proxy sql.NullString
	var created, updated int64
	var disabled sql.NullInt64
	err := row.Scan(&u.ID, &username, &u.DisplayName, &u.Role, &u.Status, &u.SessionEpoch, &u.TokenEpoch, &proxy, &created, &updated, &disabled, &hash)
	if err != nil {
		return User{}, onNoRows(err, ErrInvalid)
	}
	u.Username, u.PasswordHash, u.ProxyUsername = username.String, hash.String, proxy.String
	u.CreatedAt, u.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	u.DisabledAt = optionalTime(disabled)
	return u, nil
}

func normalizeProxyUsername(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	if len(value) > 256 || strings.TrimSpace(value) != value || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", ErrInvalid
	}
	return strings.ToLower(value), nil
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func newUserID() (string, error) {
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	return "usr_" + base64.RawURLEncoding.EncodeToString(random[:]), nil
}

func insertUserTx(ctx context.Context, tx *sql.Tx, u User, now time.Time) (User, error) {
	var normalized string
	var err error
	if u.Username != "" {
		normalized, err = config.NormalizeUsername(u.Username)
		if err != nil {
			return User{}, ErrInvalid
		}
	}
	proxy, err := normalizeProxyUsername(u.ProxyUsername)
	if err != nil || (u.PasswordHash != "" && u.Username == "") || strings.TrimSpace(u.DisplayName) == "" || len(u.DisplayName) > 256 || (u.Role != "admin" && u.Role != "user") || (u.Status != "active" && u.Status != "disabled") {
		return User{}, ErrInvalid
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE
		($1 <> '' AND username_normalized = $1) OR ($2 <> '' AND proxy_username_normalized = $2))`, normalized, proxy).Scan(&taken); err != nil {
		return User{}, err
	}
	if taken {
		return User{}, ErrInvalid
	}
	u.ID, err = newUserID()
	if err != nil {
		return User{}, err
	}
	u.SessionEpoch, u.TokenEpoch, u.CreatedAt, u.UpdatedAt = 1, 1, now, now
	var disabled any
	if u.Status == "disabled" {
		u.DisabledAt = &now
		disabled = now.UnixNano()
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO users
		(user_id, username, username_normalized, display_name, password_hash, role, status, session_epoch, token_epoch, proxy_username, proxy_username_normalized, created_at, updated_at, disabled_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,1,1,$8,$9,$10,$10,$11)`,
		u.ID, nullableString(u.Username), nullableString(normalized), u.DisplayName, nullableString(u.PasswordHash), u.Role, u.Status,
		nullableString(u.ProxyUsername), nullableString(proxy), now.UnixNano(), disabled)
	if err != nil {
		return User{}, err
	}
	return u, nil
}

func (s *Store) HasUsers(ctx context.Context) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists)
	return exists, err
}

// BootstrapAdmin atomically initializes the first account.
func (s *Store) BootstrapAdmin(ctx context.Context, user User) (User, error) {
	var result User
	err := s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users)`).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrBootstrapInitialized
		}
		if (s.proxyLoginEnabled() && user.ProxyUsername == "") || (!s.proxyLoginEnabled() && (user.PasswordHash == "" || user.Username == "")) {
			return ErrInvalid
		}
		user.Role, user.Status = "admin", "active"
		var err error
		result, err = insertUserTx(ctx, tx, user, now)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, err
}

func (s *Store) CreateUser(ctx context.Context, user User) (User, error) {
	return s.createUser(ctx, user, nil)
}

func (s *Store) CreateUserForActor(ctx context.Context, user User, actor Actor) (User, error) {
	actor.Admin, actor.RequireReauth = true, true
	return s.createUser(ctx, user, &actor)
}

func (s *Store) createUser(ctx context.Context, user User, actor *Actor) (User, error) {
	if user.Role == "" {
		user.Role = "user"
	}
	if user.Status == "" {
		user.Status = "active"
	}
	var result User
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		var err error
		result, err = insertUserTx(ctx, tx, user, now)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, err
}

func requireRegistration(ctx context.Context, tx *sql.Tx) error {
	enabled, err := stateValue(ctx, tx, "allow_self_registration")
	if err != nil {
		return err
	}
	if enabled != "1" {
		return ErrInvalid
	}
	return nil
}

// RegisterUser checks the registration switch in the same transaction as insertion.
func (s *Store) RegisterUser(ctx context.Context, user User) (User, error) {
	if user.Username == "" || user.PasswordHash == "" {
		return User{}, ErrInvalid
	}
	user.Role, user.Status, user.ProxyUsername = "user", "active", ""
	var result User
	err := s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := requireRegistration(ctx, tx); err != nil {
			return err
		}
		var err error
		result, err = insertUserTx(ctx, tx, user, now)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return result, err
}

func (s *Store) UserByID(ctx context.Context, id string) (User, error) {
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = $1`, id))
}

// UsersByIDs returns account metadata from one snapshot, omitting unknown IDs.
func (s *Store) UsersByIDs(ctx context.Context, ids []string) (map[string]User, error) {
	users := make(map[string]User, len(ids))
	if len(ids) == 0 {
		return users, nil
	}
	err := s.view(ctx, func(q readTx) error {
		// Bound the number of SQL parameters per query on both backends.
		const batchSize = 500
		for batch := range slices.Chunk(ids, batchSize) {
			args := make([]any, len(batch))
			for i, id := range batch {
				args[i] = id
			}
			query := `SELECT ` + userMetadataColumns + `, NULL FROM users WHERE user_id IN ` + placeholderTuple(1, len(batch))
			found, err := appendRows(ctx, q, nil, scanUser, query, args...)
			if err != nil {
				return err
			}
			for _, user := range found {
				users[user.ID] = user
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return users, nil
}

func (s *Store) UserByUsername(ctx context.Context, username string) (User, error) {
	normalized, err := config.NormalizeUsername(username)
	if err != nil {
		return User{}, ErrInvalid
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE username_normalized = $1`, normalized))
}

func (s *Store) UserByProxyUsername(ctx context.Context, username string) (User, error) {
	normalized, err := normalizeProxyUsername(username)
	if err != nil || normalized == "" {
		return User{}, ErrInvalid
	}
	return scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE proxy_username_normalized = $1 AND status = 'active'`, normalized))
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	return appendRows(ctx, s.db, nil, scanUser, `SELECT `+userColumns+` FROM users ORDER BY created_at, user_id`)
}

func activeUserEpochTx(ctx context.Context, tx *sql.Tx, userID string) (int64, error) {
	var epoch int64
	err := tx.QueryRowContext(ctx, `SELECT token_epoch FROM users WHERE user_id = $1 AND status = 'active'`, userID).Scan(&epoch)
	return epoch, onNoRows(err, ErrInvalid)
}

// Demotion and disabling must preserve the last active admin and the last
// admin who can log in with the configured authentication mode.
func (s *Store) checkAdminRemoval(ctx context.Context, tx *sql.Tx, userID string) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active'`).Scan(&count); err != nil {
		return err
	}
	if count <= 1 {
		return ErrInvalid
	}
	proxy := s.proxyLoginEnabled()
	capable, err := countLoginCapableAdminsTx(ctx, tx, proxy)
	if err != nil || capable > 1 {
		return err
	}
	ok, err := hasLoginMethodTx(ctx, tx, userID, "", "", !proxy, proxy, !proxy)
	if err == nil && ok {
		return ErrInvalid
	}
	return err
}

func hasLoginMethodTx(ctx context.Context, tx *sql.Tx, userID, excludedIssuer, excludedSubject string, includePassword, includeProxy, includeOIDC bool) (bool, error) {
	if includePassword || includeProxy {
		var found bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE user_id = $1 AND (
			($2 AND username_normalized IS NOT NULL AND username_normalized <> '' AND password_hash IS NOT NULL AND password_hash <> '') OR
			($3 AND proxy_username_normalized IS NOT NULL AND proxy_username_normalized <> '')))`, userID, includePassword, includeProxy).Scan(&found)
		if err != nil || found {
			return found, err
		}
	}
	if !includeOIDC {
		return false, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT i.email, p.allowed_emails, p.allowed_groups, COALESCE(i.console_login_version=p.config_version, FALSE)
		FROM user_oidc_identities i JOIN oidc_providers p ON p.provider_id = i.provider_id
		WHERE i.user_id = $1 AND i.issuer = p.issuer AND p.enabled = TRUE AND p.enabled_for_console = TRUE
		AND ($2 = '' OR $3 = '' OR i.issuer <> $2 OR i.subject <> $3)`, userID, excludedIssuer, excludedSubject)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var email string
		var allowedEmails, allowedGroups []byte
		var verifiedConsoleLogin bool
		if err := rows.Scan(&email, &allowedEmails, &allowedGroups, &verifiedConsoleLogin); err != nil {
			return false, err
		}
		var p OIDCProvider
		if json.Unmarshal(allowedEmails, &p.AllowedEmails) != nil || json.Unmarshal(allowedGroups, &p.AllowedGroups) != nil {
			return false, ErrInvalid
		}
		// An allowed email does not establish eligibility for a group filter.
		if p.AllowsVerifiedEmail(email) && (len(p.AllowedGroups) == 0 || verifiedConsoleLogin) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func countLoginCapableAdminsTx(ctx context.Context, tx *sql.Tx, proxyMode bool) (int, error) {
	ids, err := appendRows(ctx, tx, nil, func(row scanner) (string, error) {
		var id string
		err := row.Scan(&id)
		return id, err
	}, `SELECT user_id FROM users WHERE role = 'admin' AND status = 'active'`)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, id := range ids {
		ok, err := hasLoginMethodTx(ctx, tx, id, "", "", !proxyMode, proxyMode, !proxyMode)
		if err != nil {
			return 0, err
		}
		if ok {
			count++
		}
	}
	return count, nil
}

func (s *Store) SetUserDisplayNameForActor(ctx context.Context, displayName string, actor Actor) error {
	if strings.TrimSpace(displayName) == "" || len(displayName) > 256 {
		return ErrInvalid
	}
	return s.updateAs(ctx, authzShared, &actor, func(tx *sql.Tx, now time.Time) error {
		res, err := tx.ExecContext(ctx, `UPDATE users SET display_name = $1, updated_at = $2 WHERE user_id = $3`, displayName, now.UnixNano(), actor.UserID)
		return changedOne(res, err)
	})
}

func (s *Store) SetUserProxyUsername(ctx context.Context, userID, username string) error {
	return s.setUserProxyUsername(ctx, userID, username, nil)
}

func (s *Store) SetUserProxyUsernameForActor(ctx context.Context, userID, username string, actor Actor) error {
	actor.Admin, actor.RequireReauth = true, true
	return s.setUserProxyUsername(ctx, userID, username, &actor)
}

func (s *Store) setUserProxyUsername(ctx context.Context, userID, username string, actor *Actor) error {
	normalized, err := normalizeProxyUsername(username)
	if err != nil {
		return err
	}
	return s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = $1`, userID))
		if err != nil {
			return err
		}
		if username == "" && u.ProxyUsername != "" && u.Role == "admin" && u.Status == "active" && s.proxyLoginEnabled() {
			admins, err := countLoginCapableAdminsTx(ctx, tx, true)
			if err != nil {
				return err
			}
			if admins == 1 {
				return ErrInvalid
			}
		}
		if normalized != "" {
			var taken bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE proxy_username_normalized = $1 AND user_id <> $2)`, normalized, userID).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return ErrInvalid
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET proxy_username = $1, proxy_username_normalized = $2, updated_at = $3 WHERE user_id = $4`, nullableString(username), nullableString(normalized), now.UnixNano(), userID)
		return changedOne(res, err)
	})
}

func (s *Store) SetUserRole(ctx context.Context, userID, role string) error {
	return s.setUserRole(ctx, userID, role, nil)
}

func (s *Store) SetUserRoleForActor(ctx context.Context, userID, role string, actor Actor) error {
	actor.Admin, actor.RequireReauth = true, true
	return s.setUserRole(ctx, userID, role, &actor)
}

func (s *Store) setUserRole(ctx context.Context, userID, role string, actor *Actor) error {
	if role != "admin" && role != "user" {
		return ErrInvalid
	}
	return s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if actor != nil && actor.UserID == userID && role != "admin" {
			return ErrInvalid
		}
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = $1`, userID))
		if err != nil {
			return err
		}
		if u.Role == "admin" && u.Status == "active" && role != "admin" {
			if err := s.checkAdminRemoval(ctx, tx, userID); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET role = $1, updated_at = $2 WHERE user_id = $3`, role, now.UnixNano(), userID)
		return changedOne(res, err)
	})
}

func revokeUserSessionsTx(ctx context.Context, tx *sql.Tx, userID string, now time.Time) (int64, error) {
	var epoch int64
	err := tx.QueryRowContext(ctx, `UPDATE users SET session_epoch = session_epoch + 1, updated_at = $1
		WHERE user_id = $2 AND session_epoch < 9223372036854775807 RETURNING session_epoch`, now.UnixNano(), userID).Scan(&epoch)
	if err != nil {
		return 0, onNoRows(err, ErrInvalid)
	}
	_, err = tx.ExecContext(ctx, `UPDATE console_sessions SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`, now.UnixNano(), userID)
	return epoch, err
}

func revokeUserTokensTx(ctx context.Context, tx *sql.Tx, userID string, now time.Time) (int64, error) {
	var epoch int64
	err := tx.QueryRowContext(ctx, `UPDATE users SET token_epoch = token_epoch + 1, updated_at = $1
		WHERE user_id = $2 AND token_epoch < 9223372036854775807 RETURNING token_epoch`, now.UnixNano(), userID).Scan(&epoch)
	if err != nil {
		return 0, onNoRows(err, ErrInvalid)
	}
	for _, q := range []string{
		`UPDATE access_tokens SET revoked_at = $1 WHERE owner_user_id = $2 AND revoked_at IS NULL`,
		`UPDATE oauth_grants SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`,
	} {
		if _, err := tx.ExecContext(ctx, q, now.UnixNano(), userID); err != nil {
			return 0, err
		}
	}
	for _, q := range []string{`DELETE FROM oauth_auth_flows WHERE user_id = $1`, `DELETE FROM oauth_auth_codes WHERE user_id = $1`} {
		if _, err := tx.ExecContext(ctx, q, userID); err != nil {
			return 0, err
		}
	}
	return epoch, nil
}

func (s *Store) RevokeUserSessions(ctx context.Context, userID string) error {
	_, err := s.revokeUserSessions(ctx, userID, nil)
	return err
}

func (s *Store) RevokeUserSessionsForActor(ctx context.Context, actor Actor) (int64, error) {
	actor.RequireReauth = true
	return s.revokeUserSessions(ctx, actor.UserID, &actor)
}

func (s *Store) revokeUserSessions(ctx context.Context, userID string, actor *Actor) (int64, error) {
	return s.updateSessionEpoch(ctx, actor, func(tx *sql.Tx, now time.Time) (int64, error) {
		return revokeUserSessionsTx(ctx, tx, userID, now)
	})
}

func (s *Store) RevokeUserTokens(ctx context.Context, userID string) error {
	return s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		_, err := revokeUserTokensTx(ctx, tx, userID, now)
		return err
	})
}

func (s *Store) RevokeUserTokensForActor(ctx context.Context, actor Actor) (TokenRevocation, error) {
	actor.RequireReauth = true
	var impact TokenRevocation
	err := s.updateAs(ctx, authzExclusive, &actor, func(tx *sql.Tx, now time.Time) error {
		epoch, err := revokeUserTokensTx(ctx, tx, actor.UserID, now)
		if err != nil {
			return err
		}
		impact, err = tokenRevocationTx(ctx, tx, actor.UserID, epoch)
		return err
	})
	if err != nil {
		return TokenRevocation{}, err
	}
	return impact, nil
}

func (s *Store) SetUserStatus(ctx context.Context, userID, status string) error {
	_, err := s.setUserStatus(ctx, userID, status, nil)
	return err
}

func (s *Store) SetUserStatusForActor(ctx context.Context, userID, status string, actor Actor) (UserRevocation, error) {
	actor.Admin, actor.RequireReauth = true, true
	return s.setUserStatus(ctx, userID, status, &actor)
}

func (s *Store) setUserStatus(ctx context.Context, userID, status string, actor *Actor) (UserRevocation, error) {
	if status != "active" && status != "disabled" {
		return UserRevocation{}, ErrInvalid
	}
	var impact UserRevocation
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if actor != nil && actor.UserID == userID && status == "disabled" {
			return ErrInvalid
		}
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = $1`, userID))
		if err != nil || u.Status == status {
			return err
		}
		var disabled any
		if status == "disabled" {
			disabled = now.UnixNano()
			if u.Role == "admin" {
				if err := s.checkAdminRemoval(ctx, tx, userID); err != nil {
					return err
				}
			}
			impact.SessionEpoch, err = revokeUserSessionsTx(ctx, tx, userID, now)
			if err != nil {
				return err
			}
			tokenEpoch, err := revokeUserTokensTx(ctx, tx, userID, now)
			if err != nil {
				return err
			}
			impact.Tokens, err = tokenRevocationTx(ctx, tx, userID, tokenEpoch)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE password_reset_tokens SET used_at = $1 WHERE user_id = $2 AND used_at IS NULL`, now.UnixNano(), userID); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE users SET status = $1, disabled_at = $2, updated_at = $3 WHERE user_id = $4`, status, disabled, now.UnixNano(), userID)
		return changedOne(res, err)
	})
	if err != nil {
		return UserRevocation{}, err
	}
	return impact, nil
}

func (s *Store) SetUserPassword(ctx context.Context, userID, passwordHash string) error {
	_, err := s.setUserPassword(ctx, userID, passwordHash, nil)
	return err
}

func (s *Store) SetUserPasswordForActor(ctx context.Context, passwordHash string, actor Actor) (int64, error) {
	actor.RequireReauth = true
	return s.setUserPassword(ctx, actor.UserID, passwordHash, &actor)
}

func (s *Store) setUserPassword(ctx context.Context, userID, passwordHash string, actor *Actor) (int64, error) {
	return s.updateSessionEpoch(ctx, actor, func(tx *sql.Tx, now time.Time) (int64, error) {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = $1`, userID))
		if err != nil {
			return 0, err
		}
		if u.Status != "active" {
			return 0, ErrInvalid
		}
		if passwordHash == "" {
			ok, err := hasLoginMethodTx(ctx, tx, userID, "", "", false, s.proxyLoginEnabled(), !s.proxyLoginEnabled())
			if err != nil {
				return 0, err
			}
			if !ok {
				return 0, ErrInvalid
			}
		} else if u.Username == "" {
			return 0, ErrInvalid
		}
		if _, err := tx.ExecContext(ctx, `UPDATE users SET password_hash = $1 WHERE user_id = $2`, nullableString(passwordHash), userID); err != nil {
			return 0, err
		}
		return finishLocalPasswordChangeTx(ctx, tx, userID, now)
	})
}

// LocalCredentialSnapshot pins the observed username and password hash prior to Argon2id derivation.
type LocalCredentialSnapshot struct {
	Username     string
	PasswordHash string
}

// SetUserLocalCredentialsForActor atomically updates local credentials only if
// the actor, session epoch, and observed credential snapshot still match.
func (s *Store) SetUserLocalCredentialsForActor(ctx context.Context, expected LocalCredentialSnapshot, username, passwordHash string, actor Actor) (int64, error) {
	normalized, err := config.NormalizeUsername(username)
	if err != nil || passwordHash == "" {
		return 0, ErrInvalid
	}
	actor.RequireReauth = true
	userID := actor.UserID
	return s.updateSessionEpoch(ctx, &actor, func(tx *sql.Tx, now time.Time) (int64, error) {
		u, err := scanUser(tx.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE user_id = $1 AND status = 'active'`, userID))
		if err != nil {
			return 0, err
		}
		if u.SessionEpoch != actor.SessionEpoch || u.Username != expected.Username || u.PasswordHash != expected.PasswordHash {
			return 0, ErrConflict
		}
		return setLocalCredentialsTx(ctx, tx, now, u, username, normalized, passwordHash)
	})
}

func setLocalCredentialsTx(ctx context.Context, tx *sql.Tx, now time.Time, u User, username, normalized, passwordHash string) (int64, error) {
	if u.Username != "" {
		old, err := config.NormalizeUsername(u.Username)
		if err != nil || old != normalized {
			return 0, ErrInvalid
		}
	}
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username_normalized = $1 AND user_id <> $2)`, normalized, u.ID).Scan(&taken); err != nil {
		return 0, err
	}
	if taken {
		return 0, ErrConflict
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET username = $1, username_normalized = $2, password_hash = $3 WHERE user_id = $4`, username, normalized, passwordHash, u.ID); err != nil {
		return 0, err
	}
	return finishLocalPasswordChangeTx(ctx, tx, u.ID, now)
}

func finishLocalPasswordChangeTx(ctx context.Context, tx *sql.Tx, userID string, now time.Time) (int64, error) {
	if _, err := tx.ExecContext(ctx, `UPDATE password_reset_tokens SET used_at = $1 WHERE user_id = $2 AND used_at IS NULL`, now.UnixNano(), userID); err != nil {
		return 0, err
	}
	return revokeUserSessionsTx(ctx, tx, userID, now)
}
