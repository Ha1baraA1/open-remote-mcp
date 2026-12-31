package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

type OIDCIdentity struct {
	Issuer      string     `json:"issuer"`
	Subject     string     `json:"subject"`
	UserID      string     `json:"user_id"`
	ProviderID  string     `json:"provider_id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

type OIDCResolve struct {
	Purpose, ProviderID, Issuer, Subject, UserID, SessionHash, Email, DisplayName string
	ProviderVersion, SessionEpoch                                                 int64
	NewSessionHash                                                                string
	ProxyUsername                                                                 string
	SessionTTL                                                                    time.Duration
	AllowOAuthBind                                                                bool
	RefreshReauth                                                                 bool
	AuthStartedAt                                                                 time.Time
	AuthenticatedAt                                                               time.Time
}

type OIDCResult struct {
	UserID                   string
	TokenEpoch, SessionEpoch int64
	Created                  bool
	ReauthenticatedAt        time.Time
}

func (s *Store) ListOIDCIdentities(ctx context.Context, userID string) ([]OIDCIdentity, error) {
	if userID == "" {
		return nil, ErrInvalid
	}
	scan := func(row scanner) (OIDCIdentity, error) {
		var identity OIDCIdentity
		var created int64
		var lastLogin sql.NullInt64
		err := row.Scan(&identity.Issuer, &identity.Subject, &identity.UserID, &identity.ProviderID,
			&identity.Email, &identity.DisplayName, &created, &lastLogin)
		identity.CreatedAt = time.Unix(0, created).UTC()
		identity.LastLoginAt = optionalTime(lastLogin)
		return identity, err
	}
	return appendRows(ctx, s.db, []OIDCIdentity{}, scan, `SELECT issuer,subject,user_id,provider_id,email,display_name,created_at,last_login_at
		FROM user_oidc_identities WHERE user_id=$1 ORDER BY provider_id,issuer,subject`, userID)
}

// ResolveOIDC commits a verified identity against the same provider revision
// that was used for discovery and token verification. Public OAuth is always
// linked-only; Console signup needs both instance and provider switches.
func (s *Store) ResolveOIDC(ctx context.Context, req OIDCResolve) (OIDCResult, error) {
	if !oidcProviderID.MatchString(req.ProviderID) || req.ProviderVersion <= 0 || req.Issuer == "" || req.Subject == "" ||
		(req.Purpose != "login" && req.Purpose != "bind" && req.Purpose != "reauth" && req.Purpose != "oauth") ||
		((req.Purpose == "bind" || req.Purpose == "reauth") && (req.UserID == "" || req.SessionEpoch <= 0)) ||
		((req.Purpose == "login" || req.Purpose == "oauth") && (req.UserID != "" || req.SessionHash != "" || req.SessionEpoch != 0)) ||
		((req.NewSessionHash != "" || req.SessionTTL != 0) && (req.Purpose != "login" || req.NewSessionHash == "" || req.SessionTTL <= 0)) ||
		(req.RefreshReauth && (req.Purpose != "reauth" || req.SessionHash == "")) {
		return OIDCResult{}, ErrInvalid
	}
	var result OIDCResult
	err := s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		p, err := scanOIDCProvider(tx.QueryRowContext(ctx, `SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE provider_id=$1`, req.ProviderID))
		if err != nil {
			return err
		}
		if p.ConfigVersion != req.ProviderVersion || p.Issuer != req.Issuer ||
			!p.AllowsPurpose(req.Purpose, req.AllowOAuthBind) {
			return ErrInvalid
		}
		if req.Purpose == "bind" || req.Purpose == "reauth" {
			// Proxy binding confirms reauthentication before the redirect.
			// Built-in sessions must still be fresh when the identity is saved.
			actor := Actor{UserID: req.UserID, SessionHash: req.SessionHash, ProxyUsername: req.ProxyUsername,
				SessionEpoch: req.SessionEpoch, RequireReauth: req.Purpose == "bind" && req.SessionHash != ""}
			if err := s.verifyActorTx(ctx, tx, actor, now, true); err != nil {
				return err
			}
		}
		var identityUser, identityProvider string
		err = tx.QueryRowContext(ctx, `SELECT user_id,provider_id FROM user_oidc_identities WHERE issuer=$1 AND subject=$2`,
			req.Issuer, req.Subject).Scan(&identityUser, &identityProvider)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		exists := err == nil
		if exists && identityProvider != req.ProviderID {
			return ErrInvalid
		}
		// Only the verified Console login path creates a new Console session.
		// Binding, reauthentication and MCP OAuth may still update the profile.
		consoleLoginVersion := sql.NullInt64{Int64: req.ProviderVersion, Valid: req.NewSessionHash != ""}
		if req.Purpose == "bind" || req.Purpose == "reauth" {
			if exists && identityUser != req.UserID || !exists && req.Purpose == "reauth" {
				return ErrInvalid
			}
			identityUser = req.UserID
		} else if !exists {
			if req.Purpose != "login" || !p.AllowSignup {
				return ErrInvalid
			}
			if err := requireRegistration(ctx, tx); err != nil {
				return err
			}
			name := strings.TrimSpace(strings.ToValidUTF8(req.DisplayName, "\uFFFD"))
			if len(name) > 256 {
				name = name[:256]
				for !utf8.ValidString(name) {
					name = name[:len(name)-1]
				}
				name = strings.TrimSpace(name)
			}
			if name == "" {
				name = "OIDC user"
			}
			user, err := insertUserTx(ctx, tx, User{DisplayName: name, Role: "user", Status: "active"}, now)
			if err != nil {
				return err
			}
			identityUser, result.Created = user.ID, true
		}
		if !exists {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_oidc_identities
				(issuer,subject,user_id,provider_id,email,display_name,created_at,last_login_at,console_login_version)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$8)`, req.Issuer, req.Subject, identityUser,
				req.ProviderID, req.Email, req.DisplayName, now.UnixNano(), consoleLoginVersion); err != nil {
				return err
			}
		} else {
			if _, err := tx.ExecContext(ctx, `UPDATE user_oidc_identities SET email=$1,display_name=$2,last_login_at=$3,
				console_login_version=COALESCE($4,console_login_version)
				WHERE issuer=$5 AND subject=$6 AND provider_id=$7 AND user_id=$8`,
				req.Email, req.DisplayName, now.UnixNano(), consoleLoginVersion, req.Issuer, req.Subject, req.ProviderID, identityUser); err != nil {
				return err
			}
		}
		if err := tx.QueryRowContext(ctx, `SELECT token_epoch,session_epoch FROM users WHERE user_id=$1 AND status='active'`, identityUser).
			Scan(&result.TokenEpoch, &result.SessionEpoch); errors.Is(err, sql.ErrNoRows) {
			return ErrInvalid
		} else if err != nil {
			return err
		}
		result.UserID = identityUser
		var authNS int64
		if (req.RefreshReauth || req.NewSessionHash != "") && req.AuthenticatedAt.Unix() > 0 && !req.AuthenticatedAt.After(now) {
			authNS = req.AuthenticatedAt.UnixNano()
			result.ReauthenticatedAt = req.AuthenticatedAt
		}
		if req.NewSessionHash != "" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO console_sessions
				(session_hash,user_id,auth_method,session_epoch,reauthenticated_at,created_at,last_seen_at,expires_at)
				VALUES ($1,$2,'oidc',$3,$4,$5,$5,$6)`, req.NewSessionHash, identityUser, result.SessionEpoch,
				authNS, now.UnixNano(), now.Add(req.SessionTTL).UnixNano()); err != nil {
				return err
			}
		}
		if req.RefreshReauth {
			if authNS <= now.Add(-ConsoleReauthTTL).UnixNano() {
				return ErrInvalid
			}
			if err := changedOne(tx.ExecContext(ctx, `UPDATE console_sessions SET reauthenticated_at=$1
				WHERE session_hash=$2 AND user_id=$3 AND session_epoch=$4 AND revoked_at IS NULL AND expires_at>$5`,
				authNS, req.SessionHash, identityUser, result.SessionEpoch, now.UnixNano())); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return OIDCResult{}, err
	}
	return result, nil
}

// UnlinkOIDCIdentity verifies recent reauthentication in the deletion transaction.
func (s *Store) UnlinkOIDCIdentity(ctx context.Context, issuer, subject string, actor Actor) error {
	if issuer == "" || subject == "" {
		return ErrInvalid
	}
	actor.RequireReauth = true
	return s.updateAs(ctx, authzExclusive, &actor, func(tx *sql.Tx, now time.Time) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_oidc_identities
			WHERE user_id=$1 AND issuer=$2 AND subject=$3)`, actor.UserID, issuer, subject).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrInvalid
		}
		proxy := s.proxyLoginEnabled()
		has, err := hasLoginMethodTx(ctx, tx, actor.UserID, issuer, subject, !proxy, proxy, !proxy)
		if err != nil {
			return err
		}
		if !has {
			return ErrInvalid
		}
		return changedOne(tx.ExecContext(ctx, `DELETE FROM user_oidc_identities WHERE user_id=$1 AND issuer=$2 AND subject=$3`, actor.UserID, issuer, subject))
	})
}
