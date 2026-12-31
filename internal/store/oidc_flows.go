package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"strings"
	"time"
)

const (
	maxOIDCFlows      = 2048
	maxOIDCLoginFlows = 1792
	maxOIDCUserFlows  = 16
)

// OIDCFlow is server-side state for a single Console redirect. The caller
// stores only a random browser binding in its cookie.
type OIDCFlow struct {
	ID, Purpose, ProviderID, UserID, SessionHash, BindingHash string
	ProxyUsername                                             string
	ProxyReauthConfirmed                                      bool // Required to start a proxy-mode binding.
	State, Nonce, PKCEVerifier, NextPath                      string
	ProviderVersion, SessionEpoch                             int64
	CreatedAt, ExpiresAt                                      time.Time
}

func checkOIDCFlowProviderTx(ctx context.Context, tx *sql.Tx, providerID string, version int64, purpose string, allowOAuthBind bool) error {
	var p OIDCProvider
	err := tx.QueryRowContext(ctx, `SELECT enabled,enabled_for_console,enabled_for_oauth FROM oidc_providers
		WHERE provider_id=$1 AND config_version=$2`, providerID, version).Scan(&p.Enabled, &p.EnabledForConsole, &p.EnabledForOAuth)
	if err != nil {
		return onNoRows(err, ErrInvalid)
	}
	if !p.AllowsPurpose(purpose, allowOAuthBind) {
		return ErrInvalid
	}
	return nil
}

func (s *Store) CreateOIDCFlow(ctx context.Context, f OIDCFlow, allowOAuthBind bool) (OIDCFlow, error) {
	if f.ID == "" || !oidcProviderID.MatchString(f.ProviderID) || f.State == "" || f.Nonce == "" ||
		f.PKCEVerifier == "" || f.BindingHash == "" || f.ProviderVersion <= 0 ||
		!strings.HasPrefix(f.NextPath, "/") || strings.HasPrefix(f.NextPath, "//") ||
		(f.Purpose != "login" && f.Purpose != "bind" && f.Purpose != "reauth") ||
		(f.Purpose == "login" && (f.UserID != "" || f.SessionHash != "" || f.SessionEpoch != 0 || f.ProxyUsername != "" || f.ProxyReauthConfirmed)) {
		return OIDCFlow{}, ErrInvalid
	}
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeShared}, {lockOIDCFlowCap, modeExclusive}}}
	err := s.update(ctx, plan, func(tx *sql.Tx, now time.Time) error {
		if !f.ExpiresAt.After(now) || f.ExpiresAt.After(now.Add(10*time.Minute)) {
			return ErrInvalid
		}
		if err := checkOIDCFlowProviderTx(ctx, tx, f.ProviderID, f.ProviderVersion, f.Purpose, allowOAuthBind); err != nil {
			return err
		}
		if f.Purpose != "login" {
			actor := Actor{UserID: f.UserID, SessionHash: f.SessionHash, ProxyUsername: f.ProxyUsername,
				SessionEpoch: f.SessionEpoch, RequireReauth: f.Purpose == "bind", ProxyReauthConfirmed: f.ProxyReauthConfirmed}
			if err := s.verifyActorTx(ctx, tx, actor, now, true); err != nil {
				return err
			}
		}
		if f.Purpose == "reauth" {
			var linked bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_oidc_identities i
				JOIN oidc_providers p ON p.provider_id=i.provider_id AND p.issuer=i.issuer
				WHERE i.user_id=$1 AND i.provider_id=$2)`, f.UserID, f.ProviderID).Scan(&linked); err != nil {
				return err
			}
			if !linked {
				return ErrInvalid
			}
		}
		// The capacity lock reserves space for authenticated flows even when
		// anonymous login flows reach their own limit.
		var active, logins, userFlows int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN purpose='login' THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN user_id=$2 THEN 1 ELSE 0 END), 0)
			FROM oidc_auth_flows WHERE expires_at>$1`, now.UnixNano(), f.UserID).Scan(&active, &logins, &userFlows); err != nil {
			return err
		}
		if active >= maxOIDCFlows || f.Purpose == "login" && logins >= maxOIDCLoginFlows ||
			f.UserID != "" && userFlows >= maxOIDCUserFlows {
			return ErrLimit
		}
		f.CreatedAt = now
		_, err := tx.ExecContext(ctx, `INSERT INTO oidc_auth_flows
			(flow_id,purpose,provider_id,user_id,session_hash,browser_binding_hash,state,nonce,pkce_verifier,next_path,
			provider_version,user_session_epoch,created_at,expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			f.ID, f.Purpose, f.ProviderID, nullableString(f.UserID), nullableString(f.SessionHash), f.BindingHash,
			f.State, f.Nonce, f.PKCEVerifier, f.NextPath, f.ProviderVersion,
			sql.NullInt64{Int64: f.SessionEpoch, Valid: f.Purpose != "login"}, now.UnixNano(), f.ExpiresAt.UnixNano())
		return err
	})
	if err != nil {
		return OIDCFlow{}, err
	}
	return f, nil
}

func scanOIDCFlow(row scanner) (OIDCFlow, error) {
	var f OIDCFlow
	var userID, sessionHash sql.NullString
	var epoch sql.NullInt64
	var created, expires int64
	err := row.Scan(&f.ID, &f.Purpose, &f.ProviderID, &userID, &sessionHash, &f.BindingHash,
		&f.State, &f.Nonce, &f.PKCEVerifier, &f.NextPath, &f.ProviderVersion, &epoch, &created, &expires)
	if err != nil {
		return OIDCFlow{}, onNoRows(err, ErrInvalid)
	}
	f.UserID, f.SessionHash, f.SessionEpoch = userID.String, sessionHash.String, epoch.Int64
	f.CreatedAt, f.ExpiresAt = time.Unix(0, created).UTC(), time.Unix(0, expires).UTC()
	return f, nil
}

// ConsumeOIDCFlow atomically verifies and removes the flow before the remote
// code exchange. Call ResolveOIDC after verification to recheck all epochs.
func (s *Store) ConsumeOIDCFlow(ctx context.Context, providerID, state, bindingHash, userID, sessionHash, proxyUsername string, allowOAuthBind bool) (OIDCFlow, error) {
	if !oidcProviderID.MatchString(providerID) || state == "" || bindingHash == "" {
		return OIDCFlow{}, ErrInvalid
	}
	var result OIDCFlow
	err := s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		f, err := scanOIDCFlow(tx.QueryRowContext(ctx, `SELECT flow_id,purpose,provider_id,user_id,session_hash,
			browser_binding_hash,state,nonce,pkce_verifier,next_path,provider_version,user_session_epoch,created_at,expires_at
			FROM oidc_auth_flows WHERE state=$1`, state))
		if err != nil {
			return err
		}
		if f.ProviderID != providerID || subtle.ConstantTimeCompare([]byte(f.BindingHash), []byte(bindingHash)) != 1 || !f.ExpiresAt.After(now) {
			return ErrInvalid
		}
		if err := checkOIDCFlowProviderTx(ctx, tx, providerID, f.ProviderVersion, f.Purpose, allowOAuthBind); err != nil {
			return err
		}
		if f.Purpose != "login" {
			if f.UserID != userID || f.SessionHash != sessionHash {
				return ErrInvalid
			}
			actor := Actor{UserID: f.UserID, SessionHash: f.SessionHash, ProxyUsername: proxyUsername, SessionEpoch: f.SessionEpoch}
			if err := s.verifyActorTx(ctx, tx, actor, now, true); err != nil {
				return err
			}
			f.ProxyUsername = proxyUsername
		}
		if err := changedOne(tx.ExecContext(ctx, `DELETE FROM oidc_auth_flows WHERE flow_id=$1 AND state=$2 AND created_at=$3`,
			f.ID, f.State, f.CreatedAt.UnixNano())); err != nil {
			return err
		}
		result = f
		return nil
	})
	if err != nil {
		return OIDCFlow{}, err
	}
	return result, nil
}
