package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// RefreshReplayError identifies the grant revoked after a refresh token replay.
type RefreshReplayError struct {
	GrantID string
	UserID  string
}

func (e *RefreshReplayError) Error() string { return "refresh token replay: " + ErrInvalid.Error() }
func (e *RefreshReplayError) Unwrap() error { return ErrInvalid }

type refreshToken struct {
	expires     int64
	rotated     sql.NullInt64
	replacement sql.NullString
}

func loadRefreshToken(ctx context.Context, tx *sql.Tx, hash, grantID string) (refreshToken, error) {
	var token refreshToken
	err := tx.QueryRowContext(ctx, `SELECT expires_at, rotated_at, replaced_by_hash
		FROM oauth_refresh_tokens WHERE token_hash = $1 AND grant_id = $2`, hash, grantID).
		Scan(&token.expires, &token.rotated, &token.replacement)
	return token, onNoRows(err, ErrInvalid)
}

func lockRefreshGrant(ctx context.Context, tx *sql.Tx, tokenHash, clientID, resource string, confidential bool) (Grant, int64, error) {
	authFilter := `AND c.token_endpoint_auth_method = 'none'`
	if confidential {
		authFilter = `AND c.token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post')`
	}
	query := `SELECT g.grant_id, g.user_id, g.user_epoch, g.user_email, g.scope, g.resource, g.device_scope, g.absolute_expires_at
		FROM oauth_grants g JOIN oauth_refresh_tokens t ON t.grant_id = g.grant_id
		JOIN users u ON u.user_id = g.user_id AND u.status = 'active' AND u.token_epoch = g.user_epoch
		JOIN oauth_clients c ON c.client_id = g.client_id AND c.revoked_at IS NULL ` + authFilter + `
		WHERE t.token_hash = $1 AND g.client_id = $2 AND ($3 = '' OR g.resource = $3)
		AND g.refreshable = TRUE AND g.revoked_at IS NULL FOR UPDATE OF g`
	grant := Grant{ClientID: clientID}
	var rawScope string
	var absolute int64
	err := tx.QueryRowContext(ctx, query, tokenHash, clientID, resource).Scan(
		&grant.GrantID, &grant.UserID, &grant.UserEpoch, &grant.Email, &grant.Scope, &grant.Resource, &rawScope, &absolute)
	if err != nil {
		return Grant{}, 0, onNoRows(err, ErrInvalid)
	}
	parsedScope, err := device.ParseDeviceScope(rawScope)
	if err != nil {
		return Grant{}, 0, err
	}
	grant.DeviceScope = parsedScope
	return grant, absolute, nil
}

func finishRefreshGrant(ctx context.Context, tx *sql.Tx, grant *Grant, now time.Time, accessTTL time.Duration, refreshUntil sql.NullInt64) error {
	nanos := now.UnixNano()
	_, err := tx.ExecContext(ctx, `UPDATE oauth_grants SET last_issued_at = $1,
		access_valid_until = CASE WHEN access_valid_until < $2 THEN $2 ELSE access_valid_until END,
		refresh_expires_at = COALESCE($3, refresh_expires_at) WHERE grant_id = $4`,
		nanos, now.Add(accessTTL).UnixNano(), refreshUntil, grant.GrantID)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE oauth_clients SET last_used_at = $1 WHERE client_id = $2`, nanos, grant.ClientID)
	if err != nil {
		return err
	}
	grant.Epoch, err = epochTx(ctx, tx)
	return err
}

// RenewRefresh extends a client-constrained refresh token in place for confidential clients.
func (s *Store) RenewRefresh(ctx context.Context, tokenHash, clientID, resource string, accessTTL time.Duration) (Grant, error) {
	if tokenHash == "" || clientID == "" || !validAccessTTL(accessTTL) {
		return Grant{}, ErrInvalid
	}
	var grant Grant
	err := s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		locked, absolute, err := lockRefreshGrant(ctx, tx, tokenHash, clientID, resource, true)
		if err != nil {
			return err
		}
		// Sample time and read the token after acquiring the grant row lock.
		now := time.Now().UTC()
		nanos := now.UnixNano()
		if absolute <= nanos {
			return ErrInvalid
		}
		token, err := loadRefreshToken(ctx, tx, tokenHash, locked.GrantID)
		if err != nil {
			return err
		}
		if token.rotated.Valid || token.replacement.Valid || token.expires <= nanos {
			return ErrInvalid
		}
		refreshUntil := sql.NullInt64{Int64: min(now.Add(refreshTTL).UnixNano(), absolute), Valid: true}
		if err := changedOne(tx.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET expires_at = $1
			WHERE token_hash = $2 AND grant_id = $3 AND rotated_at IS NULL AND replaced_by_hash IS NULL`,
			refreshUntil.Int64, tokenHash, locked.GrantID)); err != nil {
			return err
		}
		if err := finishRefreshGrant(ctx, tx, &locked, now, accessTTL, refreshUntil); err != nil {
			return err
		}
		grant = locked
		return nil
	})
	if err != nil {
		return Grant{}, err
	}
	return grant, nil
}

// RotateRefresh serializes rotations of the same public-client grant. The grace
// period only allows a retry whose immediate successor is still active.
func (s *Store) RotateRefresh(ctx context.Context, tokenHash, nextHash, clientID, resource string, accessTTL time.Duration) (Rotation, error) {
	if tokenHash == "" || nextHash == "" || nextHash == tokenHash || clientID == "" || !validAccessTTL(accessTTL) {
		return Rotation{}, ErrInvalid
	}
	var rotation Rotation
	err := s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		grant, absolute, err := lockRefreshGrant(ctx, tx, tokenHash, clientID, resource, false)
		if err != nil {
			return err
		}
		// Sample time and read the token after acquiring the grant row lock.
		// A concurrent rotation may have committed while this transaction waited.
		now := time.Now().UTC()
		nanos := now.UnixNano()
		if absolute <= nanos {
			return ErrInvalid
		}
		token, err := loadRefreshToken(ctx, tx, tokenHash, grant.GrantID)
		if err != nil {
			return err
		}
		var refreshUntil sql.NullInt64
		if token.rotated.Valid {
			elapsed := now.Sub(time.Unix(0, token.rotated.Int64))
			if elapsed > refreshGrace || elapsed < -5*time.Second {
				return &RefreshReplayError{GrantID: grant.GrantID, UserID: grant.UserID}
			}
			successorHash := token.replacement.String
			if successorHash == "" || successorHash == tokenHash {
				return ErrInvalid
			}
			successor, err := loadRefreshToken(ctx, tx, successorHash, grant.GrantID)
			if err != nil {
				return err
			}
			if successor.rotated.Valid {
				return &RefreshReplayError{GrantID: grant.GrantID, UserID: grant.UserID}
			}
			if successor.expires <= nanos || successor.replacement.Valid {
				return ErrInvalid
			}
			rotation.ActiveHash = successorHash
		} else {
			if token.expires <= nanos || token.replacement.Valid {
				return ErrInvalid
			}
			refreshUntil = sql.NullInt64{Int64: min(now.Add(refreshTTL).UnixNano(), absolute), Valid: true}
			if err := replaceRefreshToken(ctx, tx, grant.GrantID, tokenHash, nextHash, nanos, refreshUntil.Int64); err != nil {
				return err
			}
			rotation.ActiveHash = nextHash
		}
		if err := finishRefreshGrant(ctx, tx, &grant, now, accessTTL, refreshUntil); err != nil {
			return err
		}
		rotation.Grant = grant
		return nil
	})
	var replay *RefreshReplayError
	if errors.As(err, &replay) {
		userID, revoked, err := s.revokeReplayedGrant(ctx, replay.GrantID, clientID, replay.UserID)
		if err != nil {
			return Rotation{}, err
		}
		if !revoked {
			return Rotation{}, ErrInvalid
		}
		return Rotation{}, &RefreshReplayError{GrantID: replay.GrantID, UserID: userID}
	}
	if err != nil {
		return Rotation{}, err
	}
	return rotation, nil
}

func insertRefreshToken(ctx context.Context, tx *sql.Tx, grantID, hash string, now, expires int64) error {
	return changedOne(tx.ExecContext(ctx, `INSERT INTO oauth_refresh_tokens (token_hash, grant_id, issued_at, expires_at)
		VALUES ($1,$2,$3,$4) ON CONFLICT (token_hash) DO NOTHING`, hash, grantID, now, expires))
}

func replaceRefreshToken(ctx context.Context, tx *sql.Tx, grantID, oldHash, nextHash string, now, expires int64) error {
	if err := insertRefreshToken(ctx, tx, grantID, nextHash, now, expires); err != nil {
		return err
	}
	return changedOne(tx.ExecContext(ctx, `UPDATE oauth_refresh_tokens SET rotated_at = $1, replaced_by_hash = $2
		WHERE token_hash = $3 AND rotated_at IS NULL`, now, nextHash, oldHash))
}
