package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const maxAccessTokenTTL = time.Hour
const replayRevocationTimeout = 5 * time.Second

func validAccessTTL(ttl time.Duration) bool {
	return ttl > 0 && ttl <= maxAccessTokenTTL
}

// Authorization describes one independently revocable OAuth grant.
// LastUsedAt is its most recent token issue or refresh.
type Authorization struct {
	ID, UserID, DisplayName, Email, Scope, Resource    string
	DeviceScope                                        device.DeviceScope
	Client                                             Client
	IssuedAt, LastUsedAt, ExpiresAt, AbsoluteExpiresAt time.Time
	Refreshable                                        bool
}

// AuthenticateOAuthAccess checks the signed token's user, grant, and
// revocation epochs against one database snapshot and returns its live device scope.
func (s *Store) AuthenticateOAuthAccess(ctx context.Context, version int64, userID string, userEpoch int64, clientID, grantID string) (device.DeviceScope, error) {
	if version < 0 || userID == "" || userEpoch < 1 || clientID == "" || grantID == "" {
		return device.DeviceScope{}, ErrInvalid
	}
	var globalEpoch, rawScope string
	err := s.db.QueryRowContext(ctx, `SELECT st.value, g.device_scope FROM system_state st
		JOIN oauth_grants g ON g.grant_id = $4 AND g.client_id = $3 AND g.user_id = $1
			AND g.user_epoch = $2 AND g.revoked_at IS NULL
		JOIN users u ON u.user_id = g.user_id AND u.status = 'active' AND u.token_epoch = g.user_epoch
		JOIN oauth_clients c ON c.client_id = g.client_id AND c.revoked_at IS NULL
		WHERE st.key = 'token_epoch'`,
		userID, userEpoch, clientID, grantID).Scan(&globalEpoch, &rawScope)
	if err != nil {
		return device.DeviceScope{}, onNoRows(err, ErrInvalid)
	}
	if err := checkAccessEpoch(globalEpoch, version); err != nil {
		return device.DeviceScope{}, err
	}
	return device.ParseDeviceScope(rawScope)
}

func checkAccessEpoch(value string, version int64) error {
	epoch, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return err
	}
	if epoch != version {
		return ErrInvalid
	}
	return nil
}

// Grants includes active code-only and refreshable OAuth authorizations.
func (s *Store) Grants(ctx context.Context) ([]Authorization, error) {
	return s.grants(ctx, "")
}

// GrantsOwned returns only the caller's active OAuth authorizations.
func (s *Store) GrantsOwned(ctx context.Context, userID string) ([]Authorization, error) {
	if userID == "" {
		return nil, ErrInvalid
	}
	return s.grants(ctx, userID)
}

func (s *Store) grants(ctx context.Context, userID string) ([]Authorization, error) {
	// Grant listings omit client secrets and client-wide activity.
	return appendRows(ctx, s.db, []Authorization{}, scanAuthorization, `SELECT g.client_id, '' AS client_secret_hash, c.client_name,
		c.redirect_uris, c.token_endpoint_auth_method, c.grant_types, c.is_static, c.created_at, NULL AS first_authorized_at, NULL AS last_used_at,
		g.grant_id, g.user_id, u.display_name, g.user_email, g.scope, g.resource, g.device_scope, g.issued_at, g.last_issued_at,
		COALESCE(g.refresh_expires_at, g.access_valid_until), g.absolute_expires_at, g.refreshable
		FROM oauth_grants g
		JOIN oauth_clients c ON c.client_id = g.client_id AND c.revoked_at IS NULL
		JOIN users u ON u.user_id = g.user_id AND u.status = 'active' AND u.token_epoch = g.user_epoch
		WHERE g.revoked_at IS NULL AND ($1 = '' OR g.user_id = $1)
		AND (g.refresh_expires_at > $2 OR g.access_valid_until > $2)
		ORDER BY g.issued_at DESC, g.grant_id`, userID, time.Now().UnixNano())
}

func scanAuthorization(row scanner) (Authorization, error) {
	var g Authorization
	var rawScope string
	var issued, last, expires, absolute int64
	client, err := scanClientWithMetadata(row, &g.ID, &g.UserID, &g.DisplayName, &g.Email, &g.Scope, &g.Resource, &rawScope,
		&issued, &last, &expires, &absolute, &g.Refreshable)
	if err != nil {
		return Authorization{}, err
	}
	scope, err := device.ParseDeviceScope(rawScope)
	if err != nil {
		return Authorization{}, err
	}
	g.DeviceScope = scope
	g.Client = client
	g.IssuedAt, g.LastUsedAt = time.Unix(0, issued).UTC(), time.Unix(0, last).UTC()
	g.ExpiresAt, g.AbsoluteExpiresAt = time.Unix(0, expires).UTC(), time.Unix(0, absolute).UTC()
	return g, nil
}

// SetOAuthGrantDeviceScopeOwned updates an active OAuth grant's device scope for its owner.
func (s *Store) SetOAuthGrantDeviceScopeOwned(ctx context.Context, grantID, userID string, scope device.DeviceScope) (changed bool, narrowed bool, err error) {
	_, changed, narrowed, err = s.setOAuthGrantDeviceScope(ctx, grantID, userID, "", scope, nil)
	return changed, narrowed, err
}

// SetOAuthGrantDeviceScopeForActor updates an active OAuth grant's device scope,
// requiring recent Console reauthentication whenever device access expands.
func (s *Store) SetOAuthGrantDeviceScopeForActor(ctx context.Context, grantID, expectedRevision string, scope device.DeviceScope, actor Actor) (nextRevision string, changed bool, narrowed bool, err error) {
	if expectedRevision == "" {
		return "", false, false, ErrInvalid
	}
	return s.setOAuthGrantDeviceScope(ctx, grantID, actor.UserID, expectedRevision, scope, &actor)
}

func (s *Store) setOAuthGrantDeviceScope(ctx context.Context, grantID, userID, expectedRevision string, scope device.DeviceScope, actor *Actor) (nextRevision string, changed bool, narrowed bool, err error) {
	if userID == "" || actor != nil && actor.UserID != userID {
		return "", false, false, ErrInvalid
	}
	normalized, nextJSON, rawDeviceIDs, err := prepareDeviceScope(scope)
	if err != nil {
		return "", false, false, err
	}
	if grantID == "" {
		return "", false, false, ErrNotFound
	}
	err = s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		var prevRaw string
		err := tx.QueryRowContext(ctx, `SELECT g.device_scope
			FROM oauth_grants g
			JOIN users u ON u.user_id = g.user_id AND u.status = 'active' AND u.token_epoch = g.user_epoch
			JOIN oauth_clients c ON c.client_id = g.client_id AND c.revoked_at IS NULL
			WHERE g.grant_id = $1 AND g.user_id = $2 AND g.revoked_at IS NULL
			AND (g.refresh_expires_at > $3 OR g.access_valid_until > $3)`,
			grantID, userID, now.UnixNano()).Scan(&prevRaw)
		if errors.Is(err, sql.ErrNoRows) {
			if actor != nil {
				baseActor := *actor
				baseActor.RequireReauth = false
				if actorErr := s.verifyActorTx(ctx, tx, baseActor, now, true); actorErr != nil {
					return actorErr
				}
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		prevScope, err := device.ParseDeviceScope(prevRaw)
		if err != nil {
			return err
		}
		if actor != nil {
			baseActor := *actor
			baseActor.RequireReauth = false
			if err := s.verifyActorTx(ctx, tx, baseActor, now, true); err != nil {
				return err
			}
		}
		if expectedRevision != "" && expectedRevision != device.GrantScopeRevision(grantID, prevScope) {
			return ErrConflict
		}
		narrowed = prevScope.ExpandsAccessOver(normalized)
		if actor != nil {
			checked := *actor
			checked.RequireReauth = checked.RequireReauth || normalized.ExpandsAccessOver(prevScope)
			if err := s.verifyActorTx(ctx, tx, checked, now, true); err != nil {
				return err
			}
		}
		for _, devID := range rawDeviceIDs {
			if err := s.requireDeviceOwnerTx(ctx, tx, devID, userID); err != nil {
				return err
			}
		}
		if !normalized.Equal(prevScope) {
			if err := changedOne(tx.ExecContext(ctx, `UPDATE oauth_grants SET device_scope = $1
				WHERE grant_id = $2 AND user_id = $3 AND revoked_at IS NULL`,
				nextJSON, grantID, userID)); err != nil {
				return err
			}
			changed = true
		}
		nextRevision = device.GrantScopeRevision(grantID, normalized)
		return nil
	})
	if err != nil {
		return "", false, false, err
	}
	return nextRevision, changed, narrowed, nil
}

// RevokeOAuthGrantOwned revokes an OAuth grant scoped to its active owner.
func (s *Store) RevokeOAuthGrantOwned(ctx context.Context, grantID, userID string) error {
	return s.revokeOAuthGrantOwned(ctx, grantID, userID, nil)
}

// RevokeOAuthGrantForActor rechecks the Console session in the revocation transaction.
func (s *Store) RevokeOAuthGrantForActor(ctx context.Context, grantID string, actor Actor) error {
	return s.revokeOAuthGrantOwned(ctx, grantID, actor.UserID, &actor)
}

func (s *Store) revokeOAuthGrantOwned(ctx context.Context, grantID, userID string, actor *Actor) error {
	if grantID == "" || userID == "" {
		return ErrInvalid
	}
	return s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if actor == nil {
			if _, err := activeUserEpochTx(ctx, tx, userID); err != nil {
				return err
			}
		}
		var id string
		err := tx.QueryRowContext(ctx, `UPDATE oauth_grants SET revoked_at = $1
			WHERE grant_id = $2 AND user_id = $3 AND revoked_at IS NULL RETURNING grant_id`,
			now.UnixNano(), grantID, userID).Scan(&id)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		err = tx.QueryRowContext(ctx, `SELECT grant_id FROM oauth_grants
			WHERE grant_id = $1 AND user_id = $2 AND revoked_at IS NOT NULL`, grantID, userID).Scan(&id)
		return onNoRows(err, ErrInvalid)
	})
}

// RevokeOAuthGrantByID revokes a grant when its client matches. Callers must
// verify the access JWT or establish the grant identity before calling it.
func (s *Store) RevokeOAuthGrantByID(ctx context.Context, grantID, clientID string) (string, bool, error) {
	_, userID, revoked, err := s.revokeClientGrant(ctx, grantID, clientID, false)
	return userID, revoked, err
}

// RevokeRefreshGrant revokes the grant of a refresh token held by the client.
func (s *Store) RevokeRefreshGrant(ctx context.Context, tokenHash, clientID string) (grantID, userID string, revoked bool, err error) {
	return s.revokeClientGrant(ctx, tokenHash, clientID, true)
}

func (s *Store) revokeClientGrant(ctx context.Context, id, clientID string, byRefreshToken bool) (grantID, userID string, revoked bool, err error) {
	if id == "" || clientID == "" {
		return "", "", false, ErrInvalid
	}
	selector := "$2"
	if byRefreshToken {
		selector = `(SELECT grant_id FROM oauth_refresh_tokens WHERE token_hash = $2)`
	}
	err = s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		err := tx.QueryRowContext(ctx, `UPDATE oauth_grants SET revoked_at = $1
			WHERE grant_id = `+selector+` AND client_id = $3 AND revoked_at IS NULL RETURNING grant_id, user_id`,
			now.UnixNano(), id, clientID).Scan(&grantID, &userID)
		revoked = err == nil
		return onNoRows(err, nil)
	})
	if err != nil {
		return "", "", false, err
	}
	return grantID, userID, revoked, nil
}

// ReplayRevocationError identifies a detected replay whose revocation could not commit.
type ReplayRevocationError struct {
	GrantID string
	UserID  string
	Err     error
}

func (e *ReplayRevocationError) Error() string { return "replayed OAuth grant revocation failed" }
func (e *ReplayRevocationError) Unwrap() error { return e.Err }

// revokeReplayedGrant starts an independent L1 X transaction after the L1 S
// transaction that established the replay has ended.
func (s *Store) revokeReplayedGrant(ctx context.Context, grantID, clientID, userID string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), replayRevocationTimeout)
	defer cancel()
	owner, revoked, err := s.RevokeOAuthGrantByID(ctx, grantID, clientID)
	if err != nil {
		return "", false, &ReplayRevocationError{GrantID: grantID, UserID: userID, Err: err}
	}
	return owner, revoked, nil
}
