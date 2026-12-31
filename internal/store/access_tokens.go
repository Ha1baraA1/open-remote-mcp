package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

const (
	// PATPrefix unambiguously distinguishes Personal Access Tokens from Ed25519 JWTs.
	PATPrefix                    = "rmcp_pat_"
	PATGrantPrefix               = "pat:"
	PATClientPrefix              = "pat:"
	patTokenIDPrefix             = "pat_"
	maxActiveAccessTokens        = 256
	maxActiveAccessTokensPerUser = 64
	patLastUsedThrottle          = time.Minute
	patCleanupRetention          = 30 * 24 * time.Hour
)

// AccessToken describes a non-browser Personal Access Token for direct /mcp calls.
// The plaintext secret is never stored; only its SHA-256 hash is persisted.
type AccessToken struct {
	ID           string             `json:"id"`
	GrantID      string             `json:"grant_id"`
	Name         string             `json:"name"`
	Subject      string             `json:"subject"`
	OwnerUserID  string             `json:"owner_user_id"`
	UserEpoch    int64              `json:"-"`
	DeviceScope  device.DeviceScope `json:"device_scope"`
	AllowedTools []string           `json:"allowed_tools,omitempty"`
	Epoch        int64              `json:"-"`
	CreatedAt    time.Time          `json:"created_at"`
	ExpiresAt    *time.Time         `json:"expires_at,omitempty"`
	LastUsedAt   *time.Time         `json:"last_used_at,omitempty"`
	RevokedAt    *time.Time         `json:"revoked_at,omitempty"`
}

// CreateAccessTokenInput configures a new Personal Access Token.
type CreateAccessTokenInput struct {
	Name              string
	OwnerUserID       string
	ExpectedUserEpoch int64
	DeviceScope       device.DeviceScope
	AllowedTools      []string
	TTL               time.Duration // 0 means no expiration
}

// HashPAT returns the hex-encoded SHA-256 digest of a raw PAT.
func HashPAT(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ValidPATFormat reports whether raw has the exact PAT prefix and 32-byte base64url suffix.
func ValidPATFormat(raw string) bool {
	suffix, ok := strings.CutPrefix(raw, PATPrefix)
	return ok && validBase64Token(suffix)
}

func validBase64Token(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 32
}

// ValidAccessTokenID reports whether id is a valid PAT identifier.
func ValidAccessTokenID(id string) bool {
	if !strings.HasPrefix(id, patTokenIDPrefix) || len(id) <= len(patTokenIDPrefix) || len(id) > 64 {
		return false
	}
	for _, r := range id[len(patTokenIDPrefix):] {
		if (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// ValidAccessTokenName validates a human-readable PAT name.
func ValidAccessTokenName(name string) bool {
	return validPATText(name, 128)
}

// AccessTokenNamesByIDs resolves human-readable names for PATs, including expired or revoked tokens referenced by historical jobs.
func (s *Store) AccessTokenNamesByIDs(ctx context.Context, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx, `SELECT token_id, name FROM access_tokens WHERE token_id IN `+placeholderTuple(1, len(ids)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		if name != "" {
			out[id] = name
		}
	}
	return out, rows.Err()
}

func validPATText(value string, limit int) bool {
	return value != "" && len(value) <= limit && strings.TrimSpace(value) == value &&
		utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

func generatePATSecret() (string, string, error) {
	var b [32]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", "", err
	}
	raw := PATPrefix + base64.RawURLEncoding.EncodeToString(b[:])
	return raw, HashPAT(raw), nil
}

func validatePATAllowedTools(values []string) error {
	for _, value := range values {
		if !device.ValidPATAllowedTool(value) {
			return ErrInvalid
		}
	}
	return nil
}

// CreateAccessToken persists a new PAT and returns its metadata plus the one-time plaintext token.
func (s *Store) CreateAccessToken(ctx context.Context, input CreateAccessTokenInput) (AccessToken, string, error) {
	return s.createAccessToken(ctx, input, nil)
}

// CreateAccessTokenForActor rechecks the Console actor under the write lock.
func (s *Store) CreateAccessTokenForActor(ctx context.Context, input CreateAccessTokenInput, actor Actor) (AccessToken, string, error) {
	actor.RequireReauth = true
	return s.createAccessToken(ctx, input, &actor)
}

func (s *Store) createAccessToken(ctx context.Context, input CreateAccessTokenInput, actor *Actor) (AccessToken, string, error) {
	if !ValidAccessTokenName(input.Name) || !validPATText(input.OwnerUserID, 256) || input.ExpectedUserEpoch <= 0 ||
		input.TTL < 0 || actor != nil && actor.UserID != input.OwnerUserID {
		return AccessToken{}, "", ErrInvalid
	}
	normalizedScope, scopeJSON, rawDeviceIDs, err := prepareDeviceScope(input.DeviceScope)
	if err != nil {
		return AccessToken{}, "", err
	}
	if err := validatePATAllowedTools(input.AllowedTools); err != nil {
		return AccessToken{}, "", err
	}
	tools := append([]string{}, input.AllowedTools...)
	slices.Sort(tools)
	tools = slices.Compact(tools)
	toolsJSON := stringListJSON(tools)
	rawToken, tokenHash, err := generatePATSecret()
	if err != nil {
		return AccessToken{}, "", err
	}
	tokenID := patTokenIDPrefix + rand.Text()
	grantID := PATGrantPrefix + rand.Text()

	var created AccessToken
	plan := txPlan{Locks: []lockReq{{lockAuthzGate, modeShared}, {lockTokenCap, modeExclusive}}}
	err = s.updateAs(ctx, plan, actor, func(tx *sql.Tx, now time.Time) error {
		userEpoch, err := activeUserEpochTx(ctx, tx, input.OwnerUserID)
		if err != nil {
			return err
		}
		if userEpoch != input.ExpectedUserEpoch {
			return ErrInvalid
		}
		epoch, err := epochTx(ctx, tx)
		if err != nil {
			return err
		}
		for _, id := range rawDeviceIDs {
			if err := s.requireDeviceOwnerTx(ctx, tx, id, input.OwnerUserID); err != nil {
				return err
			}
		}
		var activeCount, userActiveCount int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN a.owner_user_id = $2 THEN 1 ELSE 0 END),0) FROM access_tokens a JOIN users u ON u.user_id = a.owner_user_id AND u.status = 'active' AND u.token_epoch = a.user_epoch WHERE a.revoked_at IS NULL AND a.token_epoch = $3 AND (a.expires_at IS NULL OR a.expires_at > $1)`, now.UnixNano(), input.OwnerUserID, epoch).Scan(&activeCount, &userActiveCount); err != nil {
			return err
		}
		if activeCount >= maxActiveAccessTokens || userActiveCount >= maxActiveAccessTokensPerUser {
			return ErrLimit
		}
		var expiresAt sql.NullInt64
		if input.TTL > 0 {
			expiresAt = sql.NullInt64{Int64: now.Add(input.TTL).UnixNano(), Valid: true}
			if expiresAt.Int64 <= now.UnixNano() {
				return ErrInvalid
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_tokens
			(token_id, token_hash, grant_id, name, owner_user_id, device_scope, allowed_tools, token_epoch, user_epoch, created_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			tokenID, tokenHash, grantID, input.Name, input.OwnerUserID, scopeJSON, toolsJSON, epoch, userEpoch, now.UnixNano(), expiresAt); err != nil {
			return err
		}
		created = AccessToken{
			ID:           tokenID,
			GrantID:      grantID,
			Name:         input.Name,
			Subject:      input.OwnerUserID,
			OwnerUserID:  input.OwnerUserID,
			UserEpoch:    userEpoch,
			DeviceScope:  normalizedScope,
			AllowedTools: tools,
			Epoch:        epoch,
			CreatedAt:    now,
			ExpiresAt:    optionalTime(expiresAt),
		}
		return nil
	})
	if err != nil {
		return AccessToken{}, "", err
	}
	return created, rawToken, nil
}

const accessTokenQuery = `SELECT a.token_id, a.grant_id, a.name, a.owner_user_id,
	a.device_scope, a.allowed_tools, a.token_epoch, a.user_epoch, a.created_at, a.expires_at, a.last_used_at, s.value
	FROM access_tokens a
	JOIN users u ON u.user_id = a.owner_user_id AND u.status = 'active' AND u.token_epoch = a.user_epoch
	JOIN system_state s ON s.key = 'token_epoch'
	WHERE a.revoked_at IS NULL`

// Expired tokens stay visible in the Console but cannot authenticate or rotate.
const liveAccessTokenQuery = accessTokenQuery + ` AND (a.expires_at IS NULL OR a.expires_at > $1)`

var errInvalidStoredPATTools = errors.New("invalid stored PAT allowed_tools")

func scanAccessToken(row scanner) (AccessToken, error) {
	var t AccessToken
	var devices []byte
	var tools sql.NullString
	var currentEpoch string
	var created int64
	var expires, lastUsed sql.NullInt64
	err := row.Scan(&t.ID, &t.GrantID, &t.Name, &t.OwnerUserID, &devices, &tools,
		&t.Epoch, &t.UserEpoch, &created, &expires, &lastUsed, &currentEpoch)
	if err != nil {
		return AccessToken{}, onNoRows(err, ErrInvalid)
	}
	if err := checkAccessEpoch(currentEpoch, t.Epoch); err != nil {
		return AccessToken{}, err
	}
	scope, err := device.ParseDeviceScope(string(devices))
	if err != nil {
		return AccessToken{}, err
	}
	t.DeviceScope = scope
	t.AllowedTools, err = parsePATAllowedTools(tools)
	if err != nil {
		// AccessTokens skips stale epochs (ErrInvalid), never corrupt scopes.
		return AccessToken{}, errInvalidStoredPATTools
	}
	t.Subject = t.OwnerUserID
	t.CreatedAt = time.Unix(0, created).UTC()
	t.ExpiresAt, t.LastUsedAt = optionalTime(expires), optionalTime(lastUsed)
	return t, nil
}

// RecheckAccessToken reloads the original PAT grant without recording another use.
// A rotation keeps the token ID but replaces its grant.
func (s *Store) RecheckAccessToken(ctx context.Context, tokenID, grantID string) (device.DeviceScope, []string, error) {
	t, err := scanAccessToken(s.db.QueryRowContext(ctx, accessTokenQuery+` AND a.token_id = $1 AND a.grant_id = $2`, tokenID, grantID))
	if err != nil {
		return device.DeviceScope{}, nil, err
	}
	if t.ExpiresAt != nil && !time.Now().Before(*t.ExpiresAt) {
		return device.DeviceScope{}, nil, ErrInvalid
	}
	return t.DeviceScope, t.AllowedTools, nil
}

// AuthenticateAccessToken verifies a hashed PAT against revocation, expiration,
// and the global token_epoch in a single snapshot query.
func (s *Store) AuthenticateAccessToken(ctx context.Context, tokenHash string) (AccessToken, error) {
	if len(tokenHash) != 64 {
		return AccessToken{}, ErrInvalid
	}
	now := time.Now().UTC()
	t, err := scanAccessToken(s.db.QueryRowContext(ctx, liveAccessTokenQuery+` AND a.token_hash = $2`, now.UnixNano(), tokenHash))
	if err != nil {
		return AccessToken{}, err
	}
	// Throttle last_used_at writes to avoid write contention on high-frequency CLI/script calls.
	if t.LastUsedAt == nil || now.Sub(*t.LastUsedAt) >= patLastUsedThrottle {
		cutoff := now.Add(-patLastUsedThrottle).UnixNano()
		_, _ = s.db.ExecContext(ctx, `UPDATE access_tokens SET last_used_at = $1
			WHERE token_id = $2 AND revoked_at IS NULL AND (last_used_at IS NULL OR last_used_at <= $3)`,
			now.UnixNano(), t.ID, cutoff)
		t.LastUsedAt = &now
	}
	return t, nil
}

// AccessTokens returns non-revoked PATs with current epochs, including expired
// tokens, ordered newest-first.
func (s *Store) AccessTokens(ctx context.Context) ([]AccessToken, error) {
	return s.accessTokens(ctx, "")
}

func (s *Store) AccessTokensOwned(ctx context.Context, owner string) ([]AccessToken, error) {
	if owner == "" {
		return nil, ErrInvalid
	}
	return s.accessTokens(ctx, owner)
}

func (s *Store) accessTokens(ctx context.Context, owner string) ([]AccessToken, error) {
	rows, err := s.db.QueryContext(ctx, accessTokenQuery+` AND ($1 = '' OR a.owner_user_id = $1)
		ORDER BY a.created_at DESC, a.token_id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tokens := []AccessToken{}
	for rows.Next() {
		t, err := scanAccessToken(rows)
		if errors.Is(err, ErrInvalid) {
			continue
		}
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

// RotateAccessTokenOwned replaces a PAT's secret and grant for its owner.
func (s *Store) RotateAccessTokenOwned(ctx context.Context, id, owner string, expectedUserEpoch int64) (AccessToken, string, string, error) {
	return s.rotateAccessTokenOwned(ctx, id, owner, expectedUserEpoch, nil)
}

// RotateAccessTokenForActor rechecks the Console actor under the write lock.
func (s *Store) RotateAccessTokenForActor(ctx context.Context, id, owner string, expectedUserEpoch int64, actor Actor) (AccessToken, string, string, error) {
	actor.RequireReauth = true
	return s.rotateAccessTokenOwned(ctx, id, owner, expectedUserEpoch, &actor)
}

func (s *Store) rotateAccessTokenOwned(ctx context.Context, id, owner string, expectedUserEpoch int64, actor *Actor) (AccessToken, string, string, error) {
	if !ValidAccessTokenID(id) || owner == "" || expectedUserEpoch <= 0 || actor != nil && actor.UserID != owner {
		return AccessToken{}, "", "", ErrInvalid
	}
	rawToken, newHash, err := generatePATSecret()
	if err != nil {
		return AccessToken{}, "", "", err
	}
	newGrantID := PATGrantPrefix + rand.Text()
	var updated AccessToken
	var oldGrantID string
	err = s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		t, err := scanAccessToken(tx.QueryRowContext(ctx, liveAccessTokenQuery+`
			AND a.token_id = $2 AND a.owner_user_id = $3 AND a.user_epoch = $4`, now.UnixNano(), id, owner, expectedUserEpoch))
		if err != nil {
			return err
		}
		oldGrantID, updated = t.GrantID, t
		updated.GrantID, updated.LastUsedAt = newGrantID, nil
		return changedOne(tx.ExecContext(ctx, `UPDATE access_tokens
			SET token_hash = $1, grant_id = $2, last_used_at = NULL
			WHERE token_id = $3 AND owner_user_id = $4 AND revoked_at IS NULL AND token_epoch = $5 AND user_epoch = $6`,
			newHash, newGrantID, id, owner, t.Epoch, t.UserEpoch))
	})
	if err != nil {
		return AccessToken{}, "", "", err
	}
	return updated, rawToken, oldGrantID, nil
}

// RevokeAccessTokenOwned revokes an owner's PAT and returns its grant ID.
func (s *Store) RevokeAccessTokenOwned(ctx context.Context, id, owner string) (string, error) {
	return s.revokeAccessTokenOwned(ctx, id, owner, nil)
}

// RevokeAccessTokenForActor rechecks the Console actor under the write lock.
func (s *Store) RevokeAccessTokenForActor(ctx context.Context, id, owner string, actor Actor) (string, error) {
	return s.revokeAccessTokenOwned(ctx, id, owner, &actor)
}

func (s *Store) revokeAccessTokenOwned(ctx context.Context, id, owner string, actor *Actor) (string, error) {
	if !ValidAccessTokenID(id) || owner == "" || actor != nil && actor.UserID != owner {
		return "", ErrInvalid
	}
	var grantID string
	err := s.updateAs(ctx, authzExclusive, actor, func(tx *sql.Tx, now time.Time) error {
		if _, err := activeUserEpochTx(ctx, tx, owner); err != nil {
			return err
		}
		err := tx.QueryRowContext(ctx, `SELECT grant_id FROM access_tokens WHERE token_id = $1 AND owner_user_id = $2`, id, owner).Scan(&grantID)
		if err != nil {
			return onNoRows(err, ErrInvalid)
		}
		_, err = tx.ExecContext(ctx, `UPDATE access_tokens SET revoked_at = $1 WHERE token_id = $2 AND owner_user_id = $3 AND revoked_at IS NULL`, now.UnixNano(), id, owner)
		return err
	})
	if err != nil {
		return "", err
	}
	return grantID, nil
}

// SetAccessTokenDeviceScopeOwned updates a live PAT's device scope for its owner.
func (s *Store) SetAccessTokenDeviceScopeOwned(ctx context.Context, id, owner string, scope device.DeviceScope) (grantID string, changed bool, narrowed bool, err error) {
	grantID, _, changed, narrowed, err = s.setAccessTokenDeviceScope(ctx, id, owner, "", scope, nil)
	return grantID, changed, narrowed, err
}

// SetAccessTokenDeviceScopeForActor updates a live PAT's device scope,
// requiring recent Console reauthentication whenever device access expands.
func (s *Store) SetAccessTokenDeviceScopeForActor(ctx context.Context, id, expectedRevision string, scope device.DeviceScope, actor Actor) (grantID string, nextRevision string, changed bool, narrowed bool, err error) {
	if expectedRevision == "" {
		return "", "", false, false, ErrInvalid
	}
	return s.setAccessTokenDeviceScope(ctx, id, actor.UserID, expectedRevision, scope, &actor)
}

func (s *Store) setAccessTokenDeviceScope(ctx context.Context, id, owner, expectedRevision string, scope device.DeviceScope, actor *Actor) (grantID string, nextRevision string, changed bool, narrowed bool, err error) {
	if owner == "" || actor != nil && actor.UserID != owner {
		return "", "", false, false, ErrInvalid
	}
	normalized, nextJSON, rawDeviceIDs, err := prepareDeviceScope(scope)
	if err != nil {
		return "", "", false, false, err
	}
	if !ValidAccessTokenID(id) {
		return "", "", false, false, ErrNotFound
	}
	err = s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		t, err := scanAccessToken(tx.QueryRowContext(ctx, liveAccessTokenQuery+`
			AND a.token_id = $2 AND a.owner_user_id = $3`, now.UnixNano(), id, owner))
		if errors.Is(err, ErrInvalid) {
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
		if actor != nil {
			baseActor := *actor
			baseActor.RequireReauth = false
			if err := s.verifyActorTx(ctx, tx, baseActor, now, true); err != nil {
				return err
			}
		}
		if expectedRevision != "" && expectedRevision != device.AccessTokenScopeRevision(t.ID, t.GrantID, t.DeviceScope) {
			return ErrConflict
		}
		narrowed = t.DeviceScope.ExpandsAccessOver(normalized)
		if actor != nil {
			checked := *actor
			checked.RequireReauth = checked.RequireReauth || normalized.ExpandsAccessOver(t.DeviceScope)
			if err := s.verifyActorTx(ctx, tx, checked, now, true); err != nil {
				return err
			}
		}
		for _, devID := range rawDeviceIDs {
			if err := s.requireDeviceOwnerTx(ctx, tx, devID, owner); err != nil {
				return err
			}
		}
		if !normalized.Equal(t.DeviceScope) {
			if err := changedOne(tx.ExecContext(ctx, `UPDATE access_tokens
				SET device_scope = $1
				WHERE token_id = $2 AND owner_user_id = $3 AND revoked_at IS NULL AND token_epoch = $4 AND user_epoch = $5`,
				nextJSON, id, owner, t.Epoch, t.UserEpoch)); err != nil {
				return err
			}
			changed = true
		}
		grantID = t.GrantID
		nextRevision = device.AccessTokenScopeRevision(t.ID, t.GrantID, normalized)
		return nil
	})
	if err != nil {
		return "", "", false, false, err
	}
	return grantID, nextRevision, changed, narrowed, nil
}

func parsePATAllowedTools(raw sql.NullString) ([]string, error) {
	if !raw.Valid {
		return nil, ErrInvalid
	}
	var values []string
	if err := json.Unmarshal([]byte(raw.String), &values); err != nil {
		return nil, err
	}
	// Only an explicit empty array means unrestricted access.
	if values == nil {
		return nil, ErrInvalid
	}
	if err := validatePATAllowedTools(values); err != nil {
		return nil, err
	}
	return values, nil
}

func patToolsAllow(allowedToolsRaw sql.NullString, toolName string) (bool, error) {
	values, err := parsePATAllowedTools(allowedToolsRaw)
	if err != nil {
		return false, err
	}
	if len(values) == 0 || slices.Contains(values, toolName) {
		return true, nil
	}
	return device.IsCapabilityTool(toolName) && slices.Contains(values, device.ToolRunCapability), nil
}
