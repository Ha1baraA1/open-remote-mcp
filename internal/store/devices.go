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
	"maps"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type Device struct {
	ID            string              `json:"id"`
	Generation    string              `json:"-"`
	OwnerUserID   string              `json:"owner_user_id"`
	Description   string              `json:"description"`
	TokenHash     string              `json:"-"`
	Enabled       bool                `json:"enabled"`
	MCPHidden     bool                `json:"-"`
	Workspace     string              `json:"workspace,omitempty"`
	Shell         string              `json:"shell,omitempty"`
	AllowedRoots  []string                    `json:"allowed_roots,omitempty"`
	DisabledTools []string                    `json:"disabled_tools,omitempty"`
	AskTools      []string                    `json:"ask_tools,omitempty"`
	Capabilities  []device.CapabilityManifest `json:"capabilities,omitempty"`
	HostEnv       *proto.HostEnv              `json:"-"`
	LastSeenAt    *time.Time          `json:"last_seen_at,omitempty"`
	CreatedAt     time.Time           `json:"created_at"`
	UpdatedAt     time.Time           `json:"updated_at"`
	Agent         *agentrelease.Agent `json:"agent,omitempty"`
	AgentUpdate   *agentrelease.Offer `json:"agent_update,omitempty"`
}

// DeviceRef identifies the device reviewed by the user, even if its ID is reused.
type DeviceRef struct {
	ID, Generation string
}

const deviceColumns = `id, generation, owner_user_id, description, token_hash, enabled, mcp_hidden, workspace, shell,
	allowed_roots_json, disabled_tools_json, ask_tools_json, capabilities_json, host_env_json,
	last_seen_at, created_at, updated_at, agent_info_json, agent_update_json`

var ErrDeviceIDUnavailable = errors.New("device ID is unavailable")
var ErrDeviceChanged = errors.New("device generation changed")
var errInvalidStoredCapabilities = errors.New("invalid stored device capabilities")

func ValidDeviceID(id string) bool {
	return device.ValidDeviceID(id)
}

func decodeStoredCapabilities(raw string) ([]device.CapabilityManifest, error) {
	var entries []json.RawMessage
	if len(raw) > device.MaxDeviceCapabilitiesManifestBytes || json.Unmarshal([]byte(raw), &entries) != nil ||
		entries == nil || len(entries) > device.MaxCapabilitiesPerDevice {
		return nil, errInvalidStoredCapabilities
	}
	caps := make([]device.CapabilityManifest, len(entries))
	for i, entry := range entries {
		if err := strictjson.DecodeBytes(entry, &caps[i], strictjson.Options{RequireExactFieldNames: true, RejectNullValues: true}); err != nil {
			return nil, errInvalidStoredCapabilities
		}
	}
	if err := device.ValidateCapabilityManifests(caps); err != nil {
		return nil, errInvalidStoredCapabilities
	}
	return caps, nil
}

func scanDevice(row scanner) (Device, error) {
	var d Device
	var allowedRoots, disabledTools, askTools, capabilities string
	var agentInfo, agentUpdate, hostEnv *string
	var last sql.NullInt64
	var created, updated int64
	err := row.Scan(&d.ID, &d.Generation, &d.OwnerUserID, &d.Description, &d.TokenHash, &d.Enabled, &d.MCPHidden, &d.Workspace, &d.Shell,
		&allowedRoots, &disabledTools, &askTools, &capabilities, &hostEnv, &last, &created, &updated, &agentInfo, &agentUpdate)
	if err != nil {
		return d, onNoRows(err, ErrInvalid)
	}
	d.Capabilities, err = decodeStoredCapabilities(capabilities)
	if err != nil {
		return Device{}, err
	}
	for _, field := range []struct {
		raw *string
		dst any
	}{
		{&allowedRoots, &d.AllowedRoots}, {&disabledTools, &d.DisabledTools}, {&askTools, &d.AskTools},
		{hostEnv, &d.HostEnv}, {agentInfo, &d.Agent}, {agentUpdate, &d.AgentUpdate},
	} {
		if field.raw == nil {
			continue
		}
		if err := json.Unmarshal([]byte(*field.raw), field.dst); err != nil {
			return d, err
		}
	}
	d.LastSeenAt = optionalTime(last)
	d.CreatedAt, d.UpdatedAt = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return d, nil
}

// Device returns one registered device, including disabled devices for management.
func (s *Store) Device(ctx context.Context, id string) (Device, error) {
	if !ValidDeviceID(id) {
		return Device{}, ErrInvalid
	}
	return s.readDevice(ctx, `SELECT `+deviceColumns+` FROM devices WHERE id = $1`, id)
}

// DeviceWithActiveOwner returns a device only while its owner is active.
func (s *Store) DeviceWithActiveOwner(ctx context.Context, id string) (Device, error) {
	if !ValidDeviceID(id) {
		return Device{}, ErrInvalid
	}
	return s.readDevice(ctx, `SELECT `+deviceColumns+` FROM devices WHERE id = $1 AND EXISTS
		(SELECT 1 FROM users WHERE user_id = devices.owner_user_id AND status = 'active')`, id)
}

func (s *Store) readDevice(ctx context.Context, query string, args ...any) (Device, error) {
	var d Device
	err := s.view(ctx, func(tx readTx) error {
		var err error
		d, err = scanDevice(tx.QueryRowContext(ctx, query, args...))
		return err
	})
	return d, err
}

func (s *Store) requireDeviceOwnerTx(ctx context.Context, tx *sql.Tx, id, owner string) error {
	var found bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND owner_user_id = $2)`, id, owner).Scan(&found)
	if err != nil {
		return err
	}
	if !found {
		return ErrInvalid
	}
	return nil
}

func (s *Store) DeviceOwned(ctx context.Context, id, owner string) (Device, error) {
	if !ValidDeviceID(id) || owner == "" {
		return Device{}, ErrInvalid
	}
	return s.readDevice(ctx, `SELECT `+deviceColumns+` FROM devices WHERE id = $1 AND owner_user_id = $2 AND EXISTS
		(SELECT 1 FROM users WHERE user_id = $2 AND status = 'active')`, id, owner)
}

func (s *Store) Devices(ctx context.Context) ([]Device, error) {
	return s.devices(ctx, "")
}

func (s *Store) DevicesOwned(ctx context.Context, owner string) ([]Device, error) {
	if owner == "" {
		return nil, ErrInvalid
	}
	return s.devices(ctx, owner)
}

// OwnedDeviceSummary describes a user's device for consent and scope configuration.
type OwnedDeviceSummary struct {
	ID          string
	Description string
	Enabled     bool
	MCPHidden   bool
}

// OwnedDeviceSummaries returns the user's registered devices in one snapshot.
func (s *Store) OwnedDeviceSummaries(ctx context.Context, owner string) ([]OwnedDeviceSummary, error) {
	if owner == "" {
		return nil, ErrInvalid
	}
	return readSnapshot(ctx, s, func(tx readTx) ([]OwnedDeviceSummary, error) {
		scan := func(row scanner) (OwnedDeviceSummary, error) {
			var d OwnedDeviceSummary
			err := row.Scan(&d.ID, &d.Description, &d.Enabled, &d.MCPHidden)
			return d, err
		}
		return appendRows(ctx, tx, []OwnedDeviceSummary{}, scan,
			`SELECT id, description, enabled, mcp_hidden FROM devices WHERE owner_user_id = $1 ORDER BY id`, owner)
	})
}

func (s *Store) devices(ctx context.Context, owner string) ([]Device, error) {
	query := `SELECT ` + deviceColumns + ` FROM devices`
	var args []any
	if owner != "" {
		query += ` WHERE owner_user_id = $1`
		args = append(args, owner)
	}
	return readSnapshot(ctx, s, func(tx readTx) ([]Device, error) {
		return appendRows(ctx, tx, []Device{}, scanDevice, query+` ORDER BY id`, args...)
	})
}

func newDeviceToken() (string, string, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", "", err
	}
	token := base64.RawURLEncoding.EncodeToString(random[:])
	hash := sha256.Sum256([]byte(token))
	return token, hex.EncodeToString(hash[:]), nil
}

// CreateDeviceOwned returns the credential after committing its hash and owner.
func (s *Store) CreateDeviceOwned(ctx context.Context, id, description, owner string) (string, error) {
	token, err := s.createDevice(ctx, id, description, owner, nil)
	if errors.Is(err, ErrDeviceIDUnavailable) {
		return "", ErrInvalid
	}
	return token, err
}

func (s *Store) CreateDeviceForActor(ctx context.Context, id, description string, actor Actor) (string, error) {
	return s.createDevice(ctx, id, description, actor.UserID, &actor)
}

// Callers normalize and validate description with NormalizeDeviceDescription first.
func (s *Store) createDevice(ctx context.Context, id, description, owner string, actor *Actor) (string, error) {
	if !ValidDeviceID(id) || owner == "" {
		return "", ErrInvalid
	}
	token, hash, err := newDeviceToken()
	if err != nil {
		return "", err
	}
	err = s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := s.checkDeviceMutationActor(ctx, tx, owner, actor, now, DeviceRef{}); err != nil {
			return err
		}
		count, err := rowsAffected(tx.ExecContext(ctx, `INSERT INTO devices
			(id, owner_user_id, description, token_hash, enabled, workspace, shell, last_seen_at, created_at, updated_at, generation)
			VALUES ($1,$2,$3,$4,TRUE,'','',NULL,$5,$5,$6) ON CONFLICT (id) DO NOTHING`,
			id, owner, description, hash, now.UnixNano(), rand.Text()))
		if err != nil {
			return err
		}
		if count == 0 {
			return ErrDeviceIDUnavailable
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

// Lock the parent row even before a config state row exists. Agent writes
// bind to a credential, while Console writes survive rotation but not recreation.
func (s *Store) lockDevice(ctx context.Context, tx *sql.Tx, ref DeviceRef, owner, tokenHash string) error {
	query := `SELECT generation FROM devices WHERE id = $1 AND owner_user_id = $2 AND
		($3 = '' OR (token_hash = $3 AND enabled = TRUE
		AND EXISTS (SELECT 1 FROM users WHERE user_id = $2 AND status = 'active'))) FOR NO KEY UPDATE`
	var generation string
	err := tx.QueryRowContext(ctx, query, ref.ID, owner, tokenHash).Scan(&generation)
	if err == nil && tokenHash == "" && (generation == "" || generation != ref.Generation) {
		return ErrDeviceChanged
	}
	return onNoRows(err, ErrInvalid)
}

func (s *Store) checkDeviceMutationActor(ctx context.Context, tx *sql.Tx, owner string, actor *Actor, now time.Time, ref DeviceRef) error {
	if actor != nil {
		err := s.verifyActorTx(ctx, tx, *actor, now, true)
		if errors.Is(err, ErrInvalid) {
			return ErrForbidden
		}
		if err == nil && ref.ID != "" {
			return s.lockDevice(ctx, tx, ref, owner, "")
		}
		return err
	}
	if owner != "" {
		_, err := activeUserEpochTx(ctx, tx, owner)
		return err
	}
	return nil
}

// UpdateDeviceForActor applies both editable fields as one change.
// Callers normalize and validate a supplied description with NormalizeDeviceDescription first.
func (s *Store) UpdateDeviceForActor(ctx context.Context, ref DeviceRef, description *string, visible *bool, actor Actor) (Device, error) {
	id := ref.ID
	if !ValidDeviceID(id) || description == nil && visible == nil {
		return Device{}, ErrInvalid
	}
	var hidden *bool
	if visible != nil {
		hidden = new(!*visible)
	}
	var row Device
	err := s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		if err := s.checkDeviceMutationActor(ctx, tx, actor.UserID, &actor, now, ref); err != nil {
			return err
		}
		var err error
		row, err = scanDevice(tx.QueryRowContext(ctx, `UPDATE devices
			SET description = COALESCE($1, description), mcp_hidden = COALESCE($2, mcp_hidden), updated_at = $3
			WHERE id = $4 AND owner_user_id = $5 RETURNING `+deviceColumns,
			description, hidden, now.UnixNano(), id, actor.UserID))
		return err
	})
	return row, err
}

// SetDeviceMCPVisibilityOwned controls discovery without changing availability or credentials.
func (s *Store) SetDeviceMCPVisibilityOwned(ctx context.Context, id string, visible bool, owner string) error {
	if !ValidDeviceID(id) || owner == "" {
		return ErrInvalid
	}
	return s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		return changedOne(tx.ExecContext(ctx, `UPDATE devices SET mcp_hidden = $1, updated_at = $2
			WHERE id = $3 AND owner_user_id = $4 AND EXISTS (SELECT 1 FROM users WHERE user_id = $4 AND status = 'active')`,
			!visible, now.UnixNano(), id, owner))
	})
}

// RotateDeviceToken invalidates the previous credential atomically. The tunnel
// manager disconnects the old connection as part of its serialized mutation.
func (s *Store) RotateDeviceToken(ctx context.Context, id string) (string, error) {
	return s.rotateDeviceToken(ctx, DeviceRef{ID: id}, "", nil)
}

func (s *Store) RotateDeviceTokenOwned(ctx context.Context, id, owner string) (string, error) {
	if owner == "" {
		return "", ErrInvalid
	}
	return s.rotateDeviceToken(ctx, DeviceRef{ID: id}, owner, nil)
}

func (s *Store) RotateDeviceTokenForActor(ctx context.Context, ref DeviceRef, actor Actor) (string, error) {
	actor.RequireReauth = true
	return s.rotateDeviceToken(ctx, ref, actor.UserID, &actor)
}

func (s *Store) rotateDeviceToken(ctx context.Context, ref DeviceRef, owner string, actor *Actor) (string, error) {
	id := ref.ID
	if !ValidDeviceID(id) {
		return "", ErrInvalid
	}
	token, hash, err := newDeviceToken()
	if err != nil {
		return "", err
	}
	err = s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := s.checkDeviceMutationActor(ctx, tx, owner, actor, now, ref); err != nil {
			return err
		}
		return changedOne(tx.ExecContext(ctx, `UPDATE devices SET token_hash = $1, updated_at = $2 WHERE id = $3 AND ($4 = '' OR owner_user_id = $4)`, hash, now.UnixNano(), id, owner))
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) SetDeviceEnabled(ctx context.Context, id string, enabled bool) error {
	_, err := s.setDeviceEnabled(ctx, DeviceRef{ID: id}, enabled, "", nil)
	return err
}

func (s *Store) SetDeviceEnabledOwned(ctx context.Context, id string, enabled bool, owner string) error {
	if owner == "" {
		return ErrInvalid
	}
	_, err := s.setDeviceEnabled(ctx, DeviceRef{ID: id}, enabled, owner, nil)
	return err
}

func (s *Store) SetDeviceEnabledForActor(ctx context.Context, ref DeviceRef, enabled bool, actor Actor) (Device, error) {
	return s.setDeviceEnabled(ctx, ref, enabled, actor.UserID, &actor)
}

func (s *Store) setDeviceEnabled(ctx context.Context, ref DeviceRef, enabled bool, owner string, actor *Actor) (Device, error) {
	id := ref.ID
	if !ValidDeviceID(id) {
		return Device{}, ErrInvalid
	}
	var row Device
	err := s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := s.checkDeviceMutationActor(ctx, tx, owner, actor, now, ref); err != nil {
			return err
		}
		var err error
		row, err = scanDevice(tx.QueryRowContext(ctx, `UPDATE devices
			SET enabled = $1, updated_at = $2 WHERE id = $3 AND ($4 = '' OR owner_user_id = $4)
			RETURNING `+deviceColumns, enabled, now.UnixNano(), id, owner))
		return err
	})
	return row, err
}

func (s *Store) DeleteDeviceOwned(ctx context.Context, id, owner string) error {
	if owner == "" {
		return ErrInvalid
	}
	return s.deleteDevice(ctx, DeviceRef{ID: id}, owner, nil)
}

func (s *Store) DeleteDeviceForActor(ctx context.Context, ref DeviceRef, actor Actor) error {
	actor.RequireReauth = true
	return s.deleteDevice(ctx, ref, actor.UserID, &actor)
}

func (s *Store) deleteDevice(ctx context.Context, ref DeviceRef, owner string, actor *Actor) error {
	id := ref.ID
	if !ValidDeviceID(id) {
		return ErrInvalid
	}
	s.outputRedactionMu.Lock()
	defer s.outputRedactionMu.Unlock()
	s.contextMu.Lock()
	defer s.contextMu.Unlock()
	err := s.update(ctx, authzExclusive, func(tx *sql.Tx, now time.Time) error {
		if err := s.checkDeviceMutationActor(ctx, tx, owner, actor, now, ref); err != nil {
			return err
		}
		var deletedOwner string
		if err := tx.QueryRowContext(ctx, `DELETE FROM devices WHERE id = $1 AND ($2 = '' OR owner_user_id = $2) RETURNING owner_user_id`, id, owner).Scan(&deletedOwner); err != nil {
			return onNoRows(err, ErrInvalid)
		}
		if err := pruneDeletedDeviceScopesTx(ctx, tx, deletedOwner, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM tool_policies WHERE device_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_output_redaction WHERE device_id = $1`, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM device_contexts WHERE device_id = $1`, id)
		return err
	})
	if err == nil {
		s.publishDeviceRedaction(id, nil)
		s.publishDeviceContextLocked(id, "", "", "", time.Time{})
		s.publishDeviceReviewRulesLocked(id, "", "", "", "", time.Time{})
	}
	return err
}

// deviceScopeJSON serializes a DeviceScope already validated by Normalize or ParseDeviceScope.
func deviceScopeJSON(scope device.DeviceScope) string {
	raw, _ := json.Marshal(scope)
	return string(raw)
}

func prepareDeviceScope(scope device.DeviceScope) (device.DeviceScope, string, []string, error) {
	normalized, err := scope.Normalize()
	if err != nil {
		return device.DeviceScope{}, "", nil, ErrInvalid
	}
	// Collect keys before Normalize strips mode=="all" inherit rules so ownership is still verified.
	return normalized, deviceScopeJSON(normalized), slices.Sorted(maps.Keys(scope.Devices)), nil
}

func pruneDeletedDeviceScopesTx(ctx context.Context, tx *sql.Tx, ownerUserID, deviceID string) error {
	type scopeUpdate struct {
		id      string
		rawJSON string
	}
	for _, table := range []struct {
		selectSQL string
		updateSQL string
	}{
		{
			selectSQL: `SELECT grant_id, device_scope FROM oauth_grants WHERE user_id = $1 AND revoked_at IS NULL`,
			updateSQL: `UPDATE oauth_grants SET device_scope = $1 WHERE grant_id = $2`,
		},
		{
			selectSQL: `SELECT token_id, device_scope FROM access_tokens WHERE owner_user_id = $1 AND revoked_at IS NULL`,
			updateSQL: `UPDATE access_tokens SET device_scope = $1 WHERE token_id = $2`,
		},
		{
			selectSQL: `SELECT code_hash, device_scope FROM oauth_auth_codes WHERE user_id = $1 AND used_at IS NULL`,
			updateSQL: `UPDATE oauth_auth_codes SET device_scope = $1 WHERE code_hash = $2`,
		},
	} {
		rows, err := tx.QueryContext(ctx, table.selectSQL, ownerUserID)
		if err != nil {
			return err
		}
		var updates []scopeUpdate
		for rows.Next() {
			var rowID, rawScope string
			if err := rows.Scan(&rowID, &rawScope); err != nil {
				_ = rows.Close()
				return err
			}
			parsed, err := device.ParseDeviceScope(rawScope)
			if err != nil {
				_ = rows.Close()
				return err
			}
			updated, changed := parsed.RemoveDevice(deviceID)
			if !changed {
				continue
			}
			updates = append(updates, scopeUpdate{id: rowID, rawJSON: deviceScopeJSON(updated)})
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, u := range updates {
			if _, err := tx.ExecContext(ctx, table.updateSQL, u.rawJSON, u.id); err != nil {
				return err
			}
		}
	}
	return nil
}

func validTokenHash(hash string) bool {
	if len(hash) != sha256.Size*2 {
		return false
	}
	for _, c := range hash {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// SetTargetsForActor persists the owner's targets together after checking
// each offer against the Agent's latest reported build.
func (s *Store) SetTargetsForActor(ctx context.Context, offers map[string]*agentrelease.Offer, generations map[string]string, actor Actor) error {
	if len(offers) == 0 {
		return nil
	}
	for id, offer := range offers {
		if !ValidDeviceID(id) || offer != nil && !offer.Valid() {
			return ErrInvalid
		}
	}
	ids := slices.Sorted(maps.Keys(offers))
	query := `SELECT generation, agent_info_json FROM devices WHERE id = $1 AND owner_user_id = $2 FOR NO KEY UPDATE`
	actor.RequireReauth = true
	return s.update(ctx, authzShared, func(tx *sql.Tx, now time.Time) error {
		if err := s.checkDeviceMutationActor(ctx, tx, actor.UserID, &actor, now, DeviceRef{}); err != nil {
			return err
		}
		for _, id := range ids {
			var generation string
			var report sql.NullString
			err := tx.QueryRowContext(ctx, query, id, actor.UserID).Scan(&generation, &report)
			if err != nil {
				return onNoRows(err, ErrInvalid)
			}
			if generation == "" || generation != generations[id] {
				return ErrDeviceChanged
			}
			var encoded any
			if offer := offers[id]; offer != nil {
				if !report.Valid {
					return ErrInvalid
				}
				var agent agentrelease.Agent
				if err := json.Unmarshal([]byte(report.String), &agent); err != nil {
					return err
				}
				if !agent.CanUpdate || !offer.Matches(agent) {
					return ErrInvalid
				}
				value, err := json.Marshal(offer)
				if err != nil {
					return err
				}
				encoded = string(value)
			}
			if err := changedOne(tx.ExecContext(ctx, `UPDATE devices SET agent_update_json = $1, updated_at = $2
				WHERE id = $3 AND owner_user_id = $4`, encoded, now.UnixNano(), id, actor.UserID)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) TouchDeviceOwned(ctx context.Context, id, tokenHash, owner string) error {
	if owner == "" || !ValidDeviceID(id) || !validTokenHash(tokenHash) {
		return ErrInvalid
	}
	return s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		return changedOne(tx.ExecContext(ctx, `UPDATE devices SET last_seen_at = $1 WHERE id = $2 AND token_hash = $3 AND enabled = TRUE
			AND owner_user_id = $4 AND EXISTS (SELECT 1 FROM users WHERE user_id = $4 AND status = 'active')`, now.UnixNano(), id, tokenHash, owner))
	})
}
