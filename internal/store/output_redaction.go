package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash"
	"maps"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

// The Hub has a single writer lease. Publish immutable snapshots after commit;
// a tool response only needs an owner-checked map lookup, never a DB read.
type outputRedactions struct {
	baseline *outputRedaction
	devices  map[string]*deviceRedaction
}

type outputRedaction struct {
	settings config.OutputRedactionConfig
	active   *config.OutputRedactor
}

type deviceRedaction struct {
	owner, generation string
	policy            *outputRedaction
}

func compileOutputRedaction(raw string) (*outputRedaction, error) {
	var state outputRedaction
	if err := strictjson.DecodeBytes([]byte(raw), &state.settings, strictjson.Options{FieldRules: config.OutputRedactionFields()}); err != nil {
		return nil, config.ErrOutputRedaction
	}
	matcher, err := config.NewOutputRedactor(state.settings)
	if err != nil {
		return nil, err
	}
	if state.settings.Enabled {
		state.active = matcher
	}
	return &state, nil
}

func (s *Store) loadOutputRedaction(ctx context.Context) error {
	state := &outputRedactions{devices: make(map[string]*deviceRedaction)}
	raw, err := stateValue(ctx, s.db, "mcp_output_redaction")
	if err == nil {
		state.baseline, err = compileOutputRedaction(raw)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT p.device_id, p.owner_user_id, p.generation, p.settings_json
		FROM device_output_redaction p WHERE EXISTS (
			SELECT 1 FROM devices d WHERE d.id = p.device_id AND d.owner_user_id = p.owner_user_id AND d.generation = p.generation)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var d deviceRedaction
		if err := rows.Scan(&id, &d.owner, &d.generation, &raw); err != nil {
			return err
		}
		d.policy, err = compileOutputRedaction(raw)
		if err != nil {
			return err
		}
		state.devices[id] = &d
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.outputRedaction.Store(state)
	return nil
}

func (state *outputRedactions) global() *config.OutputRedactor {
	if state == nil || state.baseline == nil {
		return nil
	}
	return state.baseline.active
}

// OutputRedactor is the instance baseline only, not the effective device policy.
func (s *Store) OutputRedactor() *config.OutputRedactor {
	return s.outputRedaction.Load().global()
}

func (s *Store) DeviceOutputRedactor(owner, id string) *config.OutputRedactor {
	global, device := s.OutputRedactionLayers(owner, id)
	return global.WithDeviceRules(device)
}

func (s *Store) OutputRedactionLayers(owner, id string) (global, device *config.OutputRedactor) {
	state := s.outputRedaction.Load()
	if state != nil {
		if d := state.devices[id]; d != nil && d.owner == owner {
			return state.global(), d.policy.active
		}
	}
	return state.global(), nil
}

func (p *outputRedaction) cloneSettings() config.OutputRedactionConfig {
	cfg := p.settings
	cfg.Exceptions = slices.Clone(cfg.Exceptions)
	cfg.Rules = slices.Clone(cfg.Rules)
	for i := range cfg.Rules {
		cfg.Rules[i].Exceptions = slices.Clone(cfg.Rules[i].Exceptions)
	}
	return cfg
}

func emptyOutputRedaction() config.OutputRedactionConfig {
	return config.OutputRedactionConfig{Exceptions: []string{}, Rules: []config.OutputRule{}}
}

type DeviceOutputRedactionView struct {
	Generation       string
	Settings         config.OutputRedactionConfig
	BaselineSettings config.OutputRedactionConfig
	BaselineRedactor *config.OutputRedactor
	Revision         string
}

func defaultGlobalOutputRedaction() config.OutputRedactionConfig {
	cfg := emptyOutputRedaction()
	cfg.Phones, cfg.PublicIPs = true, true
	return cfg
}

func (state *outputRedactions) baselineSettings() config.OutputRedactionConfig {
	if state != nil && state.baseline != nil {
		return state.baseline.cloneSettings()
	}
	return defaultGlobalOutputRedaction()
}

func (state *outputRedactions) deviceSettings(id, owner, generation string) config.OutputRedactionConfig {
	if state != nil {
		if d := state.devices[id]; d != nil && d.owner == owner && d.generation == generation {
			return d.policy.cloneSettings()
		}
	}
	return emptyOutputRedaction()
}

func writeHMACField(h hash.Hash, s string) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(s)))
	_, _ = h.Write(size[:])
	_, _ = h.Write([]byte(s))
}

func (s *Store) globalOutputRedactionRevision(baseline config.OutputRedactionConfig) string {
	raw, _ := json.Marshal(baseline)
	mac := hmac.New(sha256.New, s.redactionHMACKey[:])
	writeHMACField(mac, "global")
	writeHMACField(mac, string(raw))
	return "rrev_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Store) deviceOutputRedactionRevision(deviceID, generation string, deviceCfg, baselineCfg config.OutputRedactionConfig) string {
	devRaw, _ := json.Marshal(deviceCfg)
	baseRaw, _ := json.Marshal(baselineCfg)
	mac := hmac.New(sha256.New, s.redactionHMACKey[:])
	writeHMACField(mac, "device")
	writeHMACField(mac, deviceID)
	writeHMACField(mac, generation)
	writeHMACField(mac, string(devRaw))
	writeHMACField(mac, string(baseRaw))
	return "rrev_" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Store) OutputRedactionSettings() config.OutputRedactionConfig {
	return s.outputRedaction.Load().baselineSettings()
}

func (s *Store) GlobalOutputRedactionSnapshot() (config.OutputRedactionConfig, string) {
	state := s.outputRedaction.Load()
	settings := state.baselineSettings()
	return settings, s.globalOutputRedactionRevision(settings)
}

// Device overlays start empty, so enabling a custom rule doesn't also
// re-enable phone/IP protection for exceptions allowed by the administrator.
func (s *Store) DeviceOutputRedactionSettings(ctx context.Context, id, owner string) (config.OutputRedactionConfig, error) {
	view, err := s.DeviceOutputRedactionSnapshot(ctx, id, owner)
	if err != nil {
		return config.OutputRedactionConfig{}, err
	}
	return view.Settings, nil
}

func (s *Store) DeviceOutputRedactionSnapshot(ctx context.Context, id, owner string) (DeviceOutputRedactionView, error) {
	row, err := s.DeviceOwned(ctx, id, owner)
	if err != nil {
		return DeviceOutputRedactionView{}, err
	}
	generation := row.Generation
	state := s.outputRedaction.Load()
	baselineSettings := state.baselineSettings()
	deviceSettings := state.deviceSettings(id, owner, generation)
	return DeviceOutputRedactionView{
		Generation:       generation,
		Settings:         deviceSettings,
		BaselineSettings: baselineSettings,
		BaselineRedactor: state.global(),
		Revision:         s.deviceOutputRedactionRevision(id, generation, deviceSettings, baselineSettings),
	}, nil
}

func readBaselineOutputRedactionTx(ctx context.Context, tx rowQueryer) (config.OutputRedactionConfig, error) {
	raw, err := stateValue(ctx, tx, "mcp_output_redaction")
	if errors.Is(err, sql.ErrNoRows) {
		return defaultGlobalOutputRedaction(), nil
	}
	if err != nil {
		return config.OutputRedactionConfig{}, err
	}
	policy, err := compileOutputRedaction(raw)
	if err != nil {
		return config.OutputRedactionConfig{}, err
	}
	return policy.settings, nil
}

func readDeviceOutputRedactionTx(ctx context.Context, tx rowQueryer, deviceID, owner, generation string) (config.OutputRedactionConfig, error) {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT settings_json FROM device_output_redaction
		WHERE device_id = $1 AND owner_user_id = $2 AND generation = $3`,
		deviceID, owner, generation).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return emptyOutputRedaction(), nil
	}
	if err != nil {
		return config.OutputRedactionConfig{}, err
	}
	policy, err := compileOutputRedaction(raw)
	if err != nil {
		return config.OutputRedactionConfig{}, err
	}
	return policy.settings, nil
}

func (s *Store) SetOutputRedactionForActor(ctx context.Context, expectedRevision string, settings config.OutputRedactionConfig, actor Actor) (string, error) {
	if expectedRevision == "" {
		return "", ErrInvalid
	}
	actor.Admin = true
	view, err := s.setOutputRedaction(ctx, DeviceRef{}, expectedRevision, settings, actor)
	if err != nil {
		return "", err
	}
	return view.Revision, nil
}

func (s *Store) SetDeviceOutputRedactionForActor(ctx context.Context, ref DeviceRef, expectedRevision string, settings config.OutputRedactionConfig, actor Actor) (DeviceOutputRedactionView, error) {
	if !ValidDeviceID(ref.ID) || expectedRevision == "" {
		return DeviceOutputRedactionView{}, ErrInvalid
	}
	return s.setOutputRedaction(ctx, ref, expectedRevision, settings, actor)
}

func (s *Store) setOutputRedaction(ctx context.Context, ref DeviceRef, expectedRevision string, settings config.OutputRedactionConfig, actor Actor) (DeviceOutputRedactionView, error) {
	raw, err := json.Marshal(settings)
	if err != nil {
		return DeviceOutputRedactionView{}, err
	}
	policy, err := compileOutputRedaction(string(raw))
	if err != nil {
		return DeviceOutputRedactionView{}, err
	}
	actor.RequireReauth = true
	// Serialize publication in commit order, including device deletion.
	s.outputRedactionMu.Lock()
	defer s.outputRedactionMu.Unlock()
	if err := s.updateAs(ctx, authzShared, &actor, func(tx *sql.Tx, now time.Time) error {
		if ref.ID == "" {
			currentBaseline, err := readBaselineOutputRedactionTx(ctx, tx)
			if err != nil {
				return err
			}
			if expectedRevision != s.globalOutputRedactionRevision(currentBaseline) {
				return ErrConflict
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO system_state (key, value, updated_at) VALUES ('mcp_output_redaction', $1, $2)
				ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, string(raw), now.UnixNano())
			return err
		}
		if err := s.lockDevice(ctx, tx, ref, actor.UserID, ""); err != nil {
			return err
		}
		currentBaseline, err := readBaselineOutputRedactionTx(ctx, tx)
		if err != nil {
			return err
		}
		currentDevice, err := readDeviceOutputRedactionTx(ctx, tx, ref.ID, actor.UserID, ref.Generation)
		if err != nil {
			return err
		}
		if expectedRevision != s.deviceOutputRedactionRevision(ref.ID, ref.Generation, currentDevice, currentBaseline) {
			return ErrConflict
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO device_output_redaction (device_id, owner_user_id, generation, settings_json)
			VALUES ($1,$2,$3,$4) ON CONFLICT (device_id) DO UPDATE SET owner_user_id = excluded.owner_user_id,
			generation = excluded.generation, settings_json = excluded.settings_json`, ref.ID, actor.UserID, ref.Generation, string(raw))
		return err
	}); err != nil {
		return DeviceOutputRedactionView{}, err
	}
	if ref.ID == "" {
		s.outputRedaction.Store(&outputRedactions{baseline: policy, devices: s.outputRedaction.Load().devices})
		savedSettings := policy.cloneSettings()
		return DeviceOutputRedactionView{
			Settings:         savedSettings,
			BaselineSettings: savedSettings,
			BaselineRedactor: policy.active,
			Revision:         s.globalOutputRedactionRevision(savedSettings),
		}, nil
	}
	s.publishDeviceRedaction(ref.ID, &deviceRedaction{actor.UserID, ref.Generation, policy})
	state := s.outputRedaction.Load()
	baselineSettings := state.baselineSettings()
	deviceSettings := policy.cloneSettings()
	return DeviceOutputRedactionView{
		Generation:       ref.Generation,
		Settings:         deviceSettings,
		BaselineSettings: baselineSettings,
		BaselineRedactor: state.global(),
		Revision:         s.deviceOutputRedactionRevision(ref.ID, ref.Generation, deviceSettings, baselineSettings),
	}, nil
}

// Caller holds outputRedactionMu. Reuse every unchanged compiled matcher.
func (s *Store) publishDeviceRedaction(id string, d *deviceRedaction) {
	state := *s.outputRedaction.Load()
	if d == nil && state.devices[id] == nil {
		return
	}
	state.devices = maps.Clone(state.devices)
	if d == nil {
		delete(state.devices, id)
	} else {
		state.devices[id] = d
	}
	s.outputRedaction.Store(&state)
}
