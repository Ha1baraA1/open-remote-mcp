package hub

import (
	"context"
	"crypto/subtle"
	"errors"
	"slices"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/keyedlock"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type deviceLocker = keyedlock.Locker[string]

var errCatalogClosed = errors.New("device catalog is closed")

func deviceVariant(variant string) string {
	if variant == "" || variant == agentrelease.DefaultVariant {
		return ""
	}
	return variant
}

// DeviceCatalog supplies owner-scoped records to the resolver and dispatches to
// a selected connection. Device mutations use the same gate as dispatch.
type DeviceCatalog struct {
	db            *store.Store
	registry      *Registry
	gates         *deviceLocker
	jobs          *JobBridge
	onEvent       func(owner, id, kind string)
	onInvalidated func(id string)
}

var _ device.Caller = (*DeviceCatalog)(nil)

func (d *DeviceCatalog) GetDevice(ctx context.Context, ownerUserID, deviceID string) (device.DeviceRecord, bool, error) {
	if err := ctx.Err(); err != nil {
		return device.DeviceRecord{}, false, err
	}
	if ownerUserID == "" || !device.ValidDeviceID(deviceID) {
		return device.DeviceRecord{}, false, nil
	}
	if s := d.registry.session(deviceID); s != nil && s.Device.Owner == ownerUserID {
		return liveDeviceRecord(s), true, nil
	}
	row, err := d.db.DeviceOwned(ctx, deviceID, ownerUserID)
	if errors.Is(err, store.ErrInvalid) || (err == nil && !row.Enabled) {
		return device.DeviceRecord{}, false, nil
	}
	if err != nil {
		return device.DeviceRecord{}, false, err
	}
	return d.deviceRecord(row), true, nil
}

func (d *DeviceCatalog) ListOwnedRecords(ctx context.Context, ownerUserID string) ([]device.DeviceRecord, error) {
	rows, err := d.db.DevicesOwned(ctx, ownerUserID)
	if err != nil {
		return nil, err
	}
	records := make([]device.DeviceRecord, 0, len(rows))
	for _, row := range rows {
		if row.Enabled {
			records = append(records, d.deviceRecord(row))
		}
	}
	return records, nil
}

func (d *DeviceCatalog) deviceRecord(row store.Device) device.DeviceRecord {
	if s := d.registry.sessionFor(row); s != nil {
		record := liveDeviceRecord(s)
		record.Info.Description, record.Info.MCPHidden = row.Description, row.MCPHidden
		return record
	}
	var platform, arch, variant string
	if row.Agent != nil {
		platform, arch, variant = row.Agent.OS, row.Agent.Arch, deviceVariant(row.Agent.Variant)
	}
	info := device.Info{
		ID: row.ID, OwnerUserID: row.OwnerUserID, Description: row.Description,
		MCPHidden: row.MCPHidden, Platform: platform, Arch: arch, Variant: variant,
		Workspace: row.Workspace, AllowedRoots: row.AllowedRoots, Shell: row.Shell,
		Deny: deniedTools(platform, row.DisabledTools), Ask: row.AskTools,
		CapabilityManifests: device.CloneCapabilityManifests(row.Capabilities),
		OfflineSince:        row.LastSeenAt,
	}
	if row.LastSeenAt != nil {
		if live := d.registry.Live(row.ID); live.OwnerUserID == row.OwnerUserID && live.OfflineSince != nil {
			info.OfflineSince = live.OfflineSince
		}
	}
	return device.DeviceRecord{Info: info, TokenHash: row.TokenHash}
}

func liveDeviceRecord(s *Session) device.DeviceRecord {
	return device.DeviceRecord{Info: s.routingInfo(), TokenHash: s.Device.TokenHash, Epoch: s.Epoch}
}

func sameTokenHash(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func deniedTools(platform string, disabled []string) []string {
	denied := device.PlatformDisabledTools(platform)
	for _, name := range disabled {
		if !slices.Contains(denied, name) {
			denied = append(denied, name)
		}
	}
	return denied
}

// lockMutation shares the gate used by registration and checks the catalog
// lifetime after any wait for the gate.
func (d *DeviceCatalog) lockMutation(ctx context.Context, id, owner string) (func(), error) {
	if owner == "" || !device.ValidDeviceID(id) {
		return nil, store.ErrInvalid
	}
	unlock, err := d.gates.Lock(ctx, id)
	if err != nil {
		return nil, err
	}
	if d.registry.isClosed() {
		unlock()
		return nil, errCatalogClosed
	}
	return unlock, nil
}

func (d *DeviceCatalog) Live(id string) LiveInfo { return d.registry.Live(id) }

func (d *DeviceCatalog) LiveSnapshot() map[string]LiveInfo { return d.registry.LiveSnapshot() }

func (d *DeviceCatalog) CreateDeviceForActor(ctx context.Context, id, description string, actor store.Actor) (string, error) {
	unlock, err := d.lockMutation(ctx, id, actor.UserID)
	if err != nil {
		return "", err
	}
	defer unlock()
	token, err := d.db.CreateDeviceForActor(ctx, id, description, actor)
	if err == nil {
		d.registry.forgetDevice(id)
		d.emit(actor.UserID, id, "updated")
	}
	return token, err
}

func (d *DeviceCatalog) UpdateDeviceForActor(ctx context.Context, ref store.DeviceRef, description *string, visible *bool, actor store.Actor) (store.Device, error) {
	id := ref.ID
	unlock, err := d.lockMutation(ctx, id, actor.UserID)
	if err != nil {
		return store.Device{}, err
	}
	defer unlock()
	row, err := d.db.UpdateDeviceForActor(ctx, ref, description, visible, actor)
	if err != nil {
		return store.Device{}, err
	}
	if s := d.registry.session(id); s != nil && s.Device.Owner == actor.UserID {
		s.setMetadata(row.Description, row.MCPHidden)
	}
	d.emit(actor.UserID, id, "updated")
	return row, nil
}

func (d *DeviceCatalog) RotateTokenForActor(ctx context.Context, ref store.DeviceRef, actor store.Actor) (string, error) {
	var token string
	err := d.mutateDeviceOwned(ctx, ref, actor.UserID, false, func() error {
		var err error
		token, err = d.db.RotateDeviceTokenForActor(ctx, ref, actor)
		return err
	})
	return token, err
}

func (d *DeviceCatalog) SetEnabledForActor(ctx context.Context, ref store.DeviceRef, enabled bool, actor store.Actor) (store.Device, error) {
	if !enabled {
		var row store.Device
		err := d.mutateDeviceOwned(ctx, ref, actor.UserID, false, func() error {
			var err error
			row, err = d.db.SetDeviceEnabledForActor(ctx, ref, false, actor)
			return err
		})
		return row, err
	}
	unlock, err := d.lockMutation(ctx, ref.ID, actor.UserID)
	if err != nil {
		return store.Device{}, err
	}
	defer unlock()
	row, err := d.db.SetDeviceEnabledForActor(ctx, ref, true, actor)
	if err == nil {
		d.emit(actor.UserID, ref.ID, "updated")
	}
	return row, err
}

// DeleteDeviceForActor runs afterDelete after deletion and before any
// subsequent create can reuse the device ID.
func (d *DeviceCatalog) DeleteDeviceForActor(ctx context.Context, ref store.DeviceRef, actor store.Actor, afterDelete func()) error {
	return d.mutateDeviceOwned(ctx, ref, actor.UserID, true, func() error {
		if err := d.db.DeleteDeviceForActor(ctx, ref, actor); err != nil {
			return err
		}
		if afterDelete != nil {
			afterDelete()
		}
		return nil
	})
}

func (d *DeviceCatalog) mutateDeviceOwned(ctx context.Context, ref store.DeviceRef, owner string, removed bool, mutate func() error) error {
	id := ref.ID
	unlock, err := d.lockMutation(ctx, id, owner)
	if err != nil {
		return err
	}
	defer unlock()

	before, err := d.db.DeviceOwned(ctx, id, owner)
	if err != nil {
		return err
	}
	if ref.Generation != "" && ref.Generation != before.Generation {
		return store.ErrDeviceChanged
	}
	s := d.registry.session(id)
	if s != nil {
		s.route.setBlocked(true)
	}

	mutationErr := mutate()
	if mutationErr != nil {
		// A failed commit may already have changed the device. Verify via a
		// fresh read before allowing calls against the old credential.
		checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		after, checkErr := d.db.DeviceOwned(checkCtx, id, owner)
		cancel()
		if checkErr == nil && after.Enabled == before.Enabled &&
			sameTokenHash(after.TokenHash, before.TokenHash) &&
			after.Generation == before.Generation && after.UpdatedAt.Equal(before.UpdatedAt) &&
			(s == nil || sameTokenHash(after.TokenHash, s.Device.TokenHash)) {
			if s != nil {
				s.route.setBlocked(false)
			}
			return mutationErr
		}
	}

	retired := d.registry.retireDevice(id, removed)
	if d.onInvalidated != nil {
		d.onInvalidated(id)
	}
	if retired != nil {
		retired.cancelPendingCalls()
	}
	// The device is fenced even if the originating Console request went away.
	jobCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
	jobErr := d.jobs.credentialsChangedLocked(jobCtx, id, owner, retired)
	cancel()
	if retired != nil {
		retired.CancelWithReason(proto.CloseDeviceRevoked, nil)
		go retired.Close()
	}
	kind := "updated"
	if removed && mutationErr == nil {
		kind = "deleted"
	}
	d.emit(owner, id, kind)
	return errors.Join(mutationErr, jobErr)
}

func (d *DeviceCatalog) emit(owner, id, kind string) {
	if d.onEvent != nil {
		d.onEvent(owner, id, kind)
	}
}
