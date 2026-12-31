package device

import (
	"context"
)

type ResolveOptions struct {
	RequireOnline bool // Synchronous calls require a live connection. Jobs can queue offline.
}

type ResolveOutcome struct {
	Target          ResolvedTarget
	FailureDeviceID string // Audit only. Set after establishing ownership.
	Failure         *Result
}

type Resolver struct {
	catalog Catalog
}

func NewResolver(catalog Catalog) *Resolver {
	return &Resolver{catalog: catalog}
}

func (r *Resolver) Resolve(ctx context.Context, call CallInfo, requestedID string, opts ResolveOptions) ResolveOutcome {
	if call.OwnerUserID == "" || call.UserEpoch < 1 || call.ClientID == "" || call.GrantID == "" || call.TokenEpoch < 0 {
		return resolveFailure(StatusFailure(StatusDenied, "request authorization is unavailable"))
	}
	if requestedID == "" {
		return r.resolveDefault(ctx, call, opts)
	}
	if !ValidDeviceID(requestedID) {
		return r.routingFailure(ctx, call, "unknown device", StatusUnknownDevice, requestedID)
	}
	record, found, err := r.catalog.GetDevice(ctx, call.OwnerUserID, requestedID)
	if err != nil {
		return unavailableDevice()
	}
	if !found || record.Info.OwnerUserID != call.OwnerUserID || record.Info.ID != requestedID {
		return r.routingFailure(ctx, call, "unknown device", StatusUnknownDevice, requestedID)
	}
	if !allowsDevice(call, requestedID) {
		result := StatusFailure(StatusDenied, "device is not permitted for this access token")
		return ResolveOutcome{FailureDeviceID: requestedID, Failure: &result}
	}
	if opts.RequireOnline && !record.Info.Online {
		failure := r.routingFailure(ctx, call, "device is offline", StatusOffline, requestedID)
		failure.FailureDeviceID = record.Info.ID
		return failure
	}
	return resolved(record)
}

func (r *Resolver) resolveDefault(ctx context.Context, call CallInfo, opts ResolveOptions) ResolveOutcome {
	permitted, record, err := r.permitted(ctx, call)
	if err != nil {
		return unavailableDevice()
	}
	visible := visibleCandidate(call)
	if len(permitted) != 1 {
		return resolveFailure(RoutingFailureFiltered("device must be specified", StatusDeviceRequired, "", permitted, visible))
	}
	if opts.RequireOnline && !record.Info.Online {
		result := RoutingFailureFiltered("device is offline", StatusOffline, record.Info.ID, permitted, visible)
		return ResolveOutcome{FailureDeviceID: record.Info.ID, Failure: &result}
	}
	return resolved(*record)
}

// PermittedDevices includes hidden devices, which are eligible for routing.
// Only discovery listings should exclude them.
func (r *Resolver) PermittedDevices(ctx context.Context, call CallInfo) ([]Info, error) {
	infos, _, err := r.permitted(ctx, call)
	return infos, err
}

// Return the routing record alongside the list for single-device resolution.
// Both must come from the same catalog snapshot.
func (r *Resolver) permitted(ctx context.Context, call CallInfo) ([]Info, *DeviceRecord, error) {
	records, err := r.catalog.ListOwnedRecords(ctx, call.OwnerUserID)
	if err != nil {
		return nil, nil, err
	}
	var single *DeviceRecord
	infos := make([]Info, 0, len(records))
	for i := range records {
		info := &records[i].Info
		if info.OwnerUserID == call.OwnerUserID && allowsDevice(call, info.ID) {
			infos = append(infos, *info)
			single = &records[i]
		}
	}
	return infos, single, nil
}

func allowsDevice(call CallInfo, id string) bool {
	return call.DeviceScope.Allows(id)
}

func visibleCandidate(call CallInfo) func(Info) bool {
	return func(info Info) bool {
		return call.DeviceScope.Visible(info.ID, info.MCPHidden)
	}
}

func resolved(record DeviceRecord) ResolveOutcome {
	return ResolveOutcome{Target: ResolvedTarget{
		DeviceID:    record.Info.ID,
		OwnerUserID: record.Info.OwnerUserID,
		TokenHash:   record.TokenHash,
		Generation:  record.Epoch,
		Info:        record.Info,
	}}
}

func (r *Resolver) routingFailure(ctx context.Context, call CallInfo, message, status, id string) ResolveOutcome {
	infos, err := r.PermittedDevices(ctx, call)
	if err != nil {
		return unavailableDevice()
	}
	return resolveFailure(RoutingFailureFiltered(message, status, id, infos, visibleCandidate(call)))
}

func unavailableDevice() ResolveOutcome {
	return resolveFailure(StatusFailure(StatusUnavailable, "device availability is temporarily unavailable"))
}

func resolveFailure(result Result) ResolveOutcome {
	return ResolveOutcome{Failure: &result}
}
