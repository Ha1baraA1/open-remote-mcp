package toolpolicy

import (
	"context"
	"errors"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

func (r *Router) approvedRouteFailure(ctx context.Context, call *routedCall, offline bool) *device.Result {
	identity := call.identity
	liveScope, err := r.db.AuthenticateCallScope(ctx, identity)
	if status := cancellationStatus(ctx); status != "" {
		return approvalFailure(status)
	}
	if errors.Is(err, store.ErrUnauthorized) {
		return approvalFailure("revoked")
	}
	if err != nil {
		return callFailure("unavailable", "device availability is temporarily unavailable")
	}
	identity.DeviceScope = liveScope
	infos, err := device.NewResolver(r.next).PermittedDevices(ctx, identity)
	if status := cancellationStatus(ctx); status != "" {
		return approvalFailure(status)
	}
	if err != nil {
		return callFailure("unavailable", "device availability is temporarily unavailable")
	}
	visible := func(info device.Info) bool {
		return identity.DeviceScope.Visible(info.ID, info.MCPHidden)
	}
	var failure device.Result
	if offline {
		for i := range infos {
			if infos[i].ID == call.target.DeviceID {
				infos[i].OfflineSince = call.target.Info.OfflineSince
				break
			}
		}
		failure = device.RoutingFailureFiltered("device is offline", device.StatusOffline, call.target.DeviceID, infos, visible)
	} else {
		failure = device.RoutingFailureFiltered("unknown device", device.StatusUnknownDevice, call.target.DeviceID, infos, visible)
	}
	return &failure
}
