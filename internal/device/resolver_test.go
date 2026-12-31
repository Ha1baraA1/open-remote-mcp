package device_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type catalogFixture struct {
	gets       map[string]device.DeviceRecord
	records    []device.DeviceRecord
	getErr     error
	listErr    error
	getOwners  []string
	listOwners []string
}

func (c *catalogFixture) GetDevice(_ context.Context, owner, id string) (device.DeviceRecord, bool, error) {
	c.getOwners = append(c.getOwners, owner)
	record, ok := c.gets[id]
	return record, ok, c.getErr
}

func (c *catalogFixture) ListOwnedRecords(_ context.Context, owner string) ([]device.DeviceRecord, error) {
	c.listOwners = append(c.listOwners, owner)
	return c.records, c.listErr
}

func authorizedCall() device.CallInfo {
	return device.CallInfo{
		OwnerUserID: "alice",
		UserEpoch:   1,
		ClientID:    "client",
		GrantID:     "grant",
		DeviceScope: device.AllDevicesScope(),
	}
}

func TestResolverRequiresCompleteIdentityBeforeLookup(t *testing.T) {
	for _, tc := range []struct {
		field      string
		invalidate func(*device.CallInfo)
	}{
		{"OwnerUserID", func(call *device.CallInfo) { call.OwnerUserID = "" }},
		{"UserEpoch", func(call *device.CallInfo) { call.UserEpoch = 0 }},
		{"ClientID", func(call *device.CallInfo) { call.ClientID = "" }},
		{"GrantID", func(call *device.CallInfo) { call.GrantID = "" }},
		{"TokenEpoch", func(call *device.CallInfo) { call.TokenEpoch = -1 }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			call := authorizedCall()
			tc.invalidate(&call)
			catalog := &catalogFixture{}
			got := device.NewResolver(catalog).Resolve(t.Context(), call, "pc", device.ResolveOptions{})
			assertFailure(t, got, "denied")
			if got.FailureDeviceID != "" || len(catalog.getOwners)+len(catalog.listOwners) != 0 {
				t.Fatalf("incomplete identity reached the device directory: %+v, %+v", got, catalog)
			}
		})
	}
}

func TestResolverChecksOwnershipBeforePATScope(t *testing.T) {
	pc := device.DeviceRecord{Info: device.Info{ID: "pc", OwnerUserID: "alice", Online: true}, TokenHash: "pc-hash", Epoch: 8}
	nas := device.DeviceRecord{Info: device.Info{ID: "nas", OwnerUserID: "alice"}, TokenHash: "nas-hash"}
	unknown := device.DeviceRecord{Info: device.Info{ID: "foreign", OwnerUserID: "bob"}, TokenHash: "foreign-hash"}
	call := authorizedCall()
	call.AuthType = "pat"
	call.DeviceScope = device.SelectedDevicesScope("pc")
	for _, tc := range []struct {
		name, id  string
		foreign   bool
		want      device.DeviceRecord
		status    string
		scope     string
		get, list bool
	}{
		{name: "permitted online", id: "pc", want: pc, get: true},
		{name: "owned out of scope before offline check", id: "nas", status: "denied", scope: "nas", get: true},
		{name: "foreign record", id: "foreign", foreign: true, status: "unknown_device", get: true, list: true},
		{name: "absent record with the same id", id: "foreign", status: "unknown_device", get: true, list: true},
		{name: "malformed id", id: "Bad!", status: "unknown_device", list: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := &catalogFixture{
				gets:    map[string]device.DeviceRecord{"pc": pc, "nas": nas},
				records: []device.DeviceRecord{pc, nas},
			}
			if tc.foreign {
				catalog.gets[tc.id] = unknown
				catalog.records = append(catalog.records, unknown)
			}
			got := device.NewResolver(catalog).Resolve(t.Context(), call, tc.id, device.ResolveOptions{RequireOnline: true})
			assertLookupScope(t, catalog.getOwners, tc.get)
			assertLookupScope(t, catalog.listOwners, tc.list)
			if tc.status == "" {
				assertTarget(t, got, tc.want)
				return
			}
			fields := assertFailure(t, got, tc.status)
			if got.FailureDeviceID != tc.scope {
				t.Fatalf("failure device = %q, want %q", got.FailureDeviceID, tc.scope)
			}
			if tc.scope != "" && (len(fields) != 2 || string(fields["error"]) != `"device is not permitted for this access token"`) {
				t.Fatalf("PAT denial exposed route details: %v", got.Failure.Value)
			}
			if tc.status == "unknown_device" {
				if string(fields["candidates"]) != `[{"id":"pc","description":""}]` || string(fields["error"]) != `"unknown device"` {
					t.Fatalf("unexpected unknown device projection: %v", got.Failure.Value)
				}
			}
		})
	}
}

func TestResolverDefaultRouteIncludesHiddenOwnedDevices(t *testing.T) {
	hidden := device.DeviceRecord{Info: device.Info{ID: "hidden", OwnerUserID: "alice", Online: true, MCPHidden: true}}
	visible := device.DeviceRecord{Info: device.Info{ID: "pc", OwnerUserID: "alice", Online: true}}
	for _, tc := range []struct {
		name           string
		records        []device.DeviceRecord
		scope          device.DeviceScope
		want           device.DeviceRecord
		wantCandidates string
	}{
		{name: "single hidden device", records: []device.DeviceRecord{hidden}, scope: device.AllDevicesScope(), want: hidden},
		{name: "scope narrows to the hidden device", records: []device.DeviceRecord{hidden, visible}, scope: device.SelectedDevicesScope("hidden"), want: hidden},
		{name: "no permitted device", records: []device.DeviceRecord{hidden, visible}, scope: device.SelectedDevicesScope("other"), wantCandidates: `[]`},
		{name: "empty selected scope", records: []device.DeviceRecord{hidden, visible}, scope: device.SelectedDevicesScope(), wantCandidates: `[]`},
		{name: "zero scope fails closed", records: []device.DeviceRecord{hidden, visible}, scope: device.DeviceScope{}, wantCandidates: `[]`},
		{name: "more than one device hides hidden candidate", records: []device.DeviceRecord{hidden, visible}, scope: device.AllDevicesScope(), wantCandidates: `[{"id":"pc","description":""}]`},
		{name: "visibility override exposes hidden candidate", records: []device.DeviceRecord{hidden, visible}, scope: device.DeviceScope{
			Mode:    device.DeviceScopeAll,
			Devices: map[string]device.DeviceScopeRule{"hidden": {Visibility: device.VisibilityVisible}},
		}, wantCandidates: `[{"id":"hidden","description":""},{"id":"pc","description":""}]`},
		{name: "visibility override hides visible candidate", records: []device.DeviceRecord{hidden, visible}, scope: device.DeviceScope{
			Mode:    device.DeviceScopeAll,
			Devices: map[string]device.DeviceScopeRule{"pc": {Visibility: device.VisibilityHidden}},
		}, wantCandidates: `[]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := &catalogFixture{records: tc.records}
			call := authorizedCall()
			call.DeviceScope = tc.scope
			got := device.NewResolver(catalog).Resolve(t.Context(), call, "", device.ResolveOptions{RequireOnline: true})
			assertLookupScope(t, catalog.getOwners, false)
			assertLookupScope(t, catalog.listOwners, true)
			if tc.want.Info.ID == "" {
				fields := assertFailure(t, got, "device_required")
				if string(fields["candidates"]) != tc.wantCandidates {
					t.Fatalf("candidates = %s, want %s", fields["candidates"], tc.wantCandidates)
				}
				return
			}
			assertTarget(t, got, tc.want)
		})
	}
}

func TestResolverOfflineHiddenDevicePreservesOfflineSinceWithoutLeakingCandidate(t *testing.T) {
	offline := time.Date(2026, 11, 10, 5, 20, 0, 0, time.UTC)
	hidden := device.DeviceRecord{Info: device.Info{ID: "hidden", OwnerUserID: "alice", MCPHidden: true, OfflineSince: &offline}}
	visible := device.DeviceRecord{Info: device.Info{ID: "pc", OwnerUserID: "alice", Online: true}}

	// Explicit call to offline hidden device when another visible device exists.
	catalog := &catalogFixture{
		gets:    map[string]device.DeviceRecord{"hidden": hidden, "pc": visible},
		records: []device.DeviceRecord{hidden, visible},
	}
	got := device.NewResolver(catalog).Resolve(t.Context(), authorizedCall(), "hidden", device.ResolveOptions{RequireOnline: true})
	fields := assertFailure(t, got, "offline")
	if string(fields["device"]) != `"hidden"` || len(fields["offline_since"]) == 0 || string(fields["candidates"]) != `[{"id":"pc","description":""}]` {
		t.Fatalf("explicit offline hidden failure = %v", got.Failure.Value)
	}

	// Single-device default route to offline hidden device.
	singleCatalog := &catalogFixture{records: []device.DeviceRecord{hidden}}
	got = device.NewResolver(singleCatalog).Resolve(t.Context(), authorizedCall(), "", device.ResolveOptions{RequireOnline: true})
	fields = assertFailure(t, got, "offline")
	if string(fields["device"]) != `"hidden"` || len(fields["offline_since"]) == 0 || string(fields["candidates"]) != `[]` {
		t.Fatalf("default offline hidden failure = %v", got.Failure.Value)
	}
}

func TestResolverCanQueueOfflineDeviceWithCredentialFence(t *testing.T) {
	offline := time.Date(2026, 11, 10, 5, 20, 0, 0, time.UTC)
	for _, tc := range []struct {
		name  string
		id    string
		since *time.Time
	}{
		{name: "explicit device", id: "pc", since: &offline},
		{name: "implicit device", since: &offline},
		{name: "never connected", id: "pc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := device.DeviceRecord{
				Info:      device.Info{ID: "pc", OwnerUserID: "alice", OfflineSince: tc.since},
				TokenHash: "pc-hash",
			}
			catalog := &catalogFixture{gets: map[string]device.DeviceRecord{"pc": record}, records: []device.DeviceRecord{record}}
			resolver := device.NewResolver(catalog)
			got := resolver.Resolve(t.Context(), authorizedCall(), tc.id, device.ResolveOptions{RequireOnline: true})
			fields := assertFailure(t, got, "offline")
			if got.FailureDeviceID != "pc" {
				t.Fatalf("failure device = %q, want pc", got.FailureDeviceID)
			}
			if string(fields["device"]) != `"pc"` || (len(fields["offline_since"]) != 0) != (tc.since != nil) {
				t.Fatalf("offline failure = %v", got.Failure.Value)
			}
			if tc.since != nil {
				var gotSince time.Time
				if err := json.Unmarshal(fields["offline_since"], &gotSince); err != nil || !gotSince.Equal(*tc.since) {
					t.Fatalf("offline_since = %s, want %v", fields["offline_since"], tc.since)
				}
			}
			queued := resolver.Resolve(t.Context(), authorizedCall(), tc.id, device.ResolveOptions{})
			assertTarget(t, queued, record)
		})
	}
}

func TestResolverMasksDirectoryErrors(t *testing.T) {
	internalErr := errors.New("private backend error")
	for id, catalog := range map[string]*catalogFixture{
		"pc":  {getErr: internalErr},
		"":    {listErr: internalErr},
		"nas": {listErr: internalErr},
	} {
		got := device.NewResolver(catalog).Resolve(t.Context(), authorizedCall(), id, device.ResolveOptions{})
		fields := assertFailure(t, got, "unavailable")
		if string(fields["error"]) != `"device availability is temporarily unavailable"` || got.FailureDeviceID != "" {
			t.Fatalf("route %q error exposed directory details: %v", id, got.Failure.Value)
		}
	}
}

func assertFailure(t *testing.T, outcome device.ResolveOutcome, status string) map[string]json.RawMessage {
	t.Helper()
	failure := outcome.Failure
	if outcome.Target.DeviceID != "" || failure == nil || !failure.IsError || failure.Meta == nil || failure.Meta.Status != status {
		t.Fatalf("resolve result = %+v, failure = %+v, want %q", outcome, failure, status)
	}
	raw, err := json.Marshal(failure.Value)
	testutil.NoError(t, err)
	var fields map[string]json.RawMessage
	testutil.NoError(t, json.Unmarshal(raw, &fields))
	var valueStatus string
	if err := json.Unmarshal(fields["status"], &valueStatus); err != nil || valueStatus != status {
		t.Fatalf("result value = %s, want status %q", raw, status)
	}
	return fields
}

func assertTarget(t *testing.T, outcome device.ResolveOutcome, want device.DeviceRecord) {
	t.Helper()
	target := outcome.Target
	if outcome.Failure != nil || outcome.FailureDeviceID != "" || target.DeviceID != want.Info.ID ||
		target.OwnerUserID != want.Info.OwnerUserID || target.TokenHash != want.TokenHash || target.Generation != want.Epoch ||
		!reflect.DeepEqual(target.Info, want.Info) {
		t.Fatalf("resolve result = %+v, want target from %+v", outcome, want)
	}
}

func assertLookupScope(t *testing.T, owners []string, lookup bool) {
	t.Helper()
	var want []string
	if lookup {
		want = []string{"alice"}
	}
	testutil.Requiref(t, slices.Equal(owners, want), "lookup owners = %v, want %v", owners, want)
}
