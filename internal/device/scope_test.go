package device_test

import (
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDeviceScopeParseNormalizeAndJSON(t *testing.T) {
	all := device.AllDevicesScope()
	rawAll, err := all.JSON()
	testutil.NoError(t, err)
	if rawAll != `{"mode":"all","devices":{}}` {
		t.Fatalf("AllDevicesScope JSON = %s", rawAll)
	}
	parsedAll, err := device.ParseDeviceScope(rawAll)
	testutil.Requiref(t, err == nil && reflect.DeepEqual(parsedAll, all), "ParseDeviceScope(all) = %+v, %v", parsedAll, err)

	allWithRedundantInherit := device.DeviceScope{
		Mode: device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{
			"pc":     {Visibility: device.VisibilityInherit},
			"server": {Visibility: device.VisibilityHidden},
		},
	}
	if err := allWithRedundantInherit.Validate(); err != nil {
		t.Fatalf("Validate(allWithRedundantInherit) = %v", err)
	}
	normalizedAll, err := allWithRedundantInherit.Normalize()
	testutil.NoError(t, err)
	wantAll := device.DeviceScope{
		Mode: device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{
			"server": {Visibility: device.VisibilityHidden},
		},
	}
	if !reflect.DeepEqual(normalizedAll, wantAll) {
		t.Fatalf("Normalize(all) = %+v, want %+v", normalizedAll, wantAll)
	}

	emptySelected := device.SelectedDevicesScope()
	rawEmpty, err := emptySelected.JSON()
	testutil.NoError(t, err)
	if rawEmpty != `{"mode":"selected","devices":{}}` {
		t.Fatalf("SelectedDevicesScope() JSON = %s", rawEmpty)
	}

	for _, nilDevices := range []device.DeviceScope{
		{Mode: device.DeviceScopeAll},
		{Mode: device.DeviceScopeSelected},
	} {
		if err := nilDevices.Validate(); err == nil {
			t.Fatalf("Validate(%+v) unexpectedly accepted nil Devices map", nilDevices)
		}
		if _, err := nilDevices.Normalize(); err == nil {
			t.Fatalf("Normalize(%+v) unexpectedly accepted nil Devices map", nilDevices)
		}
		if _, err := nilDevices.JSON(); err == nil {
			t.Fatalf("JSON(%+v) unexpectedly accepted nil Devices map", nilDevices)
		}
	}

	for _, invalid := range []string{
		``,
		`{}`,
		`{"mode":"all"}`,
		`{"devices":{}}`,
		`{"mode":"all","devices":null}`,
		`{"mode":"selected","devices":[]}`,
		`{"Mode":"all","devices":{}}`,
		`{"mode":"all","devices":{},"extra":1}`,
		`{"mode":"none","devices":{}}`,
		`{"mode":"selected","devices":{"BadID":{"visibility":"inherit"}}}`,
		`{"mode":"selected","devices":{"":{"visibility":"inherit"}}}`,
		`{"mode":"selected","devices":{"pc":{}}}`,
		`{"mode":"selected","devices":{"pc":null}}`,
		`{"mode":"selected","devices":{"pc":{"visibility":null}}}`,
		`{"mode":"selected","devices":{"pc":{"Visibility":"inherit"}}}`,
		`{"mode":"selected","devices":{"pc":{"visibility":"inherit","extra":true}}}`,
		`{"mode":"selected","devices":{"pc":{"visibility":"unknown"}}}`,
		`{"mode":"selected","devices":{"pc":{"visibility":"inherit"},"pc":{"visibility":"hidden"}}}`,
	} {
		if got, err := device.ParseDeviceScope(invalid); err == nil {
			t.Errorf("ParseDeviceScope(%s) unexpectedly succeeded: %+v", invalid, got)
		}
	}
}

func TestDeviceScopeAllowsAndVisible(t *testing.T) {
	// Zero value must fail closed.
	var zero device.DeviceScope
	if zero.Allows("pc") || zero.Visible("pc", false) {
		t.Fatal("zero DeviceScope did not fail closed")
	}
	// Empty selected scope never degrades to all.
	empty := device.SelectedDevicesScope()
	if empty.Allows("pc") || empty.Visible("pc", false) {
		t.Fatal("empty selected DeviceScope allowed a device")
	}

	selected := device.DeviceScope{
		Mode: device.DeviceScopeSelected,
		Devices: map[string]device.DeviceScopeRule{
			"inherit-dev": {Visibility: device.VisibilityInherit},
			"visible-dev": {Visibility: device.VisibilityVisible},
			"hidden-dev":  {Visibility: device.VisibilityHidden},
		},
	}
	if selected.Allows("Bad!") || selected.Allows("unlisted") || selected.Visible("unlisted", false) {
		t.Fatal("selected scope allowed invalid or unlisted device")
	}
	if !selected.Allows("inherit-dev") || !selected.Visible("inherit-dev", false) || selected.Visible("inherit-dev", true) {
		t.Fatal("inherit visibility did not respect defaultHidden")
	}
	if !selected.Allows("visible-dev") || !selected.Visible("visible-dev", false) || !selected.Visible("visible-dev", true) {
		t.Fatal("visible override did not force visibility")
	}
	if !selected.Allows("hidden-dev") || selected.Visible("hidden-dev", false) || selected.Visible("hidden-dev", true) {
		t.Fatal("hidden override did not hide device")
	}

	all := device.DeviceScope{
		Mode: device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{
			"nas":    {Visibility: device.VisibilityVisible},
			"server": {Visibility: device.VisibilityHidden},
		},
	}
	if all.Allows("Bad!") || !all.Allows("pc") || !all.Visible("pc", false) || all.Visible("pc", true) {
		t.Fatal("all mode failed default visibility semantics")
	}
	if !all.Visible("nas", true) || all.Visible("server", false) {
		t.Fatal("all mode failed per-device visibility overrides")
	}
}

func TestDeviceScopeRemoveDeviceAndExpandsAccessOver(t *testing.T) {
	orig := device.SelectedDevicesScope("pc", "nas")
	updated, removed := orig.RemoveDevice("pc")
	if !removed || updated.Allows("pc") || !updated.Allows("nas") || !orig.Allows("pc") {
		t.Fatalf("RemoveDevice mutated original or failed removal: orig=%+v updated=%+v", orig, updated)
	}
	empty, removed := updated.RemoveDevice("nas")
	if !removed || empty.Devices == nil || len(empty.Devices) != 0 || empty.Allows("nas") {
		t.Fatalf("RemoveDevice last entry left nil or non-empty map: %+v", empty)
	}
	unchanged, removed := empty.RemoveDevice("missing")
	if removed || !reflect.DeepEqual(unchanged, empty) {
		t.Fatalf("RemoveDevice non-existent reported removed: %+v", unchanged)
	}

	all := device.AllDevicesScope()
	allHidden := device.DeviceScope{
		Mode:    device.DeviceScopeAll,
		Devices: map[string]device.DeviceScopeRule{"pc": {Visibility: device.VisibilityHidden}},
	}
	selA := device.SelectedDevicesScope("pc")
	selAVisible := device.DeviceScope{
		Mode:    device.DeviceScopeSelected,
		Devices: map[string]device.DeviceScopeRule{"pc": {Visibility: device.VisibilityVisible}},
	}
	selAB := device.SelectedDevicesScope("pc", "nas")
	selB := device.SelectedDevicesScope("nas")

	for _, tc := range []struct {
		name       string
		prev, next device.DeviceScope
		expands    bool
	}{
		{"selected to all", selA, all, true},
		{"empty selected to all", empty, all, true},
		{"selected adds device", selA, selAB, true},
		{"selected swaps device", selA, selB, true},
		{"all to selected", all, selAB, false},
		{"all visibility change", allHidden, all, false},
		{"selected removes device", selAB, selA, false},
		{"selected visibility change", selA, selAVisible, false},
	} {
		if got := tc.next.ExpandsAccessOver(tc.prev); got != tc.expands {
			t.Errorf("%s: (%+v).ExpandsAccessOver(%+v) = %v, want %v", tc.name, tc.next, tc.prev, got, tc.expands)
		}
	}
}
