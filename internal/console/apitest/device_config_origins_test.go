package apitest

import (
	"context"
	"net/http"
	"testing"
)

func TestDeviceConfigOriginsPreserveAndConcealAcrossVersions(t *testing.T) {
	c := newConfigFixture(t, nil)
	checkList := func(status string, online bool) {
		t.Helper()
		list := decodeJSON[struct {
			Devices []struct {
				ID, ConfigStatus                   string
				Online, CanRead, CanEdit, CanQueue bool
			}
		}](t, c.get("/api/devices"), http.StatusOK)
		for _, d := range list.Devices {
			if d.ID == "pc" {
				if d.ConfigStatus != status || d.Online != online || !d.CanRead || !d.CanEdit || !d.CanQueue {
					t.Fatalf("device list: got %+v, want %s, online=%v", d, status, online)
				}
				return
			}
		}
		t.Fatal("missing device from list")
	}
	checkList("unmanaged", true)
	withEnv := func(token map[string]any) editBody {
		return edit(nil, map[string]any{"env": map[string]any{
			"API_TOKEN": token,
			"HOME_DIR":  map[string]any{"value": "${env:HOME}"},
		}})
	}
	confirmed := map[string]any{"confirmEscalation": true}
	publish := func(expected int, token map[string]any, extra map[string]any) outcome {
		return decodeJSON[outcome](t, c.postJSON("/api/devices/pc/config", publishBody(expected, withEnv(token), extra)), http.StatusOK)
	}
	check := func(expected int, token map[string]any) map[string]any {
		return decodeJSON[map[string]any](t, c.postJSON("/api/devices/pc/config/check", publishBody(expected, withEnv(token), nil)), http.StatusOK)
	}
	if got := publish(0, map[string]any{"value": configSecret}, confirmed); got.Version != 1 {
		t.Fatalf("initial publication: %+v", got)
	}
	checkList("applied", true)
	if plan := check(1, map[string]any{"keep": true}); plan["matchesDesired"] != true || hasEnvChange(plan["changes"], "API_TOKEN") || len(plan["escalations"].([]any)) != 0 {
		t.Fatalf("keeping a verified value should be unchanged: %v", plan)
	}
	if plan := check(1, map[string]any{"value": configSecret}); plan["matchesDesired"] != false || !hasEnvChange(plan["changes"], "API_TOKEN") {
		t.Fatalf("preview must not reveal whether a new literal equals the desired value: %v", plan)
	}

	c.disconnect(t)
	// A fresh write remains a change even if its literal is equal to the
	// currently reported value; a later keep preserves this write's origin.
	if got := publish(1, map[string]any{"value": configSecret}, confirmed); got.Version != 2 {
		t.Fatalf("fresh offline publication: %+v", got)
	}
	checkList("queued", false)
	overview := decodeJSON[map[string]any](t, c.get("/api/devices/pc/config"), http.StatusOK)
	detail := decodeJSON[map[string]any](t, c.get("/api/devices/pc/config/versions/2"), http.StatusOK)
	if !hasEnvChange(overview["pendingChanges"], "API_TOKEN") || !hasEnvChange(detail["changes"], "API_TOKEN") {
		t.Fatalf("equal fresh literal must remain a change: overview=%v detail=%v", overview, detail)
	}
	if plan := check(2, map[string]any{"keep": true}); plan["matchesDesired"] != true || !hasEnvChange(plan["changes"], "API_TOKEN") {
		t.Fatalf("keeping the desired origin must still show a difference from the reported origin: %v", plan)
	}
	if plan := check(2, map[string]any{"fromVersion": 1}); plan["matchesDesired"] != false || hasEnvChange(plan["changes"], "API_TOKEN") || len(plan["escalations"].([]any)) != 0 {
		t.Fatalf("a value from the verified reported version should be unchanged: %v", plan)
	}
	if got := publish(2, map[string]any{"keep": true}, confirmed); got.Version != 3 {
		t.Fatalf("kept offline publication: %+v", got)
	}
	if got := publish(3, map[string]any{"fromVersion": 1}, nil); got.Version != 4 {
		t.Fatalf("publication from reported version: %+v", got)
	}
	versions := decodeJSON[struct {
		Versions []struct {
			Version int64
			Changes []struct{ Field string }
		}
	}](t, c.get("/api/devices/pc/config/versions"), http.StatusOK)
	changes := make(map[int64]bool)
	for _, version := range versions.Versions {
		for _, change := range version.Changes {
			if change.Field == "terminal.env.API_TOKEN" {
				changes[version.Version] = true
			}
		}
	}
	if !changes[2] || changes[3] || !changes[4] {
		t.Fatalf("history should follow write origins: %+v", versions.Versions)
	}
	for version, want := range map[int64]int64{1: 1, 2: 2, 3: 2, 4: 1} {
		stored, err := c.db.ConfigVersion(context.Background(), "pc", version)
		if err != nil || stored.EnvOrigins["API_TOKEN"] != want {
			t.Fatalf("version %d origin = %d, want %d (error %v)", version, stored.EnvOrigins["API_TOKEN"], want, err)
		}
		if _, ok := stored.EnvOrigins["HOME_DIR"]; ok {
			t.Fatalf("version %d recorded an origin for an env reference", version)
		}
	}
}
