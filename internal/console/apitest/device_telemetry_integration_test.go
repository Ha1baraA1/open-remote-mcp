package apitest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestDeviceTelemetryFromHeartbeat(t *testing.T) {
	f := newFixture(t)
	token, _ := f.create(t, "alice-pc", "Alice's host")
	requireStatus(t, f.json(http.MethodPost, "/api/devices", map[string]string{"id": "bob-pc", "description": "Bob's host"}, asBob), http.StatusCreated)
	server := httptest.NewServer(f.manager.Handler())
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	conn := f.connectDevice(t, ctx, server, token, testDeviceRegistration("alice-pc", "/workspace", "/bin/sh"))

	type row struct {
		ID        string
		Online    bool
		Telemetry *struct {
			LastHeartbeatAt                                     time.Time
			RTTMs, UptimeSec, MemBytes, MemLimitBytes           int64
			Goroutines, ActiveCalls, ActiveJobs, PendingResults int32
			PendingResultBytes                                  int64
		}
	}
	read := func(change ...func(*http.Request)) []row {
		t.Helper()
		opts := append([]func(*http.Request){func(r *http.Request) { r.Header.Set("X-Console-Passive", "1") }}, change...)
		return decodeJSON[struct{ Devices []row }](t, f.request(http.MethodGet, "/api/devices", nil, opts...), http.StatusOK).Devices
	}
	find := func(rows []row, id string) *row {
		for i := range rows {
			if rows[i].ID == id {
				return &rows[i]
			}
		}
		return nil
	}
	initial := find(read(), "alice-pc")
	testutil.Requiref(t, initial != nil && initial.Online && initial.Telemetry == nil, "device before heartbeat = %+v", initial)
	before, err := f.db.Device(ctx, "alice-pc")
	testutil.Requiref(t, err == nil && before.LastSeenAt != nil, "device registration = %+v (%v)", before, err)

	for {
		env, _ := readConsoleDeviceFrame(t, ctx, conn)
		if env.Type == proto.KindPing {
			break
		}
	}
	stats := proto.HeartbeatStats{UptimeSec: 77, MemBytes: 1234, MemLimitBytes: 4096, Goroutines: 9, ActiveCalls: 1, ActiveJobs: 2, PendingResults: 3, PendingResultBytes: 45}
	writeConsoleDeviceFrame(t, ctx, conn, proto.KindPong, "", stats)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if live := f.manager.LiveSnapshot()["alice-pc"]; live.Telemetry != nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("heartbeat snapshot was not received")
		case <-ticker.C:
		}
	}
	updated := find(read(), "alice-pc")
	testutil.Requiref(t, updated != nil && updated.Telemetry != nil, "device after heartbeat = %+v", updated)
	got := updated.Telemetry
	if got.LastHeartbeatAt.IsZero() || got.RTTMs < 0 || got.UptimeSec != stats.UptimeSec || got.MemBytes != stats.MemBytes ||
		got.MemLimitBytes != stats.MemLimitBytes || got.Goroutines != stats.Goroutines || got.ActiveCalls != stats.ActiveCalls ||
		got.ActiveJobs != stats.ActiveJobs || got.PendingResults != stats.PendingResults || got.PendingResultBytes != stats.PendingResultBytes {
		t.Fatalf("device telemetry = %+v", got)
	}
	after, err := f.db.Device(ctx, "alice-pc")
	if err != nil || after.LastSeenAt == nil || !after.LastSeenAt.Equal(*before.LastSeenAt) {
		t.Fatalf("heartbeat changed persisted last-seen: before %+v, after %+v (%v)", before.LastSeenAt, after.LastSeenAt, err)
	}
	if foreign := find(read(asBob), "alice-pc"); foreign != nil {
		t.Fatalf("foreign device telemetry leaked: %+v", foreign)
	}
	if _, err := f.db.RotateDeviceToken(ctx, "alice-pc"); err != nil {
		t.Fatal(err)
	}
	stale := find(read(), "alice-pc")
	testutil.Requiref(t, stale != nil && !stale.Online && stale.Telemetry == nil, "retired connection remained visible: %+v", stale)
}
