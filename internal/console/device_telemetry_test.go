package console

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestDeviceTelemetryRequiresAuthorizedLiveSnapshot(t *testing.T) {
	heartbeatAt := time.Date(2026, 12, 11, 1, 2, 3, 0, time.UTC)
	device := store.Device{ID: "pc", OwnerUserID: "alice", TokenHash: "hash", Enabled: true}
	live := tunnelhub.LiveInfo{
		Online: true, OwnerUserID: "alice", TokenHash: "hash",
		Telemetry: &tunnelhub.HeartbeatInfo{
			LastHeartbeatAt: heartbeatAt, RTTMs: 15,
			HeartbeatStats: proto.HeartbeatStats{
				UptimeSec: 100, MemBytes: 1024, MemLimitBytes: 2048, Goroutines: 7,
				ActiveCalls: 0, ActiveJobs: 2, PendingResults: 3, PendingResultBytes: 4096,
			},
		},
	}
	for _, tc := range []struct {
		name   string
		device store.Device
		live   tunnelhub.LiveInfo
		want   bool
	}{
		{name: "authorized", device: device, live: live, want: true},
		{name: "before snapshot", device: device, live: func() tunnelhub.LiveInfo { x := live; x.Telemetry = nil; return x }()},
		{name: "offline", device: device, live: func() tunnelhub.LiveInfo { x := live; x.Online = false; return x }()},
		{name: "disabled", device: func() store.Device { x := device; x.Enabled = false; return x }(), live: live},
		{name: "different owner", device: func() store.Device { x := device; x.OwnerUserID = "bob"; return x }(), live: live},
		{name: "rotated token", device: func() store.Device { x := device; x.TokenHash = "new-hash"; return x }(), live: live},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := (&Server{db: &store.Store{}}).deviceRow(tc.device, tc.live, nil)
			encoded, err := json.Marshal(row)
			testutil.NoError(t, err)
			var body map[string]json.RawMessage
			testutil.NoError(t, json.Unmarshal(encoded, &body))
			telemetry, present := body["telemetry"]
			if present != tc.want {
				t.Fatalf("telemetry presence = %v, want %v: %s", present, tc.want, encoded)
			}
			if !tc.want {
				return
			}
			var got map[string]any
			testutil.NoError(t, json.Unmarshal(telemetry, &got))
			want := map[string]any{
				"lastHeartbeatAt": "2026-12-11T01:02:03Z", "rttMs": float64(15),
				"uptimeSec": float64(100), "memBytes": float64(1024), "memLimitBytes": float64(2048),
				"goroutines": float64(7), "activeCalls": float64(0), "activeJobs": float64(2),
				"pendingResults": float64(3), "pendingResultBytes": float64(4096),
			}
			testutil.Requiref(t, len(got) == len(want), "telemetry fields = %v, want %v", got, want)
			for key, value := range want {
				if got[key] != value {
					t.Errorf("telemetry %s = %v, want %v", key, got[key], value)
				}
			}
		})
	}
}
