package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestStoredCapabilitiesRejectMalformedContracts(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		manifest := testCapabilityManifest("k3s_logs", strings.Repeat("1", 64))
		base.ToolName = "cap.k3s_logs"
		base.ArgsJSON = json.RawMessage(`{"contract_hash":"` + manifest.ContractHash + `","arguments":{"pod":"api-0"}}`)
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{manifest})
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{base.ToolName: "allow"}))
		job := mustCreateJob(t, db, base, jobOptions())

		encoded, err := json.Marshal(manifest)
		testutil.NoError(t, err)
		entry := string(encoded)
		for _, tc := range []struct{ name, raw string }{
			{"null list", "null"},
			{"null approval", `[{"require_approval":null,` + entry[1:] + `]`},
			{"duplicate key", `[{"require_approval":true,"require_approval":false,` + entry[1:] + `]`},
			{"wrong casing", `[{"Require_approval":false,` + entry[1:] + `]`},
			{"unknown field", `[{"command":"secret",` + entry[1:] + `]`},
			{"unknown schema field", `[` + strings.Replace(entry, `"input_schema":{`, `"input_schema":{"examples":["secret"],`, 1) + `]`},
			{"duplicate capability", `[` + entry + `,` + entry + `]`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mustExec(t, db.db, `UPDATE devices SET capabilities_json = $1 WHERE id = $2`, tc.raw, base.DeviceID)
				if _, err := db.Device(ctx, base.DeviceID); !errors.Is(err, errInvalidStoredCapabilities) {
					t.Fatalf("Device error = %v", err)
				}
				if _, err := db.EvaluateToolCall(ctx, base.callTarget(), base.ToolName, base.callInfo()); !errors.Is(err, errInvalidStoredCapabilities) {
					t.Fatalf("EvaluateToolCall error = %v", err)
				}
				if _, err := db.StartJob(ctx, job.ID, base.DeviceID, 1); !errors.Is(err, errInvalidStoredCapabilities) {
					t.Fatalf("StartJob error = %v", err)
				}
			})
		}

		// A failed claim leaves the job queued until a valid registration restores the contract.
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{manifest})
		started, err := db.StartJob(ctx, job.ID, base.DeviceID, 1)
		testutil.NoError(t, err)
		testutil.Requiref(t, started.Status == JobRunning, "status = %s", started.Status)
	})
}
