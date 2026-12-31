//go:build linux || windows || darwin

package agentconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const statusTestHub = "wss://hub.example/agent/connect"

func TestStatusKeepsInstanceAndScopesAcknowledgements(t *testing.T) {
	for _, tc := range []struct {
		name, hub, hash string
	}{
		{name: "different Hub", hub: "wss://other.example/agent/connect", hash: strings.Repeat("a", 64)},
		{name: "different credential", hub: statusTestHub, hash: strings.Repeat("b", 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state", "config.json")
			first := testStore(t, path)
			if got, err := first.ReadStatus(); err != nil || got != nil {
				t.Fatalf("missing status = %v, %v", got, err)
			}
			if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("read created a state directory: %v", err)
			}
			now := time.Date(2026, time.December, 9, 2, 30, 0, 0, time.UTC)
			hash := strings.Repeat("a", 64)
			boot, err := first.InitStatus(t.Context(), "desk", statusTestHub, hash, now)
			testutil.NoError(t, err)
			if boot.State != StatusConnecting || boot.Version != 1 || boot.InstanceID == "" || boot.BootID == "" {
				t.Fatalf("initial boot = %+v", boot)
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(filepath.Join(filepath.Dir(path), "status.json"))
				testutil.Requiref(t, err == nil && info.Mode().Perm() == 0600, "status file is not private: %v, %v", info, err)
			}
			ackAt := now.Add(time.Second)
			ack, err := first.UpdateStatus(t.Context(), boot.BootID, ackAt, func(next *AgentLocalStatus) error {
				next.State, next.ConnID = StatusConnected, 42
				return nil
			})
			testutil.Requiref(t, err == nil && ack.FirstAckAt == ackAt.Format(time.RFC3339) && ack.LastAckAt == ack.FirstAckAt, "ACK = %+v, %v", ack, err)
			failureAt := ackAt.Add(time.Second)
			failed, err := first.UpdateStatus(t.Context(), boot.BootID, failureAt, func(next *AgentLocalStatus) error {
				next.State = StatusProtoMismatch
				next.LastError = "protocol mismatch"
				return nil
			})
			testutil.Requiref(t, err == nil && failed.ConnID == 0, "failed status = %+v, %v", failed, err)
			testutil.NoError(t, first.Close())

			reopened := testStore(t, path)
			bootTime := now.Add(time.Minute)
			same, err := reopened.InitStatus(t.Context(), "desk", statusTestHub, hash, bootTime)
			testutil.NoError(t, err)
			if same.InstanceID != boot.InstanceID || same.BootID == boot.BootID || same.FirstAckAt != ack.FirstAckAt ||
				same.LastAckAt != ack.LastAckAt || same.LastError != failed.LastError {
				t.Fatalf("same-target restart = %+v", same)
			}
			if _, err := reopened.UpdateStatus(t.Context(), boot.BootID, bootTime, func(*AgentLocalStatus) error { return nil }); !errors.Is(err, ErrConflict) {
				t.Fatalf("update from previous boot = %v", err)
			}
			changed, err := reopened.InitStatus(t.Context(), "desk", tc.hub, tc.hash, bootTime.Add(time.Minute))
			testutil.NoError(t, err)
			if changed.InstanceID != boot.InstanceID || changed.BootID == same.BootID ||
				changed.FirstAckAt != "" || changed.LastAckAt != "" || changed.ConnID != 0 ||
				changed.LastError != "" {
				t.Fatalf("target switch retained previous receipt: %+v", changed)
			}
			got, err := reopened.ReadStatus()
			testutil.Requiref(t, err == nil && got != nil && *got == *changed, "persisted change = %+v, %v", got, err)
		})
	}
}

func TestStatusSuccessfulACKClearsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "config.json")
	store := testStore(t, path)
	now := time.Now().UTC()
	boot, err := store.InitStatus(t.Context(), "desk", statusTestHub, strings.Repeat("a", 64), now)
	testutil.NoError(t, err)
	failed, err := store.UpdateStatus(t.Context(), boot.BootID, now, func(next *AgentLocalStatus) error {
		next.State, next.LastError = StatusProtoMismatch, "line\n"+strings.Repeat("诊", 200)
		return nil
	})
	if err != nil || strings.Contains(failed.LastError, "\n") || len(failed.LastError) > 512 {
		t.Fatalf("failure status = %+v, %v", failed, err)
	}
	if _, err := store.UpdateStatus(t.Context(), boot.BootID, now, func(next *AgentLocalStatus) error {
		next.State = StatusConnected
		return nil
	}); err == nil {
		t.Fatal("connected status accepted a missing connection ID")
	}
	if _, err := store.UpdateStatus(t.Context(), boot.BootID, now.Add(time.Second), func(next *AgentLocalStatus) error {
		next.State, next.ConnID = StatusConnected, 19
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	status, err := store.ReadStatus()
	if err != nil || status.State != StatusConnected || status.ConnID != 19 || status.LastError != "" {
		t.Fatalf("stored connected status = %+v, %v", status, err)
	}
}

func TestStatusRejectsInvalidPersistedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "config.json")
	store := testStore(t, path)
	now := time.Now()
	status, err := store.InitStatus(t.Context(), "desk", statusTestHub, strings.Repeat("a", 64), now)
	testutil.NoError(t, err)
	valid, err := json.Marshal(status)
	testutil.NoError(t, err)
	for name, raw := range map[string][]byte{
		"version":   bytes.ReplaceAll(valid, []byte(`"version":1`), []byte(`"version":2`)),
		"duplicate": bytes.ReplaceAll(valid, []byte(`"version":1`), []byte(`"version":1,"version":1`)),
		"unknown":   bytes.ReplaceAll(valid, []byte(`"version":1`), []byte(`"version":1,"running":true`)),
		"state":     bytes.ReplaceAll(valid, []byte(`"connecting"`), []byte(`"invented"`)),
		"time":      bytes.ReplaceAll(valid, []byte(status.UpdatedAt), []byte("not-a-time")),
		"empty":     {},
	} {
		t.Run(name, func(t *testing.T) {
			statusPath := filepath.Join(filepath.Dir(path), "status.json")
			testutil.NoError(t, os.WriteFile(statusPath, raw, 0600))
			if _, err := store.ReadStatus(); err == nil {
				t.Fatal("invalid status was accepted")
			}
			if _, err := store.InitStatus(t.Context(), "desk", statusTestHub, strings.Repeat("a", 64), now); err == nil {
				t.Fatal("invalid status was overwritten on restart")
			}
			if got, err := os.ReadFile(statusPath); err != nil || !bytes.Equal(got, raw) {
				t.Fatalf("invalid status changed: %q, %v", got, err)
			}
		})
	}
}
