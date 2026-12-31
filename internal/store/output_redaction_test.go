package store

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestOutputRedactionPersistence(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	s, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer s.Close()
	admin := bootstrapTestAdmin(t, s)
	actor := Actor{UserID: admin.ID, SessionHash: "session", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	cfg, rev0 := s.GlobalOutputRedactionSnapshot()
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{{Pattern: "corp-[0-9]+", Exceptions: []string{"corp-0"}}}
	rev1, err := s.SetOutputRedactionForActor(ctx, rev0, cfg, actor)
	testutil.NoError(t, err)
	if _, err := s.SetOutputRedactionForActor(ctx, rev0, cfg, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale global revision = %v, want ErrConflict", err)
	}
	cfg.Enabled = false
	mustExec(t, s.db, `UPDATE console_sessions SET reauthenticated_at = 0`)
	if _, err := s.SetOutputRedactionForActor(ctx, rev1, cfg, actor); !errors.Is(err, ErrReauthRequired) || s.OutputRedactor() == nil {
		t.Fatalf("failed write changed live policy: %v", err)
	}
	testutil.NoError(t, s.Close())
	reopened, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer reopened.Close()
	r := reopened.OutputRedactor()
	if r == nil || r.Scrub("corp-0 corp-1 8.8.8.8") != "corp-0 [redacted] [redacted]" {
		t.Fatal("saved policy not restored")
	}
	mustExec(t, reopened.db, `UPDATE system_state SET value = '{}' WHERE key = 'mcp_output_redaction'`)
	testutil.NoError(t, reopened.Close())
	if broken, err := Open(ctx, dsn); !errors.Is(err, config.ErrOutputRedaction) {
		if broken != nil {
			_ = broken.Close()
		}
		t.Fatalf("invalid persisted rule must not silently disable protection: %v", err)
	}
}

func TestDeviceOutputRedactionPersistence(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	s, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	defer s.Close()
	admin := bootstrapTestAdmin(t, s)
	actor := Actor{UserID: admin.ID, SessionHash: "policy", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	_, err = s.CreateDeviceOwned(ctx, "pc", "", actor.UserID)
	testutil.NoError(t, err)
	row, err := s.Device(ctx, "pc")
	testutil.NoError(t, err)
	ref := DeviceRef{ID: row.ID, Generation: row.Generation}
	view0, err := s.DeviceOutputRedactionSnapshot(ctx, ref.ID, actor.UserID)
	testutil.NoError(t, err)
	cfg := view0.Settings
	cfg.Enabled = true
	cfg.Rules = []config.OutputRule{{Name: "项目编号", Pattern: `dev-\d+`, Exceptions: []string{"dev-0"}}}
	view1, err := s.SetDeviceOutputRedactionForActor(ctx, ref, view0.Revision, cfg, actor)
	testutil.NoError(t, err)
	if _, err := s.SetDeviceOutputRedactionForActor(ctx, ref, view0.Revision, cfg, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale device redaction revision = %v, want ErrConflict", err)
	}
	// Global baseline change invalidates previously observed device revision.
	globalCfg, globalRev0 := s.GlobalOutputRedactionSnapshot()
	globalCfg.Enabled = true
	_, err = s.SetOutputRedactionForActor(ctx, globalRev0, globalCfg, actor)
	testutil.NoError(t, err)
	if _, err := s.SetDeviceOutputRedactionForActor(ctx, ref, view1.Revision, cfg, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("device redaction save after global baseline mutation = %v, want ErrConflict", err)
	}
	globalCfg.Enabled = false
	_, globalRev1 := s.GlobalOutputRedactionSnapshot()
	_, err = s.SetOutputRedactionForActor(ctx, globalRev1, globalCfg, actor)
	testutil.NoError(t, err)
	view2, err := s.DeviceOutputRedactionSnapshot(ctx, ref.ID, actor.UserID)
	testutil.NoError(t, err)
	// Concurrent device redaction saves racing with distinct mutations on identical revision allow exactly one winner.
	requireOneWinner(t, 4, ErrConflict, func(i int) error {
		raceCfg := cfg
		raceCfg.Rules = []config.OutputRule{{
			Name:       fmt.Sprintf("项目编号-%d", i),
			Pattern:    fmt.Sprintf(`dev-%d-\d+`, i),
			Exceptions: []string{"dev-0"},
		}}
		_, raceErr := s.SetDeviceOutputRedactionForActor(ctx, ref, view2.Revision, raceCfg, actor)
		return raceErr
	})
	viewAfterRace, err := s.DeviceOutputRedactionSnapshot(ctx, ref.ID, actor.UserID)
	testutil.NoError(t, err)
	view3, err := s.SetDeviceOutputRedactionForActor(ctx, ref, viewAfterRace.Revision, cfg, actor)
	testutil.NoError(t, err)
	cfg.Rules[0].Exceptions[0] = "dev-1"
	if s.DeviceOutputRedactor(actor.UserID, "pc").Scrub("dev-0 dev-1") != "dev-0 [redacted]" || s.DeviceOutputRedactor("other", "pc") != nil || s.DeviceOutputRedactor(actor.UserID, "other") != nil {
		t.Fatal("device-only redaction not isolated")
	}
	mustExec(t, s.db, `UPDATE console_sessions SET reauthenticated_at = 0`)
	cfg.Enabled = false
	if _, err := s.SetDeviceOutputRedactionForActor(ctx, ref, view3.Revision, cfg, actor); !errors.Is(err, ErrReauthRequired) || s.DeviceOutputRedactor(actor.UserID, "pc") == nil {
		t.Fatalf("failed save changed device rules: %v", err)
	}
	testutil.NoError(t, s.Close())
	s, err = Open(ctx, dsn)
	testutil.NoError(t, err)
	defer s.Close()
	_, err = s.RotateDeviceTokenOwned(ctx, ref.ID, actor.UserID)
	testutil.NoError(t, err)
	got, err := s.DeviceOutputRedactionSettings(ctx, ref.ID, actor.UserID)
	testutil.NoError(t, err)
	if !got.Enabled || len(got.Rules) != 1 || got.Rules[0].Name != "项目编号" || got.Rules[0].Exceptions[0] != "dev-0" || s.DeviceOutputRedactor(actor.UserID, ref.ID) == nil {
		t.Fatalf("restart or token rotation lost device settings: %+v", got)
	}
	testutil.NoError(t, s.DeleteDeviceOwned(ctx, ref.ID, actor.UserID))
	_, err = s.CreateDeviceOwned(ctx, ref.ID, "", actor.UserID)
	testutil.NoError(t, err)
	if s.DeviceOutputRedactor(actor.UserID, ref.ID) != nil {
		t.Fatal("reused device ID inherited old rules")
	}
	var count int
	testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT count(*) FROM device_output_redaction`).Scan(&count))
	if count != 0 {
		t.Fatal("orphaned device settings")
	}
}
