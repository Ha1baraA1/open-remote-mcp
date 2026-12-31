package store_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestAccessTokensLifecycleAndScope(t *testing.T) {
	ctx := context.Background()
	db := storetest.Open(t)
	user, err := db.BootstrapAdmin(ctx, store.User{Username: "operator", DisplayName: "Operator", PasswordHash: "test-hash"})
	testutil.NoError(t, err)

	// Register two devices for scope and policy tests.
	if _, err := db.CreateDeviceOwned(ctx, "pc-a", "Host A", user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateDeviceOwned(ctx, "pc-b", "Host B", user.ID); err != nil {
		t.Fatal(err)
	}
	devA, err := db.Device(ctx, "pc-a")
	testutil.NoError(t, err)
	devB, err := db.Device(ctx, "pc-b")
	testutil.NoError(t, err)

	// Zero DeviceScope must fail closed without implicit full-device fallback.
	if _, _, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name:              "missing-scope",
		OwnerUserID:       user.ID,
		ExpectedUserEpoch: user.TokenEpoch,
	}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("expected ErrInvalid for zero DeviceScope, got %v", err)
	}

	// Create a scoped PAT limited to pc-a and read_file.
	tok, raw, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name:              "cli-readonly",
		OwnerUserID:       user.ID,
		ExpectedUserEpoch: user.TokenEpoch,
		DeviceScope:       device.SelectedDevicesScope("pc-a"),
		AllowedTools:      []string{"read_file"},
		TTL:               time.Hour,
	})
	testutil.Requiref(t, err == nil, "CreateAccessToken: %v", err)
	testutil.Requiref(t, store.ValidPATFormat(raw), "invalid PAT format: %q", raw)
	if !strings.HasPrefix(tok.GrantID, store.PATGrantPrefix) {
		t.Fatalf("unexpected grant_id: %q", tok.GrantID)
	}

	// AuthenticateAccessToken succeeds and populates last_used_at.
	authTok, err := db.AuthenticateAccessToken(ctx, store.HashPAT(raw))
	testutil.Requiref(t, err == nil, "AuthenticateAccessToken: %v", err)
	testutil.Requiref(t, authTok.ID == tok.ID && authTok.GrantID == tok.GrantID && authTok.LastUsedAt != nil, "unexpected authenticated token: %+v", authTok)

	call := device.CallInfo{
		ClientID:    store.PATClientPrefix + tok.ID,
		GrantID:     tok.GrantID,
		OwnerUserID: tok.OwnerUserID,
		UserEpoch:   tok.UserEpoch,
		TokenEpoch:  tok.Epoch,
		AuthType:    "pat",
	}
	if err := db.AuthenticateCall(ctx, call); err != nil {
		t.Fatalf("AuthenticateAccess: %v", err)
	}

	targetA := device.ResolvedTarget{DeviceID: "pc-a", OwnerUserID: user.ID, TokenHash: devA.TokenHash}
	targetB := device.ResolvedTarget{DeviceID: "pc-b", OwnerUserID: user.ID, TokenHash: devB.TokenHash}
	polAllow, err := db.EvaluateToolCall(ctx, targetA, "read_file", call)
	testutil.Requiref(t, err == nil && polAllow.Mode == device.ModeAllow, "expected allow for pc-a/read_file, got %+v (%v)", polAllow, err)
	polWrongTool, err := db.EvaluateToolCall(ctx, targetA, "run_command", call)
	if err != nil || polWrongTool.Mode != device.ModeDeny || polWrongTool.Source != device.SourcePATScope {
		t.Fatalf("expected deny for pc-a/run_command, got %+v (%v)", polWrongTool, err)
	}
	polWrongDevice, err := db.EvaluateToolCall(ctx, targetB, "read_file", call)
	if err != nil || polWrongDevice.Mode != device.ModeDeny || polWrongDevice.Source != device.SourcePATScope {
		t.Fatalf("expected deny for pc-b/read_file, got %+v (%v)", polWrongDevice, err)
	}

	// Queue a job under the old grant_id, then rotate the token -> old secret & old grant_id fail immediately.
	job, _, err := db.CreateJob(ctx, store.Job{
		DeviceID:        "pc-a",
		ToolName:        "read_file",
		ArgsJSON:        json.RawMessage(`{"path":"a.txt"}`),
		ArgsShapeJSON:   json.RawMessage(`{"fields":1,"string":1}`),
		GrantID:         tok.GrantID,
		ClientID:        call.ClientID,
		AuthType:        call.AuthType,
		OwnerUserID:     tok.OwnerUserID,
		UserEpoch:       tok.UserEpoch,
		TokenEpoch:      tok.Epoch,
		RequestID:       "req-1",
		DeviceTokenHash: devA.TokenHash,
		TimeoutSeconds:  60,
	}, store.JobCreateOptions{
		QueueTTL:                      time.Minute,
		RetentionTTL:                  time.Hour,
		MaxPending:                    10,
		MaxActive:                     10,
		MaxArgsBytes:                  1024,
		MaxQueuedArgumentBytes:        1024,
		MaxPendingPerUser:             10,
		MaxActivePerUser:              10,
		MaxQueuedArgumentBytesPerUser: 1024,
	})
	testutil.Requiref(t, err == nil, "CreateJob: %v", err)

	rotated, newRaw, oldGrantID, err := db.RotateAccessTokenOwned(ctx, tok.ID, user.ID, user.TokenEpoch)
	testutil.Requiref(t, err == nil, "RotateAccessToken: %v", err)
	if oldGrantID != tok.GrantID || rotated.GrantID == tok.GrantID || newRaw == raw {
		t.Fatalf("rotate did not replace secret and grant_id: old=%s new=%s", oldGrantID, rotated.GrantID)
	}
	if _, err := db.AuthenticateAccessToken(ctx, store.HashPAT(raw)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("old PAT should fail after rotate: %v", err)
	}
	if _, _, err := db.RecheckAccessToken(ctx, tok.ID, oldGrantID); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("rotated grant passed recheck: %v", err)
	}
	if _, err := db.AuthenticateAccessToken(ctx, store.HashPAT(newRaw)); err != nil {
		t.Fatalf("new PAT should succeed after rotate: %v", err)
	}
	if _, err := db.StartJob(ctx, job.ID, job.DeviceID, 4); !errors.Is(err, store.ErrDenied) {
		t.Fatalf("job from old grant_id was allowed after rotation: %v", err)
	}

	// Single revoke invalidates the rotated token.
	revokedGrant, err := db.RevokeAccessTokenOwned(ctx, tok.ID, user.ID)
	testutil.Requiref(t, err == nil && revokedGrant == rotated.GrantID, "RevokeAccessToken: %v (grant=%s)", err, revokedGrant)
	if _, err := db.AuthenticateAccessToken(ctx, store.HashPAT(newRaw)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("revoked PAT should fail: %v", err)
	}

	// RevokeAll invalidates all active PATs.
	tok2, raw2, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name:              "another-cli",
		OwnerUserID:       user.ID,
		ExpectedUserEpoch: user.TokenEpoch,
		DeviceScope:       device.AllDevicesScope(),
	})
	testutil.Requiref(t, err == nil, "CreateAccessToken 2: %v", err)
	if err := db.RevokeAll(ctx); err != nil {
		t.Fatalf("RevokeAll: %v", err)
	}
	if _, err := db.AuthenticateAccessToken(ctx, store.HashPAT(raw2)); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("PAT should fail after RevokeAll: %v", err)
	}
	call.ClientID, call.GrantID = store.PATClientPrefix+tok2.ID, tok2.GrantID
	if err := db.AuthenticateCall(ctx, call); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("AuthenticateAccess should fail after RevokeAll: %v", err)
	}
}

func TestPATAllowedToolsNullFailsClosed(t *testing.T) {
	ctx := t.Context()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	rawDB, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })

	user, err := db.BootstrapAdmin(ctx, store.User{Username: "operator", DisplayName: "Operator", PasswordHash: "test-hash"})
	testutil.NoError(t, err)
	_, err = db.CreateDeviceOwned(ctx, "pc-a", "Host A", user.ID)
	testutil.NoError(t, err)
	devA, err := db.Device(ctx, "pc-a")
	testutil.NoError(t, err)

	// Unrestricted PAT persists '[]' and continues to allow all tools.
	tok, raw, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name:              "all-tools",
		OwnerUserID:       user.ID,
		ExpectedUserEpoch: user.TokenEpoch,
		DeviceScope:       device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	call := device.CallInfo{
		ClientID:    store.PATClientPrefix + tok.ID,
		GrantID:     tok.GrantID,
		OwnerUserID: tok.OwnerUserID,
		UserEpoch:   tok.UserEpoch,
		TokenEpoch:  tok.Epoch,
		AuthType:    "pat",
	}
	target := device.ResolvedTarget{DeviceID: "pc-a", OwnerUserID: user.ID, TokenHash: devA.TokenHash}
	allowed, err := db.EvaluateToolCall(ctx, target, device.ToolReadFile, call)
	testutil.Requiref(t, err == nil && allowed.Mode == device.ModeAllow, "unrestricted PAT = (%+v, %v)", allowed, err)
	authed, err := db.AuthenticateAccessToken(ctx, store.HashPAT(raw))
	testutil.Requiref(t, err == nil && len(authed.AllowedTools) == 0, "unrestricted PAT authentication = %v, %v", authed.AllowedTools, err)
	_, err = rawDB.ExecContext(ctx, `UPDATE access_tokens SET allowed_tools = '["cap.logs"]' WHERE token_id = $1`, tok.ID)
	testutil.NoError(t, err)
	_, tools, err := db.RecheckAccessToken(ctx, tok.ID, tok.GrantID)
	testutil.Requiref(t, err == nil && len(tools) == 1 && tools[0] == "cap.logs", "rechecked tools = %v, %v", tools, err)

	_, err = rawDB.ExecContext(ctx, `ALTER TABLE access_tokens ALTER COLUMN allowed_tools DROP NOT NULL`)
	testutil.NoError(t, err)
	for _, corrupt := range []any{"null", nil, `["read_file",null]`, `["read_file","cap."]`} {
		_, err = rawDB.ExecContext(ctx, `UPDATE access_tokens SET allowed_tools = $1 WHERE token_id = $2`, corrupt, tok.ID)
		testutil.NoError(t, err)
		if _, err := db.AuthenticateAccessToken(ctx, store.HashPAT(raw)); err == nil {
			t.Fatalf("AuthenticateAccessToken accepted allowed_tools=%v", corrupt)
		}
		if _, _, err := db.RecheckAccessToken(ctx, tok.ID, tok.GrantID); err == nil {
			t.Fatalf("RecheckAccessToken accepted allowed_tools=%v", corrupt)
		}
		if _, err := db.AccessTokensOwned(ctx, user.ID); err == nil {
			t.Fatalf("AccessTokensOwned hid corrupt allowed_tools=%v", corrupt)
		}
		if _, err := db.EvaluateToolCall(ctx, target, device.ToolReadFile, call); !errors.Is(err, store.ErrInvalid) {
			t.Fatalf("EvaluateToolCall allowed_tools=%v: %v, want store.ErrInvalid", corrupt, err)
		}
	}
}
