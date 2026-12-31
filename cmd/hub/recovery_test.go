//go:build linux && !android

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestHubRecoverAdminUsesPrivateInputAndKeepsTheAccount(t *testing.T) {
	ctx := t.Context()
	database := storetest.PostgresDSN(t)
	t.Setenv("REMOTE_MCP_DATABASE_URL", database)
	path := filepath.Join(t.TempDir(), "hub.json")
	settings := `{
		"public_url":"https://hub.example.test", "console_origin":"https://console.example.test",
		"mcp_auth_mode":"pat_only"
	}`
	testutil.NoError(t, os.WriteFile(path, []byte(settings), 0600))
	invoke := func(password string, args ...string) string {
		t.Helper()
		passwordPath := filepath.Join(t.TempDir(), "password")
		testutil.NoError(t, os.WriteFile(passwordPath, []byte(password+"\n"), 0600))
		input, err := os.Open(passwordPath)
		testutil.NoError(t, err)
		defer input.Close()
		var stdout, stderr bytes.Buffer
		if code := run(append([]string{"-mode", "hub", "-config", path}, args...), input, &stdout, &stderr); code != 0 {
			t.Fatalf("command exit %d: %q %q", code, stdout.String(), stderr.String())
		}
		testutil.Require(t, !strings.Contains(stdout.String()+stderr.String(), password), "command printed the password")
		return strings.TrimSpace(stdout.String())
	}
	adminID := invoke("fixture-old-password", "-bootstrap-admin", "-username", "OriginalAdmin")
	db, err := store.Open(ctx, database)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	before, err := db.UserByID(ctx, adminID)
	testutil.NoError(t, err)
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, "old-session", before.ID, "password", before.SessionEpoch, time.Hour))
	if got := invoke("fixture-new-password", "-recover-admin", "-user-id", adminID); got != adminID {
		t.Fatalf("recovered account ID = %q, want %q", got, adminID)
	}
	after, err := db.UserByID(ctx, adminID)
	testutil.NoError(t, err)
	hash, err := config.ParsePasswordHash(after.PasswordHash)
	if err != nil || !hash.Verify("fixture-new-password") || hash.Verify("fixture-old-password") {
		t.Fatal("saved credential did not switch to the recovery password")
	}
	if after.Username != before.Username || after.Role != before.Role || after.Status != before.Status ||
		after.TokenEpoch != before.TokenEpoch || after.SessionEpoch <= before.SessionEpoch {
		t.Fatal("recovery changed account access other than its local credential and sessions")
	}
	if _, err := db.VerifyConsoleSession(ctx, "old-session", time.Hour); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("old Console session survived recovery: %v", err)
	}
}
