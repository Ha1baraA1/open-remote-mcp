//go:build linux && !android

package hub

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

func TestDeviceQueryFailurePreventsRouting(t *testing.T) {
	ctx := context.Background()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(ctx, dsn)
	testutil.NoError(t, err)
	defer db.Close()
	testutil.NoError(t, db.SetConsoleAuthMode("proxy_header"))
	owner, err := db.BootstrapAdmin(ctx, store.User{DisplayName: "Admin", ProxyUsername: "admin"})
	testutil.NoError(t, err)
	cp, err := tunnelhub.New(tunnelhub.Options{DB: db})
	testutil.NoError(t, err)
	defer cp.Close(ctx)
	catalog := cp.Catalog()
	resolver := device.NewResolver(catalog)
	conn, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `ALTER TABLE devices RENAME TO unavailable_devices`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Paused(ctx); err != nil {
		t.Fatalf("test must leave other state available: %v", err)
	}
	if records, err := catalog.ListOwnedRecords(ctx, owner.ID); err == nil || records != nil {
		t.Fatalf("failed device query exposed a partial device list: %v, %v", records, err)
	}
	if _, found, err := catalog.GetDevice(ctx, owner.ID, "pc"); err == nil || found || errors.Is(err, store.ErrInvalid) {
		t.Fatalf("device lookup hid database failure: found=%v err=%v", found, err)
	}
	call := device.CallInfo{OwnerUserID: owner.ID, UserEpoch: owner.TokenEpoch, ClientID: "test", GrantID: "test", DeviceScope: device.AllDevicesScope()}
	for _, id := range []string{"", "pc"} {
		outcome := resolver.Resolve(ctx, call, id, device.ResolveOptions{RequireOnline: true})
		if outcome.Failure != nil && outcome.Failure.Meta.Status == "unavailable" {
			continue
		}
		t.Fatalf("device query failure did not block routing: %+v", outcome)
	}
}
