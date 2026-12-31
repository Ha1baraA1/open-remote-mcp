package store

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestDeviceRegistrationRequiresActiveOwner(t *testing.T) {
	db := postgresTestStore(t)
	ctx := context.Background()
	alice, bob := ownedUsers(t, db)
	token, err := db.CreateDeviceOwned(ctx, "pc", "Bob's device", bob.ID)
	testutil.NoError(t, err)
	hash := deviceTokenHash(token)
	register := func(owner, workspace string) error {
		return db.RecordReport(ctx, owner, hash, storeRegisterFacts("pc", workspace, "/bin/sh", nil, nil))
	}
	hostFacts := func(owner, tokenHash, workspace string) error {
		report := storeRegister("pc")
		return db.RecordAck(ctx, "pc", owner, tokenHash, 1, proto.ConfigAck{
			Result: proto.ConfigUnconfirmed, State: report.Config.State,
			AppliedPaths: &proto.ResolvedPaths{Workspace: workspace, Shell: "/bin/sh", AllowedRoots: []string{workspace}},
		})
	}
	testutil.NoError(t, register(bob.ID, "/owned"))
	testutil.NoError(t, hostFacts(bob.ID, hash, "/facts"))
	testutil.NoError(t, db.TouchDeviceOwned(ctx, "pc", hash, bob.ID))
	before, err := db.Device(ctx, "pc")
	testutil.NoError(t, err)
	for name, run := range map[string]func() error{
		"registration with wrong owner": func() error { return register(alice.ID, "/wrong") },
		"registration with empty owner": func() error { return register("", "/wrong") },
		"touch with wrong owner":        func() error { return db.TouchDeviceOwned(ctx, "pc", hash, alice.ID) },
		"touch with empty owner":        func() error { return db.TouchDeviceOwned(ctx, "pc", hash, "") },
		"host facts with wrong owner":   func() error { return hostFacts(alice.ID, hash, "/wrong") },
		"host facts with empty owner":   func() error { return hostFacts("", hash, "/wrong") },
		"host facts with wrong token":   func() error { return hostFacts(bob.ID, deviceTokenHash("wrong"), "/wrong") },
	} {
		if err := run(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: got %v, want ErrInvalid", name, err)
		}
	}
	testutil.NoError(t, db.SetUserStatus(ctx, bob.ID, "disabled"))
	for name, run := range map[string]func() error{
		"registration": func() error { return register(bob.ID, "/disabled") },
		"touch":        func() error { return db.TouchDeviceOwned(ctx, "pc", hash, bob.ID) },
		"host facts":   func() error { return hostFacts(bob.ID, hash, "/disabled") },
	} {
		if err := run(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s with disabled owner: got %v, want ErrInvalid", name, err)
		}
	}
	after, err := db.Device(ctx, "pc")
	testutil.NoError(t, err)
	testutil.Requiref(t, reflect.DeepEqual(before, after), "rejected calls modified device: before=%+v after=%+v", before, after)
	testutil.NoError(t, db.SetUserStatus(ctx, bob.ID, "active"))
	testutil.NoError(t, register(bob.ID, "/restored-owned"))
	testutil.NoError(t, db.TouchDeviceOwned(ctx, "pc", hash, bob.ID))
	testutil.NoError(t, hostFacts(bob.ID, hash, "/restored-facts"))
	testutil.NoError(t, db.SetDeviceEnabledOwned(ctx, "pc", false, bob.ID))
	if err := hostFacts(bob.ID, hash, "/disabled-device"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("host facts with disabled device: %v", err)
	}
	after, err = db.Device(ctx, "pc")
	testutil.Requiref(t, err == nil && after.Workspace == "/restored-facts", "disabled device accepted host facts: %+v, %v", after, err)
}
