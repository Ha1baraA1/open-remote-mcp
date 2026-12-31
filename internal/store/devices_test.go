package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func resourceTestOwner(t *testing.T, db *Store) string {
	t.Helper()
	ctx := context.Background()
	for _, name := range []string{"subject", "resource-test"} {
		if user, err := db.UserByUsername(ctx, name); err == nil {
			return user.ID
		} else if !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	user, err := db.CreateUser(ctx, User{Username: "resource-test", DisplayName: "Resource test"})
	testutil.NoError(t, err)
	return user.ID
}

func createResourceDevice(t *testing.T, db *Store, ctx context.Context, id, description string) (string, error) {
	t.Helper()
	return db.CreateDeviceOwned(ctx, id, description, resourceTestOwner(t, db))
}

func deviceTokenHash(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func storeRegisterFacts(id, workspace, shell string, roots []string, agent *agentrelease.Agent) proto.Register {
	report := storeRegister(id)
	report.Facts.ResolvedPaths = proto.ResolvedPaths{Workspace: workspace, Shell: shell, AllowedRoots: roots}
	if agent != nil {
		report.Agent = *agent
	}
	return report
}

func storeUpdateOffer() *agentrelease.Offer {
	return &agentrelease.Offer{
		Version: "v1.1.0", TunnelProto: proto.Version, OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant,
		Size: 1024, SHA256: strings.Repeat("a", 64),
		URL: "https://registry.example.test/agent/v1.1.0/" + agentrelease.AssetRelPath("linux", "amd64", agentrelease.DefaultVariant),
	}
}

func TestDeviceRegistrationLifecycle(t *testing.T) {
	ctx := context.Background()
	db := postgresTestStore(t)
	token, err := createResourceDevice(t, db, ctx, "pc", "Primary development host")
	if err != nil || len(token) != 43 {
		t.Fatalf("create: token length=%d, error=%v", len(token), err)
	}
	registered, err := db.Device(ctx, "pc")
	if err != nil || !registered.Enabled || registered.TokenHash != deviceTokenHash(token) || registered.LastSeenAt != nil {
		t.Fatalf("registered device: %+v (%v)", registered, err)
	}
	encoded, err := json.Marshal(registered)
	if err != nil || strings.Contains(string(encoded), registered.TokenHash) || strings.Contains(string(encoded), token) {
		t.Fatalf("device JSON exposed a credential: %s (%v)", encoded, err)
	}
	testutil.Requiref(t, !strings.Contains(string(encoded), `"allowed_roots"`), "default roots were not omitted: %s", encoded)
	if duplicate, err := createResourceDevice(t, db, ctx, "pc", "replacement"); duplicate != "" || !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate creation returned a credential: %q (%v)", duplicate, err)
	}
	testutil.NoError(t, db.RecordReport(ctx, registered.OwnerUserID, registered.TokenHash, storeRegisterFacts("pc", "/home/user/dev", "/bin/zsh", []string{"/home/user/dev", "/srv/shared"}, nil)))
	desc := "Updated purpose"
	_, err = db.UpdateDeviceForActor(ctx, DeviceRef{ID: "pc", Generation: registered.Generation}, &desc, nil, storePublishActor(t, db, registered.OwnerUserID))
	testutil.NoError(t, err)
	updated, err := db.Device(ctx, "pc")
	if err != nil || updated.Description != "Updated purpose" || updated.Workspace != "/home/user/dev" || updated.Shell != "/bin/zsh" || updated.LastSeenAt == nil || updated.UpdatedAt.Before(updated.CreatedAt) {
		t.Fatalf("updated device: %+v (%v)", updated, err)
	}
	if want := []string{"/home/user/dev", "/srv/shared"}; !reflect.DeepEqual(updated.AllowedRoots, want) {
		t.Fatalf("device roots = %q, want %q", updated.AllowedRoots, want)
	}
	next, err := db.RotateDeviceToken(ctx, "pc")
	if err != nil || next == token || len(next) != 43 {
		t.Fatalf("rotate: token length=%d (%v)", len(next), err)
	}
	for _, err := range []error{
		db.TouchDeviceOwned(ctx, "pc", registered.TokenHash, registered.OwnerUserID),
		db.RecordReport(ctx, registered.OwnerUserID, registered.TokenHash, storeRegisterFacts("pc", "/stale", "/bin/sh", []string{"/stale"}, nil)),
	} {
		testutil.Requiref(t, errors.Is(err, ErrInvalid), "old credential mutated device facts: %v", err)
	}
	newHash := deviceTokenHash(next)
	testutil.NoError(t, db.TouchDeviceOwned(ctx, "pc", newHash, registered.OwnerUserID))
	testutil.NoError(t, db.SetDeviceEnabled(ctx, "pc", false))
	if err := db.TouchDeviceOwned(ctx, "pc", newHash, registered.OwnerUserID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled device accepted heartbeat: %v", err)
	}
	if err := db.RecordReport(ctx, registered.OwnerUserID, newHash, storeRegisterFacts("pc", "/disabled", "/bin/sh", []string{"/disabled"}, nil)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled device registered: %v", err)
	}
	unchanged, err := db.Device(ctx, "pc")
	if err != nil || !reflect.DeepEqual(unchanged.AllowedRoots, updated.AllowedRoots) || unchanged.Workspace != updated.Workspace {
		t.Fatalf("stale credential or disabled device changed facts: %+v (%v)", unchanged, err)
	}
	testutil.NoError(t, db.SetDeviceEnabled(ctx, "pc", true))
	testutil.NoError(t, db.RecordReport(ctx, registered.OwnerUserID, newHash, storeRegisterFacts("pc", "/restored", "/bin/bash", nil, nil)))
	cleared, err := db.Device(ctx, "pc")
	testutil.Requiref(t, err == nil && len(cleared.AllowedRoots) == 0, "registration without roots did not clear the old roots: %+v (%v)", cleared, err)
	encoded, err = json.Marshal(cleared)
	testutil.Requiref(t, err == nil && !strings.Contains(string(encoded), `"allowed_roots"`), "empty roots were not omitted: %s (%v)", encoded, err)
	var stored string
	if err := db.db.QueryRowContext(ctx, `SELECT allowed_roots_json FROM devices WHERE id = $1`, "pc").Scan(&stored); err != nil || stored != "[]" {
		t.Fatalf("empty roots stored as %q (%v), want []", stored, err)
	}
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"run_command": "ask"}))
	testutil.NoError(t, db.SetToolPolicies(ctx, "*", map[string]string{"write_file": "deny"}))
	testutil.NoError(t, db.DeleteDeviceOwned(ctx, "pc", registered.OwnerUserID))
	if _, err := db.Device(ctx, "pc"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("deleted device still exists: %v", err)
	}
	policies, err := db.ToolPolicies(ctx)
	if err != nil || len(policies) != 1 || policies[0].DeviceID != "*" {
		t.Fatalf("device deletion did not remove only its policies: %+v (%v)", policies, err)
	}
	devices, err := db.Devices(ctx)
	testutil.Requiref(t, err == nil && len(devices) == 0, "deleted device listed: %+v (%v)", devices, err)
}

func TestDeviceRegistrationUpdatesFactsAndAgentAtomically(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := context.Background()
		token, err := createResourceDevice(t, db, ctx, "pc", "")
		testutil.NoError(t, err)
		hash := deviceTokenHash(token)
		owner := resourceTestOwner(t, db)
		firstAgent := &agentrelease.Agent{Version: "v1.0.0", OS: "android", Arch: "arm64", Variant: agentrelease.DefaultVariant, CanUpdate: true}
		first := storeRegisterFacts("pc", "/first", "/bin/sh", []string{"/first/data"}, firstAgent)
		first.Facts.DisabledTools, first.Facts.AskTools = []string{"write_file"}, []string{"run_command"}
		first.IsolatedPaths = []string{"/logs"}
		testutil.NoError(t, db.RecordReport(ctx, owner, hash, first))
		before, err := db.Device(ctx, "pc")
		if err != nil || before.Workspace != "/first" || before.Shell != "/bin/sh" || before.LastSeenAt == nil ||
			!reflect.DeepEqual(before.AllowedRoots, []string{"/first/data"}) || !reflect.DeepEqual(before.Agent, firstAgent) ||
			!reflect.DeepEqual(before.HostEnv, &first.HostEnv) || !reflect.DeepEqual(before.DisabledTools, first.Facts.DisabledTools) ||
			!reflect.DeepEqual(before.AskTools, first.Facts.AskTools) {
			t.Fatalf("initial registration: %+v (%v)", before, err)
		}
		encoded, err := json.Marshal(before)
		if err != nil || strings.Contains(string(encoded), first.HostEnv.OSUser) || strings.Contains(string(encoded), first.HostEnv.InstanceID) {
			t.Fatalf("public device JSON exposed private host data: %v", err)
		}
		beforeState := mustReadConfigState(t, db, "pc")

		nextAgent := &agentrelease.Agent{Version: "v1.1.0", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant, CanUpdate: true}
		for _, tc := range []struct {
			name, hash, workspace string
			roots                 []string
			agent                 *agentrelease.Agent
		}{
			{"invalid agent", hash, "/next", []string{"/next/data"}, &agentrelease.Agent{}},
			{"invalid root", hash, "/next", []string{"relative"}, nextAgent},
			{"invalid workspace", hash, "relative", nil, nextAgent},
			{"incorrect credential", deviceTokenHash("wrong"), "/next", nil, nextAgent},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := db.RecordReport(ctx, owner, tc.hash, storeRegisterFacts("pc", tc.workspace, "/bin/bash", tc.roots, tc.agent)); !errors.Is(err, ErrInvalid) {
					t.Fatalf("invalid registration accepted: %v", err)
				}
				after, err := db.Device(ctx, "pc")
				testutil.Requiref(t, err == nil && reflect.DeepEqual(after, before), "failed registration changed device: %+v (%v), before %+v", after, err, before)
				if got := mustReadConfigState(t, db, "pc"); !reflect.DeepEqual(got, beforeState) {
					t.Fatalf("failed registration changed configuration facts: %+v", got)
				}
			})
		}

		testutil.NoError(t, db.SetDeviceEnabled(ctx, "pc", false))
		disabled, err := db.Device(ctx, "pc")
		testutil.NoError(t, err)
		if err := db.RecordReport(ctx, owner, hash, storeRegisterFacts("pc", "/disabled", "/bin/bash", nil, nextAgent)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("disabled device registered: %v", err)
		}
		if after, err := db.Device(ctx, "pc"); err != nil || !reflect.DeepEqual(after, disabled) {
			t.Fatalf("disabled registration changed device: %+v (%v), before %+v", after, err, disabled)
		}
		testutil.NoError(t, db.SetDeviceEnabled(ctx, "pc", true))
		testutil.NoError(t, db.RecordReport(ctx, owner, hash, storeRegisterFacts("pc", "/next", "/bin/bash", []string{"/next/data"}, nextAgent)))
		updated, err := db.Device(ctx, "pc")
		if err != nil || updated.Workspace != "/next" || updated.Shell != "/bin/bash" ||
			!reflect.DeepEqual(updated.AllowedRoots, []string{"/next/data"}) || !reflect.DeepEqual(updated.Agent, nextAgent) ||
			len(updated.DisabledTools) != 0 || len(updated.AskTools) != 0 {
			t.Fatalf("registration did not replace facts and agent: %+v (%v)", updated, err)
		}
		if got := mustReadConfigState(t, db, "pc"); len(got.IsolatedPaths) != 0 || got.StateRevision != beforeState.StateRevision+1 {
			t.Fatalf("new registration did not replace isolated paths: %+v", got)
		}
	})
}

func TestDeviceDataPersistsWithoutConfigurationImport(t *testing.T) {
	ctx := context.Background()
	dsn := postgresTestDSN(t)
	db, err := Open(ctx, dsn)
	testutil.NoError(t, err)
	if devices, err := db.Devices(ctx); err != nil || len(devices) != 0 {
		t.Fatalf("fresh deployment has unexpected devices: %+v (%v)", devices, err)
	}
	token, err := createResourceDevice(t, db, ctx, "nas", "Storage server")
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	owner := resourceTestOwner(t, db)
	report := storeRegisterFacts("nas", "/srv/workspace", "/bin/bash", []string{"/srv/workspace/项目", "/srv/shared"}, nil)
	report.Facts.DisabledTools, report.Facts.AskTools = []string{"write_file"}, []string{"run_command"}
	offer := storeUpdateOffer()
	if err := db.RecordReport(ctx, owner, deviceTokenHash(token), report); err != nil {
		db.Close()
		t.Fatal(err)
	}
	generations := map[string]string{"nas": testDeviceRef(t, db, "nas").Generation}
	if err := db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"nas": offer}, generations, storePublishActor(t, db, owner)); err != nil {
		db.Close()
		t.Fatal(err)
	}
	testutil.NoError(t, db.Close())
	db, err = Open(ctx, dsn)
	testutil.NoError(t, err)
	defer db.Close()
	devices, err := db.Devices(ctx)
	if err != nil || len(devices) != 1 || devices[0].ID != "nas" || devices[0].Workspace != "/srv/workspace" || devices[0].LastSeenAt == nil {
		t.Fatalf("device state did not survive reopen: %+v (%v)", devices, err)
	}
	if want := []string{"/srv/workspace/项目", "/srv/shared"}; !reflect.DeepEqual(devices[0].AllowedRoots, want) {
		t.Fatalf("roots did not survive reopen: got %q, want %q", devices[0].AllowedRoots, want)
	}
	if !reflect.DeepEqual(devices[0].Agent, &report.Agent) || !reflect.DeepEqual(devices[0].AgentUpdate, offer) {
		t.Fatalf("Agent update state did not survive reopen: agent=%+v offer=%+v", devices[0].Agent, devices[0].AgentUpdate)
	}
	if !reflect.DeepEqual(devices[0].HostEnv, &report.HostEnv) || !reflect.DeepEqual(devices[0].DisabledTools, report.Facts.DisabledTools) ||
		!reflect.DeepEqual(devices[0].AskTools, report.Facts.AskTools) {
		t.Fatal("Agent host environment or tool preferences did not survive reopen")
	}
}

func TestDeviceAgentMetadataAndAuthorization(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := context.Background()
		token, err := createResourceDevice(t, db, ctx, "pc", "Existing device")
		testutil.NoError(t, err)
		hash := deviceTokenHash(token)
		owner := resourceTestOwner(t, db)
		registered, err := db.Device(ctx, "pc")
		if err != nil || registered.Agent != nil || registered.AgentUpdate != nil || registered.LastSeenAt != nil {
			t.Fatalf("never-connected device state: %+v (%v)", registered, err)
		}
		actor := storePublishActor(t, db, owner)
		generations := map[string]string{"pc": registered.Generation}
		report, offer := storeRegister("pc"), storeUpdateOffer()
		testutil.NoError(t, db.RecordReport(ctx, owner, hash, report))
		testutil.NoError(t, db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"pc": offer}, generations, actor))
		updated, err := db.Device(ctx, "pc")
		if err != nil || !reflect.DeepEqual(updated.Agent, &report.Agent) || !reflect.DeepEqual(updated.AgentUpdate, offer) {
			t.Fatalf("Agent update state: agent=%+v offer=%+v (%v)", updated.Agent, updated.AgentUpdate, err)
		}
		newToken, err := db.RotateDeviceToken(ctx, "pc")
		testutil.NoError(t, err)
		report.Agent.Version = "v1.1.0"
		if err := db.RecordReport(ctx, owner, hash, report); !errors.Is(err, ErrInvalid) {
			t.Fatalf("stale credential changed Agent version: %v", err)
		}
		testutil.NoError(t, db.RecordReport(ctx, owner, deviceTokenHash(newToken), report))
		reconnected, err := db.Device(ctx, "pc")
		if err != nil || !reflect.DeepEqual(reconnected.Agent, &report.Agent) || !reflect.DeepEqual(reconnected.AgentUpdate, offer) {
			t.Fatalf("Agent registration erased the target or reported a stale version: agent=%+v offer=%+v (%v)", reconnected.Agent, reconnected.AgentUpdate, err)
		}
		testutil.NoError(t, db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"pc": nil}, generations, actor))
		cleared, err := db.Device(ctx, "pc")
		if err != nil || cleared.AgentUpdate != nil {
			t.Fatalf("clear update target: %+v (%v)", cleared.AgentUpdate, err)
		}
	})
}

func TestDeviceVisibilityDefaultsAndPersistence(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := context.Background()
		if _, err := createResourceDevice(t, db, ctx, "agent", "Existing device"); err != nil {
			t.Fatal(err)
		}
		owner := resourceTestOwner(t, db)
		row, err := db.Device(ctx, "agent")
		testutil.Requiref(t, err == nil && !row.MCPHidden && row.Description == "Existing device", "device is not visible by default: %+v (%v)", row, err)
		testutil.NoError(t, db.SetDeviceMCPVisibilityOwned(ctx, "agent", false, owner))
		row, err = db.Device(ctx, "agent")
		testutil.Requiref(t, err == nil && row.MCPHidden, "updated device visibility: %+v (%v)", row, err)
		if _, err := createResourceDevice(t, db, ctx, "new", "New device"); err != nil {
			t.Fatal(err)
		}
		created, err := db.Device(ctx, "new")
		testutil.Requiref(t, err == nil && !created.MCPHidden, "new device is not visible by default: %+v (%v)", created, err)
		if err := db.SetDeviceMCPVisibilityOwned(ctx, "missing", true, owner); !errors.Is(err, ErrInvalid) {
			t.Fatalf("missing device update: %v", err)
		}
	})
}

func TestSetAgentTargetsIsAtomic(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := context.Background()
		report, offer := storeRegister("pc"), storeUpdateOffer()
		hashes := make(map[string]string)
		generations := make(map[string]string)
		owner := resourceTestOwner(t, db)
		actor := storePublishActor(t, db, owner)
		for _, id := range []string{"pc", "workstation"} {
			token, err := createResourceDevice(t, db, ctx, id, "")
			testutil.NoError(t, err)
			hashes[id] = deviceTokenHash(token)
			generations[id] = testDeviceRef(t, db, id).Generation
		}
		testutil.NoError(t, db.RecordReport(ctx, owner, hashes["pc"], report))
		testutil.NoError(t, db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"pc": offer}, generations, actor))
		assertTarget := func(id string, want *agentrelease.Offer) {
			t.Helper()
			d, err := db.Device(ctx, id)
			if err != nil || !reflect.DeepEqual(d.AgentUpdate, want) {
				t.Fatalf("%s target = %+v (%v), want %+v", id, d.AgentUpdate, err, want)
			}
		}
		if err := db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"pc": nil, "z-missing": offer}, generations, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("missing device: %v", err)
		}
		assertTarget("pc", offer)

		targets := map[string]*agentrelease.Offer{"pc": nil, "workstation": offer}
		if err := db.SetTargetsForActor(ctx, targets, generations, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("device without agent report: %v", err)
		}
		assertTarget("pc", offer)
		workstation := storeRegister("workstation")
		for _, vary := range []func(*agentrelease.Agent){
			func(a *agentrelease.Agent) { a.OS = "android" },
			func(a *agentrelease.Agent) { a.Arch = "arm64" },
			func(a *agentrelease.Agent) { a.Variant = "lite" },
			func(a *agentrelease.Agent) { a.CanUpdate = false },
		} {
			workstation.Agent = report.Agent
			vary(&workstation.Agent)
			testutil.NoError(t, db.RecordReport(ctx, owner, hashes["workstation"], workstation))
			if err := db.SetTargetsForActor(ctx, targets, generations, actor); !errors.Is(err, ErrInvalid) {
				t.Fatalf("incompatible report %+v: %v", workstation.Agent, err)
			}
			assertTarget("pc", offer)
			assertTarget("workstation", nil)
		}
		workstation.Agent = report.Agent
		testutil.NoError(t, db.RecordReport(ctx, owner, hashes["workstation"], workstation))
		testutil.NoError(t, db.SetTargetsForActor(ctx, targets, generations, actor))
		assertTarget("pc", nil)
		assertTarget("workstation", offer)
	})
}

func TestDeviceWritesCheckGenerationInTransaction(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner, _, actor := newStoreConfigDevice(t, db, "pc")
		old := testDeviceRef(t, db, "pc")
		testutil.NoError(t, db.DeleteDeviceForActor(ctx, old, actor))
		if _, err := db.CreateDeviceOwned(ctx, old.ID, "Replacement", owner); err != nil {
			t.Fatal(err)
		}
		if _, err := db.PublishConfigVersion(ctx, old, 0, 0, newVersion(1), actor); !errors.Is(err, ErrDeviceChanged) {
			t.Fatalf("identical version and state revision bypassed generation check: %v", err)
		}
		if _, err := db.RotateDeviceTokenForActor(ctx, old, actor); !errors.Is(err, ErrDeviceChanged) {
			t.Fatalf("stale token rotation: %v", err)
		}
		if err := db.DeleteDeviceForActor(ctx, old, actor); !errors.Is(err, ErrDeviceChanged) {
			t.Fatalf("stale deletion: %v", err)
		}
		if _, err := db.PublishConfigVersion(ctx, testDeviceRef(t, db, "pc"), 0, 0, newVersion(1), actor); err != nil {
			t.Fatalf("fresh publication: %v", err)
		}
	})
}

func TestDeviceActorWritesRecheckSession(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		owner := resourceTestOwner(t, db)
		actor := storePublishActor(t, db, owner)
		token, err := db.CreateDeviceForActor(ctx, "pc", "before", actor)
		testutil.NoError(t, err)
		ref := testDeviceRef(t, db, "pc")
		generations := map[string]string{"pc": ref.Generation}
		mustExec(t, db.db, `UPDATE console_sessions SET reauthenticated_at = $1 WHERE session_hash = $2`,
			time.Now().Add(-11*time.Minute).UnixNano(), actor.SessionHash)
		type deviceWrite struct {
			name string
			run  func() error
		}
		l1 := []deviceWrite{
			{"rotate", func() error { _, err := db.RotateDeviceTokenForActor(ctx, ref, actor); return err }},
			{"delete", func() error { return db.DeleteDeviceForActor(ctx, ref, actor) }},
			{"update target", func() error {
				return db.SetTargetsForActor(ctx, map[string]*agentrelease.Offer{"pc": nil}, generations, actor)
			}},
		}
		for _, check := range l1 {
			if err := check.run(); !errors.Is(err, ErrReauthRequired) {
				t.Fatalf("%s with stale reauthentication: %v", check.name, err)
			}
		}
		testutil.NoError(t, db.RevokeConsoleSession(ctx, actor.SessionHash))
		for _, check := range append(l1,
			deviceWrite{"disable", func() error {
				_, err := db.SetDeviceEnabledForActor(ctx, ref, false, actor)
				return err
			}},
			deviceWrite{"patch", func() error {
				_, err := db.UpdateDeviceForActor(ctx, ref, new("after"), new(false), actor)
				return err
			}},
			deviceWrite{"create", func() error {
				_, err := db.CreateDeviceForActor(ctx, "extra", "", actor)
				return err
			}},
		) {
			if err := check.run(); !errors.Is(err, ErrForbidden) {
				t.Fatalf("%s with revoked session: %v", check.name, err)
			}
		}
		row, err := db.Device(ctx, "pc")
		if err != nil || row.TokenHash != deviceTokenHash(token) || row.Description != "before" || !row.Enabled || row.MCPHidden {
			t.Fatalf("rejected mutations changed the device: %+v (%v)", row, err)
		}
		if _, err := db.Device(ctx, "extra"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("rejected create changed the inventory: %v", err)
		}
	})
}

func TestDeviceAllowedRootsValidation(t *testing.T) {
	ctx := context.Background()
	db := postgresTestStore(t)
	token, err := createResourceDevice(t, db, ctx, "pc", "test")
	testutil.NoError(t, err)
	hash := deviceTokenHash(token)
	owner := resourceTestOwner(t, db)
	roots := make([]string, device.MaxAllowedRoots)
	for i := range roots {
		roots[i] = "/valid"
	}
	if err := db.RecordReport(ctx, owner, hash, storeRegisterFacts("pc", "/workspace", "/bin/sh", roots, nil)); err != nil {
		t.Fatalf("maximum roots rejected: %v", err)
	}
	for _, invalid := range [][]string{
		append(append([]string(nil), roots...), "/too-many"),
		{"relative"}, {""}, {"/null\x00"}, {"/new\nline"}, {"/return\r"},
		{string([]byte{'/', 0xff})}, {"/" + strings.Repeat("a", 4096)},
	} {
		if err := db.RecordReport(ctx, owner, hash, storeRegisterFacts("pc", "/changed", "/bin/sh", invalid, nil)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid roots %q: %v", invalid, err)
		}
	}
	d, err := db.Device(ctx, "pc")
	if err != nil || d.Workspace != "/workspace" || !reflect.DeepEqual(d.AllowedRoots, roots) {
		t.Fatalf("invalid roots changed device facts: %+v (%v)", d, err)
	}
}

func TestDeviceValidationAndConcurrentCreation(t *testing.T) {
	ctx := context.Background()
	db := postgresTestStore(t)
	for _, id := range []string{"", "Pc", "1pc", "pc_name", "pc.name", "-pc", strings.Repeat("p", 33), "设备"} {
		if _, err := createResourceDevice(t, db, ctx, id, "description"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted invalid ID %q: %v", id, err)
		}
	}
	for _, description := range []string{"secret\x00name", "line1\nline2", strings.Repeat("p", 257), string([]byte{0xff})} {
		if _, err := NormalizeDeviceDescription(description); !errors.Is(err, ErrDeviceDescriptionInvalid) {
			t.Fatalf("accepted invalid description: %v", err)
		}
	}
	normalized, err := NormalizeDeviceDescription("  " + strings.Repeat("p", 256) + "\r\n")
	if err != nil || normalized != strings.Repeat("p", 256) {
		t.Fatalf("normalized description boundary = %q, %v", normalized, err)
	}
	owner := resourceTestOwner(t, db)
	requireOneWinner(t, 8, ErrInvalid, func(int) error {
		_, err := db.CreateDeviceOwned(ctx, "pc", "One registration", owner)
		return err
	})
}
