package hub

import (
	"errors"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestSelectiveConfigHistoryIsOwnerScoped(t *testing.T) {
	cp := testControlPlane(t, "pc")
	ctx := t.Context()
	db := cp.db
	actor := cp.actor
	other, err := db.CreateUser(ctx, store.User{Username: "other", DisplayName: "Other"})
	testutil.NoError(t, err)
	ref := store.DeviceRef{ID: "pc", Generation: testGenerations(t, db)["pc"]}
	for _, folder := range []string{"/home/pc", "/home/next"} {
		before, err := db.ConfigState(ctx, "pc")
		testutil.NoError(t, err)
		_, err = db.PublishConfigVersion(ctx, ref, before.DesiredVersion, before.StateRevision, store.NewConfigVersion{
			Schema: config.ManagedSchema, Content: config.ManagedConfig{Workspace: folder}, Source: store.ConfigSourcePublished,
		}, actor)
		testutil.NoError(t, err)
	}
	versions, err := cp.config.ConfigVersionsByIDOwned(ctx, "pc", actor.UserID, []int64{1, 9, 2, 1})
	testutil.Requiref(t, err == nil && len(versions) == 2 && versions[0].Version == 2 && versions[1].Version == 1, "owned selection: %+v, %v", versions, err)
	for _, ids := range [][]int64{{1}, nil} {
		if _, err := cp.config.ConfigVersionsByIDOwned(ctx, "pc", other.ID, ids); !errors.Is(err, store.ErrInvalid) {
			t.Fatalf("another user read versions %v: %v", ids, err)
		}
	}
}
