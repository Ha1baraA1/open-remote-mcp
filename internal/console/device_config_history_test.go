package console

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/secretbox"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	tunnelhub "github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
)

func TestRelatedVersionsTraceOnlyNeededOriginsAndReferences(t *testing.T) {
	ctx := t.Context()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	testutil.NoError(t, db.SetConsoleAuthMode("proxy_header"))
	user, err := db.BootstrapAdmin(ctx, store.User{DisplayName: "Owner", ProxyUsername: "owner"})
	testutil.NoError(t, err)
	if _, err := db.CreateDeviceOwned(ctx, "pc", "PC", user.ID); err != nil {
		t.Fatal(err)
	}
	ring, err := secretbox.NewKeyring(make([]byte, 32))
	testutil.NoError(t, err)
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(ctx, ring))
	var latest store.ConfigVersion
	row, err := db.Device(ctx, "pc")
	testutil.NoError(t, err)
	ref := store.DeviceRef{ID: row.ID, Generation: row.Generation}
	for i := int64(1); i <= 12; i++ {
		env := map[string]string{"TOKEN": "secret"}
		if i >= 9 {
			env["REF"] = "${env:HOME}"
		}
		content := config.ManagedConfig{Workspace: "/home/pc", Terminal: config.TerminalConfig{Env: env}}
		origins := map[string]int64{"TOKEN": 0}
		if i == 12 {
			origins["TOKEN"] = 1
		}
		state, err := db.ConfigState(ctx, "pc")
		testutil.NoError(t, err)
		actor := store.Actor{UserID: user.ID, ProxyUsername: user.ProxyUsername, SessionEpoch: user.SessionEpoch, ProxyReauthConfirmed: true}
		latest, err = db.PublishConfigVersion(ctx, ref, state.DesiredVersion, state.StateRevision, store.NewConfigVersion{
			Schema: config.ManagedSchema, Content: content, EnvOrigins: origins, Source: store.ConfigSourcePublished,
		}, actor)
		testutil.NoError(t, err)
	}
	plane, err := tunnelhub.New(tunnelhub.Options{DB: db})
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = plane.Close(context.Background()) })
	s := &Server{db: db, configs: plane.ConfigService(), redactor: config.BuiltinRedactor()}
	target := configTarget{deviceID: "pc", owner: user.ID}
	snap := tunnelhub.ConfigSnapshot{ReportedVersion: 2, Reported: &config.ReportedConfig{Workspace: "/home/pc"}}
	// Version 7 is in the speculative batch, but the reference was introduced
	// in version 9, so tracing must stop before it and ignore its corruption.
	rawDB, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })
	if _, err := rawDB.ExecContext(ctx, `UPDATE device_config_versions SET content = $1 WHERE device_id = $2 AND config_version = $3`, `"broken"`, "pc", 7); err != nil {
		t.Fatal(err)
	}
	if _, err := plane.ConfigService().ConfigVersionOwned(ctx, "pc", user.ID, 7); !errors.Is(err, store.ErrConfigEncryption) {
		t.Fatalf("unrelated history corruption was not installed: %v", err)
	}
	if summaries, err := plane.ConfigService().ConfigHistoryOwned(ctx, "pc", user.ID); err != nil || len(summaries.Versions) != 12 {
		t.Fatalf("version summaries unexpectedly read corrupt content: %d rows, %v", len(summaries.Versions), err)
	}
	versions, err := s.relatedVersions(ctx, target, snap, latest)
	testutil.NoError(t, err)
	origins := envOrigins(latest.Content.Terminal.Env, versions, latest)
	if got := origins["TOKEN"]; got.Version != 1 || got.Uncertain {
		t.Errorf("explicit origin = %+v", got)
	}
	if got := origins["REF"]; got.Version != 9 || got.Uncertain {
		t.Errorf("reference origin = %+v", got)
	}
	if len(versions) != 7 {
		t.Errorf("unexpected traced versions: %+v", versions)
	}
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"overview", s.deviceConfigOverview},
		{"version", s.deviceConfigVersion},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetPathValue("id", "pc")
		r.SetPathValue("version", "12")
		r = r.WithContext(context.WithValue(r.Context(), requestKey{}, requestInfo{userID: user.ID}))
		w := httptest.NewRecorder()
		tc.handler(w, r)
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "secret") || !strings.Contains(w.Body.String(), `"version":9`) {
			t.Errorf("%s did not selectively describe the retained reference: %d %s", tc.name, w.Code, w.Body.String())
		}
	}
	// A gap ends reference tracing even when older retained records exist.
	if _, err := rawDB.ExecContext(ctx, `DELETE FROM device_config_versions WHERE device_id = $1 AND config_version = $2`, "pc", 10); err != nil {
		t.Fatal(err)
	}
	versions, err = s.relatedVersions(ctx, target, snap, latest)
	testutil.NoError(t, err)
	origins = envOrigins(latest.Content.Terminal.Env, versions, latest)
	if got := origins["REF"]; got.Version != 11 || !got.Uncertain {
		t.Errorf("gap must leave reference origin uncertain: %+v", got)
	}
}

func TestEnvOriginsTracksConsecutiveReferences(t *testing.T) {
	version := func(number int64, path string) store.ConfigVersion {
		return store.ConfigVersion{
			ConfigVersionSummary: store.ConfigVersionSummary{Version: number, Source: "published", CreatedAt: time.Unix(number, 0)},
			Content:              config.ManagedConfig{Terminal: config.TerminalConfig{Env: map[string]string{"REF": path}}},
		}
	}
	history := map[int64]store.ConfigVersion{
		5: version(5, "${env:HOME}"), 4: version(4, "${env:HOME}"),
		3: version(3, "${env:PATH}"), 2: version(2, "${env:HOME}"),
	}
	env := history[5].Content.Terminal.Env
	got := envOrigins(env, history, history[5])["REF"]
	testutil.Requiref(t, got.Version == 4 && !got.Uncertain, "consecutive reference origin: %+v", got)
	delete(history, 3)
	got = envOrigins(env, history, history[5])["REF"]
	testutil.Requiref(t, got.Version == 4 && got.Uncertain, "origin crossed a missing version: %+v", got)
}

func TestEnvOriginsUsesStoredMetadataAcrossGaps(t *testing.T) {
	versions := map[int64]store.ConfigVersion{
		7: {ConfigVersionSummary: store.ConfigVersionSummary{Version: 7, CreatedAt: time.Unix(7, 0), Source: "published"}, EnvOrigins: map[string]int64{
			"NEW": 7, "CARRIED": 2, "PRUNED": 4,
		}},
		2: {ConfigVersionSummary: store.ConfigVersionSummary{Version: 2, CreatedAt: time.Unix(2, 0), Source: "adopted"}},
	}
	env := map[string]string{"NEW": "new", "CARRIED": "old", "PRUNED": "old"}
	origins := envOrigins(env, versions, versions[7])
	if got := origins["NEW"]; got.Version != 7 || !got.UpdatedAt.Equal(time.Unix(7, 0)) || got.Uncertain {
		t.Errorf("new literal origin = %+v", got)
	}
	if got := origins["CARRIED"]; got.Version != 2 || !got.UpdatedAt.Equal(time.Unix(2, 0)) || got.Source != "adopted" || got.Uncertain {
		t.Errorf("retained literal origin = %+v", got)
	}
	if got := origins["PRUNED"]; got.Version != 7 || !got.UpdatedAt.Equal(time.Unix(7, 0)) || !got.Uncertain {
		t.Errorf("pruned literal origin must be uncertain = %+v", got)
	}
}
