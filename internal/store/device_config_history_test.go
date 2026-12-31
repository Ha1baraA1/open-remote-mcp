package store

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestConfigVersionsReadOnlySummaryColumns(t *testing.T) {
	withJobStores(t, func(t *testing.T, db *Store) {
		ctx := t.Context()
		_, _, actor := newStoreConfigDevice(t, db, "pc")
		ring := configTestRing(t, 1)
		testutil.NoError(t, db.VerifyAndUpgradeSecrets(ctx, ring))
		first := newVersion(1)
		first.Content.Terminal.Env = map[string]string{"TOKEN": rand.Text()}
		first.EnvOrigins = map[string]int64{"TOKEN": 0}
		before := mustPublishConfig(t, db, "pc", first, actor)
		second := newVersion(2)
		second.Content.Terminal.Env = map[string]string{"TOKEN": rand.Text()}
		second.EnvOrigins = map[string]int64{"TOKEN": 0}
		after := mustPublishConfig(t, db, "pc", second, actor)

		found, err := db.ConfigVersion(ctx, "pc", after.Version)
		if err != nil || !reflect.DeepEqual(found, after) || found.EnvOrigins["TOKEN"] != after.Version {
			t.Fatalf("version detail did not round trip: env origins=%v, err=%v", found.EnvOrigins, err)
		}
		var rawSummary string
		testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT change_summary_json FROM device_config_versions
			WHERE device_id = $1 AND config_version = $2`, "pc", after.Version).Scan(&rawSummary))
		decoded, err := openConfigJSON(ring, configVersionIdentity("pc", after.Version), "change_summary", []byte(rawSummary))
		testutil.NoError(t, err)
		changes := []config.Change{
			{Field: "workspace", Op: "change"},
			{Field: "terminal.env.TOKEN", Op: "change"},
		}
		var got []config.Change
		if err := json.Unmarshal(decoded, &got); err != nil || !reflect.DeepEqual(got, changes) {
			t.Fatalf("change summary fields or operations differ: %v", err)
		}
		for _, secret := range []string{first.Content.Terminal.Env["TOKEN"], second.Content.Terminal.Env["TOKEN"]} {
			if strings.Contains(string(decoded), secret) || strings.Contains(rawSummary, secret) {
				t.Fatal("configuration summary exposed an environment value")
			}
		}
		mustExec(t, db.db, `UPDATE device_config_versions SET content = 'broken', content_hash = 'broken',
			env_origins_json = 'broken' WHERE device_id = $1 AND config_version = $2`, "pc", before.Version)
		summaries, err := db.ConfigVersions(ctx, "pc")
		if err != nil || !reflect.DeepEqual(summaries, []ConfigVersionSummary{after.ConfigVersionSummary, before.ConfigVersionSummary}) {
			t.Fatalf("summary read touched corrupted detail columns: len=%d, err=%v", len(summaries), err)
		}
		if _, err := db.ConfigVersion(ctx, "pc", before.Version); !errors.Is(err, ErrConfigEncryption) {
			t.Fatalf("corrupted version detail was accepted: %v", err)
		}
		if hash, err := db.ConfigVersionHash(ctx, "pc", after.Version); err != nil || hash != after.Hash {
			t.Fatalf("version hash query: %v", err)
		}
	})
}
