package store

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func contextTestActor(t *testing.T, s *Store, user User) Actor {
	t.Helper()
	actor := Actor{UserID: user.ID, SessionHash: fmt.Sprintf("context-%s-%d", user.ID, time.Now().UnixNano()), SessionEpoch: user.SessionEpoch}
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(t.Context(), actor.SessionHash, user.ID, "password", user.SessionEpoch, time.Hour))
	return actor
}

func TestContextTextNormalizationAndBounds(t *testing.T) {
	normalized, err := NormalizeUserInstructions("  indented\r\n  body  \r\n\r\n")
	if err != nil || normalized != "  indented\n  body" {
		t.Fatalf("user instructions normalization = %q, %v", normalized, err)
	}
	if normalized, err := NormalizeUserInstructions(" \r\n\t\r"); err != nil || normalized != "" {
		t.Fatalf("blank user instructions = %q, %v", normalized, err)
	}
	for _, invalid := range []string{"a\x00b", string([]byte{0xff}), strings.Repeat("中", 2730) + "abc"} {
		if _, err := NormalizeUserInstructions(invalid); !errors.Is(err, ErrContextInvalid) {
			t.Fatalf("accepted invalid user instructions: %v", err)
		}
	}
	if got, err := NormalizeUserInstructions(strings.Repeat("中", 2730) + "ab"); err != nil || len(got) != MaxUserInstructionsBytes {
		t.Fatalf("user instructions boundary length = %d, %v", len(got), err)
	}
	if got, err := NormalizeDeviceContext(strings.Repeat("中", 10922) + "ab"); err != nil || len(got) != MaxDeviceContextBytes {
		t.Fatalf("device context boundary length = %d, %v", len(got), err)
	}
	if _, err := NormalizeDeviceContext(strings.Repeat("中", 10922) + "abc"); !errors.Is(err, ErrContextInvalid) {
		t.Fatalf("accepted oversized device context: %v", err)
	}
	if normalized, err := NormalizeDeviceDescription("\u0085\u2028 useful \r\n\u2029"); err != nil || normalized != "useful" {
		t.Fatalf("description normalization = %q, %v", normalized, err)
	}
	if got, err := NormalizeDeviceDescription("\ufeffx\ufeff"); err != nil || got != "\ufeffx\ufeff" {
		t.Fatalf("description with BOM = %q, %v", got, err)
	}
	if got, err := NormalizeDeviceDescription(strings.Repeat("p", MaxDeviceDescriptionBytes) + "\r\n"); err != nil || len(got) != MaxDeviceDescriptionBytes {
		t.Fatalf("description boundary length = %d, %v", len(got), err)
	}
	for _, invalid := range []string{"a\x00b", "line1\nline2", "line1\r\nline2", "tab\there", "a\u0085b", "a\u2028b", "a\u2029b", string([]byte{0xff}), strings.Repeat("中", 85) + "ab"} {
		if _, err := NormalizeDeviceDescription(invalid); !errors.Is(err, ErrDeviceDescriptionInvalid) {
			t.Fatalf("accepted invalid description %q: %v", invalid, err)
		}
	}
	if got, err := NormalizeDeviceDescription(strings.Repeat("中", 85) + "a"); err != nil || len(got) != MaxDeviceDescriptionBytes {
		t.Fatalf("multibyte description boundary length = %d, %v", len(got), err)
	}
	if normalized, err := NormalizeDeviceReviewRules("  Escalate prod writes.\r\n\tAlways check scope.  \r\n"); err != nil || normalized != "Escalate prod writes.\n\tAlways check scope." {
		t.Fatalf("device review rules normalization = %q, %v", normalized, err)
	}
	if normalized, err := NormalizeDeviceReviewRules(" \r\n\t "); err != nil || normalized != "" {
		t.Fatalf("blank device review rules = %q, %v", normalized, err)
	}
	if got, err := NormalizeDeviceReviewRules(strings.Repeat("审", MaxDeviceReviewRuleRunes)); err != nil || len([]rune(got)) != MaxDeviceReviewRuleRunes {
		t.Fatalf("device review rules boundary runes = %d, %v", len([]rune(got)), err)
	}
	for _, invalid := range []string{"a\x00b", "bad\x1bctrl", string([]byte{0xff}), strings.Repeat("审", MaxDeviceReviewRuleRunes+1)} {
		if _, err := NormalizeDeviceReviewRules(invalid); !errors.Is(err, ErrDeviceReviewRulesInvalid) {
			t.Fatalf("accepted invalid device review rules %q: %v", invalid, err)
		}
	}
}

func TestContextSnapshotsAuthorizationAndCleanup(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	actor := contextTestActor(t, s, admin)
	bob, err := s.CreateUser(ctx, User{Username: "bob", DisplayName: "Bob"})
	testutil.NoError(t, err)

	entry, err := s.SetUserInstructionsForActor(ctx, "Global instructions", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, entry.Text == "Global instructions" && entry.UpdatedAt != nil, "stored user context = %+v", entry)
	testutil.Requiref(t, s.UserContext(admin.ID).Text == "Global instructions" && s.UserContext(bob.ID).Text == "", "user context isolation failed")
	entry, err = s.SetUserInstructionsForActor(ctx, "", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, entry.Text == "" && entry.UpdatedAt == nil && s.UserContext(admin.ID).Text == "", "cleared user context remained visible")
	var count int
	testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_contexts`).Scan(&count))
	testutil.Requiref(t, count == 0, "empty user context row remained in the database")

	_, err = s.CreateDeviceOwned(ctx, "pc", "Primary", admin.ID)
	testutil.NoError(t, err)
	row, err := s.DeviceOwned(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	entry, err = s.SetDeviceContextForActor(ctx, DeviceRef{ID: "pc", Generation: row.Generation}, "PC context", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, entry.Text == "PC context" && entry.UpdatedAt != nil, "stored device context = %+v", entry)
	testutil.Requiref(t, s.HasDeviceContext(admin.ID, "pc") && !s.HasDeviceContext(bob.ID, "pc") && s.DeviceContext(bob.ID, "pc").Text == "", "device context ownership failed")
	if _, err := s.SetDeviceContextForActor(ctx, DeviceRef{ID: "pc", Generation: "stale"}, "Nope", actor); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("stale generation accepted: %v", err)
	}
	settings, err := s.DeviceContextSettings(ctx, "pc", admin.ID)
	testutil.Requiref(t, err == nil && settings.Text == "PC context", "settings = %+v, %v", settings, err)
	if _, err := s.DeviceContextSettings(ctx, "pc", bob.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cross-user device context settings = %v", err)
	}
	if _, err := s.DeviceContextSettings(ctx, "missing", admin.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing device context settings = %v", err)
	}

	testutil.NoError(t, s.DeleteDeviceOwned(ctx, "pc", admin.ID))
	testutil.Requiref(t, !s.HasDeviceContext(admin.ID, "pc"), "deleted device context remained in memory")
	testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_contexts WHERE device_id = 'pc'`).Scan(&count))
	testutil.Requiref(t, count == 0, "deleted device context row remained in the database")
	_, err = s.CreateDeviceOwned(ctx, "pc", "Replacement", admin.ID)
	testutil.NoError(t, err)
	testutil.Requiref(t, !s.HasDeviceContext(admin.ID, "pc"), "recreated device inherited old context")
}

func TestContextPersistenceAcrossRestart(t *testing.T) {
	dsn := postgresTestDSN(t)
	ctx := t.Context()
	s := openTestStore(t, dsn)
	admin := bootstrapTestAdmin(t, s)
	_, err := s.CreateDeviceOwned(ctx, "pc", "Test device", admin.ID)
	testutil.NoError(t, err)
	actor := contextTestActor(t, s, admin)
	if _, err := s.SetUserInstructionsForActor(ctx, "Global persisted", actor); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetDeviceContextForActor(ctx, testDeviceRef(t, s, "pc"), "PC persisted", actor); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, s.Close())

	reopened := openTestStore(t, dsn)
	testutil.Requiref(t, reopened.UserContext(admin.ID).Text == "Global persisted", "user context did not survive restart")
	testutil.Requiref(t, reopened.DeviceContext(admin.ID, "pc").Text == "PC persisted", "device context did not survive restart")
}

func TestDeviceReviewRulesCASFencingAndCleanup(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	actor := contextTestActor(t, s, admin)
	_, err := s.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, admin.SessionEpoch)
	testutil.NoError(t, err)
	bob, err := s.CreateUser(ctx, User{Username: "bob", DisplayName: "Bob"})
	testutil.NoError(t, err)

	_, err = s.CreateDeviceOwned(ctx, "pc", "Prod host", admin.ID)
	testutil.NoError(t, err)
	row, err := s.DeviceOwned(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	ref := DeviceRef{ID: "pc", Generation: row.Generation}

	// Create an active approval upstream so we can verify revision fencing on rule changes.
	list, err := s.ApprovalUpstreams(ctx, admin.ID)
	testutil.NoError(t, err)
	_, err = s.SetApprovalUpstreamsForActor(ctx, ApprovalUpstreamUpdate{
		ExpectedRevision: list.Revision,
		Save: &ApprovalUpstreamChange{
			Name: "Primary", Protocol: "openai_responses", BaseURL: "https://review.example.test",
			Model: "gpt-test", TimeoutSeconds: 3, Active: true,
		},
	}, actor)
	testutil.NoError(t, err)
	upstreamBefore, err := s.ApprovalUpstream(ctx, admin.ID)
	testutil.NoError(t, err)
	testutil.Require(t, upstreamBefore != nil && upstreamBefore.Revision != "", "expected active approval upstream")

	initial, err := s.DeviceReviewRulesSettings(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	testutil.Requiref(t, initial.Instructions == "" && initial.Revision == emptyDeviceReviewRevision(row.Generation) && initial.UpdatedAt == nil, "initial = %+v", initial)

	// Stale revision or stale generation fails closed.
	if _, err := s.SetDeviceReviewRulesForActor(ctx, ref, "wrong-rev", "Escalate all writes", actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong revision = %v, want ErrConflict", err)
	}
	if _, err := s.SetDeviceReviewRulesForActor(ctx, DeviceRef{ID: "pc", Generation: "stale"}, initial.Revision, "Escalate all writes", actor); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("stale generation = %v, want ErrDeviceChanged", err)
	}

	// No-op empty write must not rotate active approval_upstream.revision.
	noop, err := s.SetDeviceReviewRulesForActor(ctx, ref, initial.Revision, "", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, noop.Revision == initial.Revision, "no-op changed revision: %+v", noop)
	upstreamAfterNoop, err := s.ApprovalUpstream(ctx, admin.ID)
	testutil.NoError(t, err)
	testutil.Requiref(t, upstreamAfterNoop.Revision == upstreamBefore.Revision, "no-op rotated upstream revision")

	// Saving non-empty rules updates snapshot and rotates active upstream revision atomically.
	saved, err := s.SetDeviceReviewRulesForActor(ctx, ref, initial.Revision, "Escalate restarts", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, saved.Instructions == "Escalate restarts" && saved.Revision != "" && saved.Revision != initial.Revision && saved.UpdatedAt != nil, "saved = %+v", saved)
	testutil.Requiref(t, s.HasDeviceReviewRules(admin.ID, "pc") && s.DeviceReviewRules(admin.ID, "pc") == "Escalate restarts" && s.DeviceReviewRules(bob.ID, "pc") == "", "snapshot isolation failed")
	upstreamAfterSave, err := s.ApprovalUpstream(ctx, admin.ID)
	testutil.NoError(t, err)
	testutil.Requiref(t, upstreamAfterSave.Revision != upstreamBefore.Revision, "rule update did not fence in-flight reviews via upstream revision")

	// Clearing rules rotates active upstream revision again and removes DB row.
	cleared, err := s.SetDeviceReviewRulesForActor(ctx, ref, saved.Revision, "", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, cleared.Instructions == "" && cleared.Revision == emptyDeviceReviewRevision(row.Generation) && cleared.UpdatedAt == nil, "cleared = %+v", cleared)
	testutil.Requiref(t, !s.HasDeviceReviewRules(admin.ID, "pc") && s.DeviceReviewRules(admin.ID, "pc") == "", "cleared rules remained in snapshot")
	upstreamAfterClear, err := s.ApprovalUpstream(ctx, admin.ID)
	testutil.NoError(t, err)
	testutil.Requiref(t, upstreamAfterClear.Revision != upstreamAfterSave.Revision, "rule clear did not fence in-flight reviews")

	// Delete cascades and clears memory snapshot.
	saved, err = s.SetDeviceReviewRulesForActor(ctx, ref, cleared.Revision, "Escalate prod", actor)
	testutil.NoError(t, err)
	testutil.Require(t, s.HasDeviceReviewRules(admin.ID, "pc"), "expected rules present before delete")
	testutil.NoError(t, s.DeleteDeviceOwned(ctx, "pc", admin.ID))
	testutil.Require(t, !s.HasDeviceReviewRules(admin.ID, "pc"), "deleted device rules remained in memory")
	var count int
	testutil.NoError(t, s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM device_review_rules WHERE device_id = 'pc'`).Scan(&count))
	testutil.Requiref(t, count == 0, "deleted device review rules row remained in DB")
}

func TestApprovalUpstreamForDeviceSnapshotAndGenerationIsolation(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	admin := bootstrapTestAdmin(t, s)
	actor := contextTestActor(t, s, admin)
	_, err := s.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, admin.ID, admin.SessionEpoch)
	testutil.NoError(t, err)
	bob, err := s.CreateUser(ctx, User{Username: "bob", DisplayName: "Bob"})
	testutil.NoError(t, err)

	_, err = s.CreateDeviceOwned(ctx, "pc", "Prod host", admin.ID)
	testutil.NoError(t, err)
	row, err := s.DeviceOwned(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	ref := DeviceRef{ID: "pc", Generation: row.Generation}

	// No active upstream returns nil config and empty device rules.
	cfg, rules, err := s.ApprovalUpstreamForDevice(ctx, admin.ID, "pc")
	testutil.Requiref(t, err == nil && cfg == nil && rules == "", "no upstream = (%+v, %q, %v)", cfg, rules, err)

	// Empty owner fails closed.
	if _, _, err := s.ApprovalUpstreamForDevice(ctx, "", "pc"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty owner error = %v, want ErrInvalid", err)
	}

	// Create an active upstream and device review rules.
	list, err := s.ApprovalUpstreams(ctx, admin.ID)
	testutil.NoError(t, err)
	_, err = s.SetApprovalUpstreamsForActor(ctx, ApprovalUpstreamUpdate{
		ExpectedRevision: list.Revision,
		Save: &ApprovalUpstreamChange{
			Name: "Primary", Protocol: "openai_responses", BaseURL: "https://review.example.test",
			Model: "gpt-test", TimeoutSeconds: 3, Active: true,
		},
	}, actor)
	testutil.NoError(t, err)

	initial, err := s.DeviceReviewRulesSettings(ctx, "pc", admin.ID)
	testutil.NoError(t, err)
	saved, err := s.SetDeviceReviewRulesForActor(ctx, ref, initial.Revision, "Block prod writes", actor)
	testutil.NoError(t, err)

	// Empty deviceID returns empty device rules while preserving upstream config.
	cfgNoDevice, emptyRules, err := s.ApprovalUpstreamForDevice(ctx, admin.ID, "")
	testutil.Requiref(t, err == nil && cfgNoDevice != nil && emptyRules == "", "empty device = (%+v, %q, %v)", cfgNoDevice, emptyRules, err)

	// Matching owner + current generation returns rules with the matching revision.
	cfgWithDevice, gotRules, err := s.ApprovalUpstreamForDevice(ctx, admin.ID, "pc")
	testutil.Requiref(t, err == nil && cfgWithDevice != nil && gotRules == "Block prod writes" && cfgWithDevice.Revision == cfgNoDevice.Revision,
		"with device = (%+v, %q, %v)", cfgWithDevice, gotRules, err)

	// Another user with their own active upstream must not read admin's device rules.
	bobActor := contextTestActor(t, s, bob)
	_, err = s.ReauthenticateConsoleSessionForEpoch(ctx, bobActor.SessionHash, bob.ID, bob.SessionEpoch)
	testutil.NoError(t, err)
	bobList, err := s.ApprovalUpstreams(ctx, bob.ID)
	testutil.NoError(t, err)
	_, err = s.SetApprovalUpstreamsForActor(ctx, ApprovalUpstreamUpdate{
		ExpectedRevision: bobList.Revision,
		Save: &ApprovalUpstreamChange{
			Name: "Bob", Protocol: "openai_responses", BaseURL: "https://bob.example.test",
			Model: "gpt-test", TimeoutSeconds: 3, Active: true,
		},
	}, bobActor)
	testutil.NoError(t, err)
	bobCfg, bobRules, err := s.ApprovalUpstreamForDevice(ctx, bob.ID, "pc")
	testutil.Requiref(t, err == nil && bobCfg != nil && bobRules == "", "cross-owner leak = (%+v, %q, %v)", bobCfg, bobRules, err)

	// Simulate commit-before-cache-publish window: update DB directly while leaving in-memory cache stale.
	mustExec(t, s.db, `UPDATE device_review_rules SET instructions = 'Deny all deletes' WHERE device_id = 'pc'`)
	mustExec(t, s.db, `UPDATE approval_upstream SET revision = 'rev-post-commit' WHERE owner_user_id = $1 AND active`, admin.ID)
	testutil.Requiref(t, s.DeviceReviewRules(admin.ID, "pc") == "Block prod writes", "expected stale in-memory cache before publish")

	snapCfg, snapRules, err := s.ApprovalUpstreamForDevice(ctx, admin.ID, "pc")
	testutil.Requiref(t, err == nil && snapCfg != nil && snapCfg.Revision == "rev-post-commit" && snapRules == "Deny all deletes",
		"snapshot did not match DB state: cfg=%+v rules=%q err=%v", snapCfg, snapRules, err)

	// Stale device generation must not expose previous generation's rules.
	mustExec(t, s.db, `UPDATE devices SET generation = 'next-generation' WHERE id = 'pc'`)
	genCfg, genRules, err := s.ApprovalUpstreamForDevice(ctx, admin.ID, "pc")
	testutil.Requiref(t, err == nil && genCfg != nil && genRules == "" && saved.Revision != "",
		"stale generation leaked old rules: cfg=%+v rules=%q err=%v", genCfg, genRules, err)
}
