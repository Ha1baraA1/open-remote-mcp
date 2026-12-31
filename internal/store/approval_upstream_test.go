package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/autoreview"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestPreviewApprovalUpstreamKeepsCredentialsOnTheirOriginalTarget(t *testing.T) {
	ctx := t.Context()
	db, job := modelJobFixture(t, "deny")
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(ctx, configTestRing(t, 1)))
	actor := storePublishActor(t, db, job.OwnerUserID)
	initial, err := db.ApprovalUpstreams(ctx, actor.UserID)
	testutil.NoError(t, err)
	change := ApprovalUpstreamChange{
		Name: "Secondary", Model: "preview", Protocol: autoreview.OpenAIResponses,
		BaseURL: "https://secondary.example.test", TimeoutSeconds: 4, APIKey: new(approvalSecretPlain),
	}
	list, err := db.SetApprovalUpstreamsForActor(ctx, ApprovalUpstreamUpdate{ExpectedRevision: initial.Revision, Save: &change}, actor)
	testutil.NoError(t, err)
	change.ID, change.APIKey, change.Active = list.Items[1].ID, nil, true
	draft := "  Only read files.\nReview all writes.  "
	preview, err := db.PreviewApprovalUpstream(ctx, change, list.Revision, &draft, actor)
	testutil.NoError(t, err)
	if preview.APIKey != approvalSecretPlain || preview.AdditionalInstructions != "Only read files.\nReview all writes." {
		t.Fatal("inactive profile preview lost the stored credential or draft instructions")
	}
	if _, err := db.PreviewApprovalUpstream(ctx, change, initial.Revision, nil, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("preview with stale revision: %v", err)
	}
	other := storePublishActor(t, db, otherJobOwner(t, db, job).OwnerUserID)
	foreign, err := db.ApprovalUpstreams(ctx, other.UserID)
	testutil.NoError(t, err)
	if _, err := db.PreviewApprovalUpstream(ctx, change, foreign.Revision, nil, other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("preview using another account's profile: %v", err)
	}
	change.BaseURL = "https://different.example.test"
	for _, key := range []*string{nil, new(approvalSecretPlain)} {
		change.APIKey = key
		if _, err := db.PreviewApprovalUpstream(ctx, change, list.Revision, nil, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("preview allowed a stored credential to change destination: %v", err)
		}
	}
	for _, key := range []string{"", "new-key"} {
		change.APIKey = &key
		cfg, err := db.PreviewApprovalUpstream(ctx, change, list.Revision, nil, actor)
		testutil.NoError(t, err)
		testutil.Require(t, cfg.APIKey == key, "explicitly cleared or replaced credential ignored in preview")
	}
	after, err := db.ApprovalUpstreams(ctx, actor.UserID)
	testutil.NoError(t, err)
	if after.Revision != list.Revision || after.Items[1].Active || after.Items[1].RuleSetID != nil || len(after.RuleSets) != 0 {
		t.Fatal("preview saved or activated a draft")
	}
	mustExec(t, db.db, `UPDATE console_sessions SET reauthenticated_at = 0`)
	if _, err := db.PreviewApprovalUpstream(ctx, change, list.Revision, nil, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("preview with stale authentication: %v", err)
	}
}

func TestApprovalRuleSetsFenceOnlyReferencedModelDecisions(t *testing.T) {
	ctx := t.Context()
	db, job := modelJobFixture(t, "deny")
	actor := storePublishActor(t, db, job.OwnerUserID)
	list, err := db.ApprovalUpstreams(ctx, actor.UserID)
	testutil.NoError(t, err)
	v := list.Items[0]
	change := ApprovalUpstreamChange{ID: v.ID, Name: v.Name, Model: v.Model, Protocol: v.Protocol,
		BaseURL: v.BaseURL, TimeoutSeconds: v.TimeoutSeconds, Active: true}
	update := func(edit ApprovalUpstreamUpdate) {
		t.Helper()
		edit.ExpectedRevision = list.Revision
		list, err = db.SetApprovalUpstreamsForActor(ctx, edit, actor)
		testutil.NoError(t, err)
	}
	rule := ApprovalRuleSet{Name: "  Team  "}
	limit := strings.Repeat("审", 2000)
	for _, invalid := range []string{"", " \t\n　", "test\x00", "test\x1b", limit + "批"} {
		rule.Instructions = invalid
		if _, err := db.SetApprovalUpstreamsForActor(ctx, ApprovalUpstreamUpdate{ExpectedRevision: list.Revision, SaveRuleSet: &rule}, actor); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid custom instructions: %v", err)
		}
	}
	rule.Instructions = " " + limit + "\n"
	update(ApprovalUpstreamUpdate{SaveRuleSet: &rule})
	rule = list.RuleSets[0]
	testutil.Require(t, rule.ID != "" && rule.Name == "Team" && rule.Instructions == limit, "saved rule changed or was not normalized")
	change.RuleSetID = &rule.ID
	preview, err := db.PreviewApprovalUpstream(ctx, change, list.Revision, nil, actor)
	testutil.NoError(t, err)
	testutil.Require(t, preview.AdditionalInstructions == limit, "preview did not resolve reference")
	if _, err := db.PreviewApprovalUpstream(ctx, change, list.Revision, new("override"), actor); !errors.Is(err, ErrInvalid) {
		t.Fatalf("preview accepted a draft and a reference: %v", err)
	}
	update(ApprovalUpstreamUpdate{Save: &change})
	testutil.Require(t, *list.Items[0].RuleSetID == rule.ID, "saved profile lost reference")
	cfg, err := db.ApprovalUpstream(ctx, actor.UserID)
	testutil.NoError(t, err)
	testutil.Require(t, cfg.AdditionalInstructions == limit, "active profile did not resolve reference")
	pending := mustCreateJob(t, db, job, jobOptions())
	review := jobReview(pending, "approve", "within_policy")
	review.Review.Revision = cfg.Revision
	update(ApprovalUpstreamUpdate{SaveRuleSet: &ApprovalRuleSet{Name: "Idle", Instructions: "Unused"}})
	unchanged, err := db.ApprovalUpstream(ctx, actor.UserID)
	testutil.NoError(t, err)
	testutil.Require(t, unchanged.Revision == cfg.Revision, "unrelated rule invalidated active model")
	beforeRename := list.Revision
	rule.Name = "Renamed"
	update(ApprovalUpstreamUpdate{SaveRuleSet: &rule})
	unchanged, err = db.ApprovalUpstream(ctx, actor.UserID)
	testutil.NoError(t, err)
	testutil.Require(t, list.Revision != beforeRename && unchanged.Revision == cfg.Revision, "renaming a rule must change only the list revision")
	if _, err := db.SetApprovalUpstreamsForActor(ctx, ApprovalUpstreamUpdate{ExpectedRevision: list.Revision, DeleteRuleSetID: &rule.ID}, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleted a referenced rule: %v", err)
	}
	stale := list.Revision
	rule.Instructions = "Updated"
	update(ApprovalUpstreamUpdate{SaveRuleSet: &rule})
	if _, err := db.PreviewApprovalUpstream(ctx, change, stale, nil, actor); !errors.Is(err, ErrConflict) {
		t.Fatalf("accepted outdated preview after rule update: %v", err)
	}
	got := mustResolveJob(t, db, pending, review)
	if got.Status != JobPendingApproval || got.ReasonCode != "interrupted" {
		t.Fatal("changing only the instructions accepted a decision using the old rules")
	}
	cfg, err = db.ApprovalUpstream(ctx, actor.UserID)
	testutil.NoError(t, err)
	testutil.Require(t, cfg.AdditionalInstructions == "Updated", "active profile did not pick up new instructions")
	change.RuleSetID = nil
	update(ApprovalUpstreamUpdate{Save: &change})
	update(ApprovalUpstreamUpdate{DeleteRuleSetID: &rule.ID})
	cfg, err = db.ApprovalUpstream(ctx, actor.UserID)
	testutil.NoError(t, err)
	testutil.Require(t, cfg.AdditionalInstructions == "", "reset to built-in rules failed")
}

func TestApprovalUpstreamCASAndCredentialFailures(t *testing.T) {
	s := postgresTestStore(t)
	ctx := t.Context()
	ring := configTestRing(t, 1)
	testutil.NoError(t, s.VerifyAndUpgradeSecrets(ctx, ring))
	admin := bootstrapTestAdmin(t, s)
	actor := Actor{UserID: admin.ID, SessionHash: "settings", SessionEpoch: admin.SessionEpoch}
	testutil.NoError(t, s.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, actor.UserID, "password", actor.SessionEpoch, time.Hour))
	initial, err := s.ApprovalUpstreams(ctx, actor.UserID)
	testutil.NoError(t, err)
	change := ApprovalUpstreamUpdate{ExpectedRevision: initial.Revision, Save: &ApprovalUpstreamChange{
		Name: "Primary", Active: true, Protocol: autoreview.OpenAIResponses, BaseURL: "https://gateway.example.test", Model: "test",
		TimeoutSeconds: 3, APIKey: new(approvalSecretPlain),
	}}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := s.SetApprovalUpstreamsForActor(ctx, change, actor)
			results <- err
		}()
	}
	first, second := <-results, <-results
	if !(first == nil && errors.Is(second, ErrConflict) || second == nil && errors.Is(first, ErrConflict)) {
		t.Fatalf("same-revision writes = (%v, %v), want one conflict", first, second)
	}
	cfg, err := s.ApprovalUpstream(ctx, actor.UserID)
	testutil.NoError(t, err)
	saved, err := s.ApprovalUpstreams(ctx, actor.UserID)
	testutil.NoError(t, err)
	if cfg.APIKey != approvalSecretPlain || saved.Revision == initial.Revision {
		t.Fatal("committed upstream configuration is incomplete")
	}
	mustExec(t, s.db, `UPDATE console_sessions SET reauthenticated_at = 0`)
	remove := ApprovalUpstreamUpdate{ExpectedRevision: saved.Revision, DeleteID: &saved.Items[0].ID}
	if _, err := s.SetApprovalUpstreamsForActor(ctx, remove, actor); !errors.Is(err, ErrReauthRequired) {
		t.Fatalf("clearing a credential with stale authentication: %v", err)
	}
	mustExec(t, s.db, `UPDATE approval_upstream SET api_key_enc = $1`, approvalSecretPlain)
	info, err := s.ApprovalUpstreams(ctx, actor.UserID)
	if err != nil || !info.Items[0].APIKeyConfigured || info.Revision != saved.Revision {
		t.Fatalf("settings metadata unexpectedly required opening a key: %v", err)
	}
	if _, err := s.ApprovalUpstream(ctx, actor.UserID); !errors.Is(err, ErrConfigEncryption) {
		t.Fatalf("corrupted key treated as an unconfigured upstream: %v", err)
	}
	if err := s.VerifyAndUpgradeSecrets(ctx, ring); !errors.Is(err, ErrConfigEncryption) {
		t.Fatalf("startup accepted plaintext approval key: %v", err)
	}
	mustExec(t, s.db, `UPDATE approval_upstream SET model = ' ', api_key_enc = ''`)
	if _, err := s.ApprovalUpstream(ctx, actor.UserID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupted model treated as an unconfigured upstream: %v", err)
	}
	if _, err := s.ActiveApprovalModel(ctx, actor.UserID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupted model treated as valid metadata: %v", err)
	}
}

func TestPersonalUpstreamSelectionFencesModelResults(t *testing.T) {
	ctx := t.Context()
	db, input := modelJobFixture(t, "deny")
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(ctx, configTestRing(t, 1)))
	owner := storePublishActor(t, db, input.OwnerUserID)
	other := storePublishActor(t, db, otherJobOwner(t, db, input).OwnerUserID)
	update := func(actor Actor, change ApprovalUpstreamUpdate) ApprovalUpstreamList {
		t.Helper()
		list, err := db.ApprovalUpstreams(ctx, actor.UserID)
		testutil.NoError(t, err)
		change.ExpectedRevision = list.Revision
		saved, err := db.SetApprovalUpstreamsForActor(ctx, change, actor)
		testutil.NoError(t, err)
		return saved
	}
	add := func(actor Actor, key string, active bool) ApprovalUpstreamList {
		t.Helper()
		return update(actor, ApprovalUpstreamUpdate{Save: &ApprovalUpstreamChange{
			Name: "Secondary", Protocol: autoreview.OpenAIResponses, BaseURL: "https://gateway.example.test",
			Model: "mock", TimeoutSeconds: 3, APIKey: &key, Active: active,
		}})
	}
	first := mustCreateJob(t, db, input, jobOptions())
	list := add(owner, "owner-key", false)
	foreign := add(other, "other-key", true)
	if got := mustResolveJob(t, db, first, jobReview(first, "approve", "within_policy")); got.Status != JobQueued {
		t.Fatal("an unrelated profile edit invalidated a pending result")
	}
	second := mustCreateJob(t, db, input, jobOptions())
	primaryID, secondaryID := list.Items[0].ID, list.Items[1].ID
	update(owner, ApprovalUpstreamUpdate{ActiveID: &secondaryID})
	testutil.NoError(t, db.VerifyAndUpgradeSecrets(ctx, configTestRing(t, 2, 1)))
	for actor, want := range map[Actor]string{owner: "owner-key", other: "other-key"} {
		cfg, err := db.ApprovalUpstream(ctx, actor.UserID)
		if err != nil || cfg == nil || cfg.APIKey != want {
			t.Fatalf("personal key did not survive rotation: %v", err)
		}
	}
	update(owner, ApprovalUpstreamUpdate{ActiveID: &primaryID})
	got := mustResolveJob(t, db, second, jobReview(second, "approve", "within_policy"))
	if got.Status != JobPendingApproval || got.ReasonCode != "interrupted" || got.ApprovalExpiresAt == nil {
		t.Fatal("switching back accepted a stale model result")
	}
	update(owner, ApprovalUpstreamUpdate{ActiveID: new("")})
	if cfg, err := db.ApprovalUpstream(ctx, owner.UserID); err != nil || cfg != nil {
		t.Fatal("disabled selection fell back to another upstream")
	}
	// A sealed key is bound to its own row even if two users choose identical names and models.
	mustExec(t, db.db, `UPDATE approval_upstream SET api_key_enc = (SELECT api_key_enc FROM approval_upstream WHERE id = $1)
		WHERE id = $2`, secondaryID, foreign.Items[0].ID)
	if _, err := db.ApprovalUpstream(ctx, other.UserID); !errors.Is(err, ErrConfigEncryption) {
		t.Fatalf("accepted another user's encrypted key: %v", err)
	}
}
