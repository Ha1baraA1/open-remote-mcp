package toolpolicy

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/autoreview"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func mockApproveClient(t *testing.T, capturedBody *string) *http.Client {
	t.Helper()
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			raw, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			*capturedBody = string(raw)
			verdict := `{"decision":"approve","reason_code":"within_policy"}`
			body := fmt.Sprintf(`{"status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":%q}]}]}`, verdict)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewBufferString(body)),
				Request:    req,
			}, nil
		}),
	}
}

type fakeReviewStore struct {
	upstream     *autoreview.Config
	deviceRules  string
	gotOwner     string
	gotDeviceID  string
	gotRevision  string
	reserved     bool
	ownedDevices map[string]store.Device
	deviceErr    error
}

func (f *fakeReviewStore) ApprovalUpstreamForDevice(_ context.Context, owner, deviceID string) (*autoreview.Config, string, error) {
	f.gotOwner, f.gotDeviceID = owner, deviceID
	return f.upstream, f.deviceRules, nil
}

func (f *fakeReviewStore) DeviceOwned(_ context.Context, id, _ string) (store.Device, error) {
	if f.deviceErr != nil {
		return store.Device{}, f.deviceErr
	}
	if dev, ok := f.ownedDevices[id]; ok {
		return dev, nil
	}
	return store.Device{}, store.ErrInvalid
}

func (f *fakeReviewStore) RecordModelRequest(_ context.Context, _ store.ModelRequest, revision string) (bool, error) {
	f.gotRevision = revision
	return f.reserved, nil
}

func TestNewReviewFuncUsesSnapshotDeviceRulesAndMatchingRevision(t *testing.T) {
	fake := &fakeReviewStore{
		upstream: &autoreview.Config{
			Protocol:               autoreview.OpenAIResponses,
			BaseURL:                "https://review.example.test",
			Model:                  "mock-model",
			TimeoutSeconds:         3,
			AdditionalInstructions: "Account rule",
			Revision:               "rev-snap-42",
		},
		deviceRules: "Never restart production services",
		reserved:    true,
	}
	var captured string
	redactor, err := config.NewRedactor(config.RedactionConfig{})
	testutil.NoError(t, err)

	reviewFn := newReviewFunc(fake, redactor, mockApproveClient(t, &captured))
	review, err := reviewFn(t.Context(), store.ModelRequest{
		ID:   "call_1",
		Tool: device.ToolReadFile,
		Args: json.RawMessage(`{"path":"README.md"}`),
		Target: device.ResolvedTarget{
			DeviceID: "nas",
			Info:     device.Info{ID: "nas", Platform: "linux"},
		},
		Call: device.CallInfo{OwnerUserID: "usr_owner"},
	})
	testutil.NoError(t, err)
	testutil.Requiref(t, fake.gotOwner == "usr_owner" && fake.gotDeviceID == "nas", "lookup args = (%q, %q)", fake.gotOwner, fake.gotDeviceID)
	testutil.Requiref(t, fake.gotRevision == "rev-snap-42", "reserved revision = %q, want rev-snap-42", fake.gotRevision)
	testutil.Requiref(t, review.ModelDecision == "approve" && review.Revision == "rev-snap-42", "review = %+v", review)
	testutil.Requiref(t, strings.Contains(captured, "Never restart production services"), "upstream prompt missing snapshot device rules: %s", captured)
	testutil.Requiref(t, strings.Contains(captured, "Account rule"), "upstream prompt missing account instructions: %s", captured)
}

func TestNewReviewFuncIgnoresStaleInMemoryCache(t *testing.T) {
	dsn := storetest.PostgresDSN(t)
	ctx := t.Context()
	db, err := store.Open(ctx, dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	owner := createRouterOwner(t, db, "reviewer")
	actor := store.Actor{UserID: owner.ID, SessionHash: "review-session", SessionEpoch: owner.SessionEpoch}
	testutil.NoError(t, db.CreateConsoleSessionForEpoch(ctx, actor.SessionHash, owner.ID, "password", owner.SessionEpoch, time.Hour))
	_, err = db.ReauthenticateConsoleSessionForEpoch(ctx, actor.SessionHash, owner.ID, owner.SessionEpoch)
	testutil.NoError(t, err)

	host := createRouterDevice(t, db, owner.ID, "pc")
	devRow, err := db.DeviceOwned(ctx, "pc", owner.ID)
	testutil.NoError(t, err)
	identity, _ := createRouterPAT(t, db, owner)
	testutil.NoError(t, db.SetToolRules(ctx, "pc", map[string]store.ToolRule{
		device.ToolReadFile: {Mode: "auto", OnTimeout: "deny"},
	}))

	list, err := db.ApprovalUpstreams(ctx, owner.ID)
	testutil.NoError(t, err)
	_, err = db.SetApprovalUpstreamsForActor(ctx, store.ApprovalUpstreamUpdate{
		ExpectedRevision: list.Revision,
		Save: &store.ApprovalUpstreamChange{
			Name: "Primary", Protocol: autoreview.OpenAIResponses, BaseURL: "https://review.example.test",
			Model: "mock-model", TimeoutSeconds: 3, Active: true,
		},
	}, actor)
	testutil.NoError(t, err)

	// Populate the in-memory cache with an old rule.
	initialRules, err := db.DeviceReviewRulesSettings(ctx, "pc", owner.ID)
	testutil.NoError(t, err)
	_, err = db.SetDeviceReviewRulesForActor(ctx, store.DeviceRef{ID: "pc", Generation: devRow.Generation}, initialRules.Revision, "Old stale cache rule", actor)
	testutil.NoError(t, err)
	testutil.Requiref(t, db.DeviceReviewRules(owner.ID, "pc") == "Old stale cache rule", "cache was not populated")

	// Simulate the race window where PostgreSQL has committed new rules + bumped revision
	// before this process's in-memory reviewRules cache has been refreshed.
	rawDB, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })
	_, err = rawDB.ExecContext(ctx, `UPDATE devices SET agent_info_json = '{"os":"linux"}' WHERE id = 'pc'`)
	testutil.NoError(t, err)
	_, err = rawDB.ExecContext(ctx, `UPDATE device_review_rules SET instructions = 'Fresh DB rule block writes' WHERE device_id = 'pc'`)
	testutil.NoError(t, err)
	_, err = rawDB.ExecContext(ctx, `UPDATE approval_upstream SET revision = 'rev-fresh-db' WHERE owner_user_id = $1 AND active`, owner.ID)
	testutil.NoError(t, err)
	testutil.Requiref(t, db.DeviceReviewRules(owner.ID, "pc") == "Old stale cache rule", "expected in-memory cache to remain stale")

	// Create a pending sync approval row matching RecordModelRequest preconditions.
	testutil.NoError(t, db.CreateSyncApproval(ctx, store.Approval{
		ID:                  "sync_review_1",
		OwnerUserID:         owner.ID,
		DeviceID:            "pc",
		ToolName:            device.ToolReadFile,
		ClientID:            identity.ClientID,
		RequestID:           identity.RequestID,
		CreatedAt:           time.Now().UTC(),
		HumanTimeoutSeconds: 60,
		OnTimeout:           "deny",
	}))

	var captured string
	redactor, err := config.NewRedactor(config.RedactionConfig{})
	testutil.NoError(t, err)
	reviewFn := NewReviewFunc(db, redactor, mockApproveClient(t, &captured))
	review, err := reviewFn(ctx, store.ModelRequest{
		ID:   "sync_review_1",
		Tool: device.ToolReadFile,
		Args: json.RawMessage(`{"path":"notes.txt"}`),
		Target: device.ResolvedTarget{
			DeviceID:    "pc",
			OwnerUserID: owner.ID,
			TokenHash:   host.TokenHash,
			Info:        device.Info{ID: "pc", OwnerUserID: owner.ID, Platform: "linux", Online: true},
		},
		Call: identity,
	})
	testutil.NoError(t, err)
	testutil.Requiref(t, review.ModelDecision == "approve" && review.Revision == "rev-fresh-db", "review = %+v", review)
	testutil.Requiref(t, strings.Contains(captured, "Fresh DB rule block writes"), "review prompt missed fresh DB rules: %s", captured)
	testutil.Requiref(t, !strings.Contains(captured, "Old stale cache rule"), "review prompt used stale in-memory cache: %s", captured)
}

func TestNewReviewFuncPropagatesDeviceOwnedErrorsForCapabilityFallback(t *testing.T) {
	hash := strings.Repeat("c", 64)
	manifest := device.CapabilityManifest{
		Name:              "k3s_logs",
		Summary:           "Read pod logs",
		ParamsSummary:     []string{"pod"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":64}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 30,
		ContractHash:      hash,
	}
	args := json.RawMessage(`{"contract_hash":"` + hash + `","arguments":{"pod":"api-0"}}`)
	req := store.ModelRequest{
		ID:   "job_cap_1",
		Tool: "cap.k3s_logs",
		Args: args,
		Target: device.ResolvedTarget{
			DeviceID: "nas",
			Info:     device.Info{ID: "nas", Platform: "linux"}, // Offline/unpopulated CapabilityManifests triggers DB fallback.
		},
		Call: device.CallInfo{OwnerUserID: "usr_owner"},
	}
	upstreamCfg := &autoreview.Config{
		Protocol:       autoreview.OpenAIResponses,
		BaseURL:        "https://review.example.test",
		Model:          "mock-model",
		TimeoutSeconds: 3,
		Revision:       "rev-cap-1",
	}
	redactor, err := config.NewReviewRedactor(config.RedactionConfig{})
	testutil.NoError(t, err)

	// 1. Transient DB error or cancellation must propagate rather than turning into input_restricted.
	dbBoom := errors.New("postgres connection reset")
	var captured string
	failingStore := &fakeReviewStore{upstream: upstreamCfg, reserved: true, deviceErr: dbBoom}
	reviewFn := newReviewFunc(failingStore, redactor, mockApproveClient(t, &captured))
	review, err := reviewFn(t.Context(), req)
	if !errors.Is(err, dbBoom) || review.ReasonCode != "" || failingStore.gotRevision != "" {
		t.Fatalf("transient DB error review = (%+v, %v), want (%v) without reservation", review, err, dbBoom)
	}

	// 2. store.ErrInvalid (deleted/unowned device) still maps cleanly to input_restricted without error.
	missingStore := &fakeReviewStore{upstream: upstreamCfg, reserved: true}
	review, err = newReviewFunc(missingStore, redactor, mockApproveClient(t, &captured))(t.Context(), req)
	if err != nil || review.ReasonCode != "input_restricted" || missingStore.gotRevision != "" {
		t.Fatalf("missing device review = (%+v, %v), want input_restricted without reservation", review, err)
	}

	// 3. Persisted device capabilities succeed when Target.Info has no live manifests.
	persistedStore := &fakeReviewStore{
		upstream:     upstreamCfg,
		reserved:     true,
		ownedDevices: map[string]store.Device{"nas": {ID: "nas", Capabilities: []device.CapabilityManifest{manifest}}},
	}
	review, err = newReviewFunc(persistedStore, redactor, mockApproveClient(t, &captured))(t.Context(), req)
	testutil.NoError(t, err)
	if review.ModelDecision != "approve" || persistedStore.gotRevision != "rev-cap-1" || !strings.Contains(captured, `\"pod\":\"api-0\"`) {
		t.Fatalf("persisted capability fallback review = %+v, body = %s", review, captured)
	}
}
