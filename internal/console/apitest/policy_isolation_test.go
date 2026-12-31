package apitest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
)

func TestPolicyViewsAndWritesAreScopedToTheActor(t *testing.T) {
	f := newFixture(t)
	f.create(t, "alice-pc", "Alice device")
	if _, err := f.db.CreateDeviceOwned(context.Background(), "bob-pc", "Bob device", f.bobID); err != nil {
		t.Fatal(err)
	}
	getScopes := func(changes ...func(*http.Request)) []string {
		t.Helper()
		matrix := decodeJSON[struct{ Scopes []struct{ ID string } }](t, f.request(http.MethodGet, "/api/policies", nil, changes...), http.StatusOK)
		ids := make([]string, 0, len(matrix.Scopes))
		for _, scope := range matrix.Scopes {
			ids = append(ids, scope.ID)
		}
		return ids
	}
	if got := getScopes(); !slices.Equal(got, []string{"*", "alice-pc"}) {
		t.Fatalf("administrator personal policy scope leaked another device: %v", got)
	}
	if got := getScopes(asBob); !slices.Equal(got, []string{"*", "bob-pc"}) {
		t.Fatalf("user policy scope leaked another device: %v", got)
	}
	admin := decodeJSON[struct{ Scopes []struct{ ID string } }](t, f.request(http.MethodGet, "/api/admin/policies", nil), http.StatusOK)
	if len(admin.Scopes) != 1 || admin.Scopes[0].ID != "*" {
		t.Fatalf("global policy view contains device scopes: %+v", admin.Scopes)
	}
	requireStatus(t, f.request(http.MethodGet, "/api/admin/policies", nil, asBob), http.StatusForbidden)

	input := policyInput(t, f, "alice-pc", "read_file", "ask")
	other := f.json(http.MethodPut, "/api/policies/bob-pc", input)
	missing := f.json(http.MethodPut, "/api/policies/missing", input)
	requireStatus(t, other, http.StatusNotFound)
	requireStatus(t, missing, http.StatusNotFound)
	if other.Body.String() != missing.Body.String() {
		t.Fatalf("foreign device is distinguishable from a missing device: %s vs %s", other.Body.String(), missing.Body.String())
	}
	requireStatus(t, f.json(http.MethodPut, "/api/policies/*", input), http.StatusNotFound)
	bobInput := policyInput(t, f, "bob-pc", "read_file", "ask", asBob)
	requireStatus(t, f.json(http.MethodPut, "/api/policies/bob-pc", bobInput, asBob, matchPolicyDevice(t, f, "bob-pc", asBob)), http.StatusNoContent)
	requireStatus(t, f.json(http.MethodPut, "/api/policies/alice-pc", input, asBob), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPut, "/api/policies/alice-pc", input, matchPolicyDevice(t, f, "alice-pc")), http.StatusNoContent)
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", input, asBob), http.StatusForbidden)
}

type pausedJSONReader struct {
	reader  io.Reader
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *pausedJSONReader) Read(p []byte) (int, error) {
	r.once.Do(func() {
		close(r.started)
		<-r.release
	})
	return r.reader.Read(p)
}

func TestAdminPolicyAndMaintenanceRecheckRoleAtCommit(t *testing.T) {
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/api/admin/policies", ""},
		{http.MethodPut, "/api/admin/maintenance/paused", `{"paused":true}`},
		{http.MethodPost, "/api/admin/maintenance/revoke-all", `{}`},
		{http.MethodPut, "/api/admin/maintenance/log-level", `{"level":"debug"}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			testutil.NoError(t, f.db.SetUserRole(ctx, f.bobID, "admin"))
			epoch, err := f.db.Epoch(ctx)
			testutil.NoError(t, err)
			if tc.path == "/api/admin/policies" {
				raw, err := json.Marshal(policyInput(t, f, "*", "read_file", "deny"))
				testutil.NoError(t, err)
				tc.body = string(raw)
			}
			body := &pausedJSONReader{reader: strings.NewReader(tc.body), started: make(chan struct{}), release: make(chan struct{})}
			r := httptest.NewRequest(tc.method, origin+tc.path, body)
			r.RemoteAddr = "127.0.0.1:12345"
			r.Header.Set("Remote-User", "alice")
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
			confirmReauth(r)
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); f.handler.ServeHTTP(w, r) }()
			select {
			case <-body.started:
			case <-done:
				t.Fatalf("request ended before JSON read: %d %s", w.Code, w.Body.String())
			case <-time.After(5 * time.Second):
				close(body.release)
				t.Fatal("request did not reach its JSON read")
			}
			if err := f.db.SetUserRole(ctx, f.aliceID, "user"); err != nil {
				close(body.release)
				<-done
				t.Fatal(err)
			}
			close(body.release)
			<-done
			requireStatus(t, w, http.StatusForbidden)
			rules, err := f.db.ToolPolicies(ctx)
			testutil.Requiref(t, err == nil && len(rules) == 0, "demoted actor changed policies: %+v (%v)", rules, err)
			paused, err := f.db.Paused(ctx)
			testutil.Requiref(t, err == nil && !paused, "demoted actor paused the instance: %v (%v)", paused, err)
			after, err := f.db.Epoch(ctx)
			testutil.Requiref(t, err == nil && after == epoch, "demoted actor changed token epoch: %d -> %d (%v)", epoch, after, err)
			if f.debug.Level() < 0 {
				t.Fatal("demoted actor changed log level")
			}
		})
	}
}

type policyRecheckJobs struct {
	*consoleJobsStub
	queue         *toolpolicy.HumanQueue
	scope         string
	changes       map[string]string
	err           error
	cancelRequest func()
	contextLive   bool
}

func (s *policyRecheckJobs) RecheckPolicies(ctx context.Context, scope string, changes map[string]string) error {
	s.scope, s.changes = scope, maps.Clone(changes)
	if s.cancelRequest != nil {
		s.cancelRequest()
		s.contextLive = ctx.Err() == nil
	}
	// The synchronous approval gate must have been released before this call.
	ctx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if err := s.queue.UpdatePolicies(ctx, scope, changes, func([]toolpolicy.Pending) ([]string, error) { return nil, nil }); err != nil {
		return err
	}
	return s.err
}

func TestPolicyChangesRecheckAsyncJobsAfterCommit(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Alice device")
	stub := &policyRecheckJobs{consoleJobsStub: &consoleJobsStub{}, queue: f.queue}
	attachJobs(t, f, stub)
	input := policyInput(t, f, "pc", "read_file", "ask")
	match := matchPolicyDevice(t, f, "pc")
	requireStatus(t, f.json(http.MethodPut, "/api/policies/pc", input, match), http.StatusNoContent)
	if stub.scope != "pc" || stub.changes["read_file"] != "ask" || len(stub.changes) != 1 {
		t.Fatalf("incorrect job recheck: scope=%q changes=%v", stub.scope, stub.changes)
	}
	stub.err = errors.New("injected recheck failure")
	input = policyInput(t, f, "pc", "read_file", "deny")
	response := decodeJSON[struct{ Code string }](t, f.json(http.MethodPut, "/api/policies/pc", input, match), http.StatusServiceUnavailable)
	if response.Code != "policy_saved_recheck" {
		t.Fatalf("expected committed-policy recheck error, got %q", response.Code)
	}
	rules, err := f.db.ToolPoliciesOwned(context.Background(), f.aliceID)
	testutil.NoError(t, err)
	if !slices.ContainsFunc(rules, func(p store.ToolPolicy) bool {
		return p.DeviceID == "pc" && p.ToolName == "read_file" && p.Mode == "deny"
	}) {
		t.Fatalf("policy was not committed before recheck: %+v", rules)
	}
	stub.err = nil
	requestContext, cancelRequest := context.WithCancel(context.Background())
	defer cancelRequest()
	stub.cancelRequest = cancelRequest
	input = policyInput(t, f, "pc", "read_file", "ask")
	requireStatus(t, f.json(http.MethodPut, "/api/policies/pc", input, match, confirmReauth, func(r *http.Request) { *r = *r.WithContext(requestContext) }), http.StatusNoContent)
	testutil.Require(t, stub.contextLive, "policy recheck stopped when the request was cancelled after commit")
}

type deniedApprovalJobs struct {
	*consoleJobsStub
	err error
}

func (s *deniedApprovalJobs) ResolveApprovalForActor(context.Context, store.Actor, string, bool, device.ApprovalSource) (toolpolicy.ApprovalItem, error) {
	return toolpolicy.ApprovalItem{}, s.err
}

func TestDeniedAsyncApprovalIsUnavailable(t *testing.T) {
	f := newFixture(t)
	stub := &deniedApprovalJobs{consoleJobsStub: &consoleJobsStub{}}
	attachJobs(t, f, stub)
	for _, denied := range []error{store.ErrDenied, jobs.ErrDenied} {
		stub.err = denied
		response := decodeJSON[struct{ Code string }](t, f.json(http.MethodPost, "/api/approvals/job_expired/resolve", map[string]string{"decision": "approve"}), http.StatusNotFound)
		if response.Code != "approval_unavailable" {
			t.Fatalf("denied approval returned %q", response.Code)
		}
	}
}

func TestApprovalsAndGrantsAreScopedToTheActor(t *testing.T) {
	f := newFixture(t)
	f.create(t, "alice-pc", "Alice device")
	if _, err := f.db.CreateDeviceOwned(context.Background(), "bob-pc", "Bob device", f.bobID); err != nil {
		t.Fatal(err)
	}
	testutil.NoError(t, f.db.SetToolPolicies(context.Background(), "*", map[string]string{"run_command": "ask"}))
	aliceGrant := f.issueGrantFor(t, "alice-grant", true, f.aliceID)
	bobGrant := f.issueGrantFor(t, "bob-grant", true, f.bobID)
	aliceCall := f.beginToolCall(t, aliceGrant, "alice-pc", "run_command", "alice-private-argument")
	bobCall := f.beginToolCall(t, bobGrant, "bob-pc", "run_command", "bob-private-argument")
	pending := waitPending(t, f.queue, 2)
	var aliceID, bobID string
	for _, request := range pending {
		switch request.OwnerUserID {
		case f.aliceID:
			aliceID = request.ID
		case f.bobID:
			bobID = request.ID
		}
	}
	testutil.Requiref(t, aliceID != "" && bobID != "", "approval owners missing: %+v", pending)
	for _, tc := range []struct {
		actor                  []func(*http.Request)
		mine, theirs, ownGrant string
		foreignGrant           string
	}{
		{nil, "alice-private-argument", "bob-private-argument", aliceGrant.GrantID, bobGrant.GrantID},
		{[]func(*http.Request){asBob}, "bob-private-argument", "alice-private-argument", bobGrant.GrantID, aliceGrant.GrantID},
	} {
		approvals := f.request(http.MethodGet, "/api/approvals", nil, tc.actor...)
		requireStatus(t, approvals, http.StatusOK)
		if !strings.Contains(approvals.Body.String(), tc.mine) || strings.Contains(approvals.Body.String(), tc.theirs) {
			t.Fatalf("approval isolation failed: %s", approvals.Body.String())
		}
		grants := f.request(http.MethodGet, "/api/grants", nil, tc.actor...)
		requireStatus(t, grants, http.StatusOK)
		if !strings.Contains(grants.Body.String(), tc.ownGrant) || strings.Contains(grants.Body.String(), tc.foreignGrant) {
			t.Fatalf("grant isolation failed: %s", grants.Body.String())
		}
	}
	decision := map[string]string{"decision": "approve"}
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+bobID+"/resolve", decision), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodDelete, "/api/grants/"+bobGrant.GrantID, nil), http.StatusNotFound)
	if count := f.queue.PendingCountForUser(f.bobID); count != 1 {
		t.Fatalf("foreign action changed Bob's pending approval: %d", count)
	}
	requireStatus(t, f.json(http.MethodDelete, "/api/grants/"+bobGrant.GrantID, nil, asBob), http.StatusOK)
	awaitCall(t, bobCall, true)
	if count := f.queue.PendingCountForUser(f.aliceID); count != 1 {
		t.Fatalf("Bob's revocation changed Alice's pending approval: %d", count)
	}
	requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+aliceID+"/resolve", decision), http.StatusOK)
	awaitCall(t, aliceCall, false)
	for _, tc := range []struct {
		actor []func(*http.Request)
		ownID string
	}{{nil, aliceID}, {[]func(*http.Request){asBob}, bobID}} {
		history := decodeJSON[struct{ Items []struct{ ID string } }](t, f.request(http.MethodGet, "/api/approvals/history", nil, tc.actor...), http.StatusOK)
		if len(history.Items) != 1 || history.Items[0].ID != tc.ownID {
			t.Fatal("personal approval history crossed account boundaries")
		}
	}
}
