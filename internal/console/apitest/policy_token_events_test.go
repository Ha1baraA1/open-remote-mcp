package apitest

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
)

func openResourceEventStream(t *testing.T, ctx context.Context, srv *httptest.Server, user string) *bufio.Reader {
	t.Helper()
	return readyEventStream(t, requestEventStream(t, ctx, srv, user))
}

func TestConsolePolicyEventsAfterCommit(t *testing.T) {
	f := newFixture(t)
	f.create(t, "pc", "Alice device")
	stub := &policyRecheckJobs{consoleJobsStub: &consoleJobsStub{}, queue: f.queue, err: errors.New("injected job recheck error")}
	broker := attachJobs(t, f, stub)
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	alice := openResourceEventStream(t, ctx, srv, "alice")
	bob := openResourceEventStream(t, ctx, srv, "bob")
	input := policyInput(t, f, "pc", "read_file", "deny")
	requireStatus(t, f.json(http.MethodPut, "/api/policies/pc", input, asBob), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", input, asBob), http.StatusForbidden)
	response := decodeJSON[console.Problem](t, f.json(http.MethodPut, "/api/policies/pc", input, matchPolicyDevice(t, f, "pc")), http.StatusServiceUnavailable)
	if response.Code != "policy_saved_recheck" {
		t.Fatalf("unexpected policy error: %s", response.Code)
	}
	broker.ResyncAll()
	if got := readConsoleEvent(t, alice, "policies"); got != `{"scope":"device"}` {
		t.Fatalf("device policy event = %s", got)
	}
	readConsoleEvent(t, alice, "resync")
	readConsoleEvent(t, bob, "resync")

	list := readUpstreams(t, f, asBob)
	requireStatus(t, f.json(http.MethodPatch, upstreamsPath, map[string]any{
		"expectedRevision": list.Revision, "save": map[string]any{
			"name": "Private", "protocol": "openai_responses",
			"baseUrl": "https://example.test", "model": "owner-model", "active": true, "ruleSetId": nil,
		},
	}, confirmReauth, asBob), http.StatusOK)
	broker.ResyncAll()
	if got := readConsoleEvent(t, bob, "policies"); got != `{"scope":"device"}` {
		t.Fatalf("private upstream edit event = %s", got)
	}
	readConsoleEvent(t, alice, "resync")
	readConsoleEvent(t, bob, "resync")

	stub.err = nil
	requireStatus(t, f.json(http.MethodPut, "/api/admin/policies", policyInput(t, f, "*", "read_file", "deny")), http.StatusNoContent)
	broker.ResyncAll()
	for _, browser := range []*bufio.Reader{alice, bob} {
		if got := readConsoleEvent(t, browser, "policies"); got != `{"scope":"global"}` {
			t.Fatalf("global policy event = %s", got)
		}
		readConsoleEvent(t, browser, "resync")
	}
}

func TestConsoleTokenEventsStayWithOwner(t *testing.T) {
	broker := eventstream.NewBroker(eventstream.Hooks{})
	f := newFixture(t, func(cfg *console.Config) { cfg.Events = broker })
	srv := httptest.NewServer(f.handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	first := openResourceEventStream(t, ctx, srv, "alice")
	second := openResourceEventStream(t, ctx, srv, "alice")
	bob := openResourceEventStream(t, ctx, srv, "bob")
	assertChange := func() {
		t.Helper()
		broker.ResyncAll()
		for _, browser := range []*bufio.Reader{first, second} {
			if got := readConsoleEvent(t, browser, "tokens"); got != `{}` {
				t.Fatalf("PAT event = %s", got)
			}
			readConsoleEvent(t, browser, "resync")
		}
		readConsoleEvent(t, bob, "resync")
	}
	created := createPAT(t, f, "private PAT label", []string{})
	assertChange()
	path := "/api/tokens/" + created.TokenID
	requireStatus(t, f.json(http.MethodPost, path+"/rotate", struct{}{}, confirmReauth, asBob), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodDelete, path, nil, asBob), http.StatusNotFound)
	requireStatus(t, f.json(http.MethodPost, path+"/rotate", struct{}{}, confirmReauth), http.StatusOK)
	assertChange()
	requireStatus(t, f.json(http.MethodDelete, path, nil), http.StatusOK)
	assertChange()
}
