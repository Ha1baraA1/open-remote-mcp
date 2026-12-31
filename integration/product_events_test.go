package integration

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type productEvents struct {
	scanner *bufio.Scanner
}

func openProductEvents(t *testing.T, client *http.Client, base, user string) *productEvents {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/api/events", nil)
	testutil.NoError(t, err)
	req.Header.Set("Remote-User", user)
	req.Header.Set("Accept", "text/event-stream")
	response, err := client.Do(req)
	testutil.Requiref(t, err == nil, "open Console events: %v", err)
	stream := &productEvents{scanner: bufio.NewScanner(response.Body)}
	t.Cleanup(func() { _ = response.Body.Close() })
	if response.StatusCode != http.StatusOK || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") || response.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("Console event stream: HTTP %d, headers %v", response.StatusCode, response.Header)
	}
	name, payload, err := stream.next()
	var ready struct{ AuthScope string }
	if err != nil || name != "ready" || json.Unmarshal([]byte(payload), &ready) != nil || ready.AuthScope == "" {
		t.Fatalf("initial Console event = %q, want ready with authScope (%v)", name, err)
	}
	return stream
}

func (s *productEvents) next() (name, payload string, err error) {
	for s.scanner.Scan() {
		line := s.scanner.Text()
		switch {
		case line == "" && name != "":
			return name, payload, nil
		case strings.HasPrefix(line, "event: "):
			name = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			payload = strings.TrimPrefix(line, "data: ")
		}
	}
	if err := s.scanner.Err(); err != nil {
		return "", "", err
	}
	return "", "", io.EOF
}

func (s *productEvents) wait(t *testing.T, event string, match func(string) bool) {
	t.Helper()
	for {
		name, payload, err := s.next()
		testutil.Requiref(t, err == nil, "waiting for Console %s event: %v", event, err)
		if name == event && match(payload) {
			return
		}
	}
}

func checkProductGrantRevocation(t *testing.T, client *http.Client, base, consoleBase, clientID, initialAccess string, current tokens) {
	t.Helper()
	claims := readAccessClaims(t, current.Access)
	const otherUser = "other-integration-user"
	expectConsoleJSON(t, client, http.MethodPost, consoleBase, "/api/admin/users", map[string]string{"proxyUsername": otherUser}, proxyConsoleHeaders(true), http.StatusCreated, nil)
	ownerStream := openProductEvents(t, client, consoleBase, testUsername)
	otherStream := openProductEvents(t, client, consoleBase, otherUser)

	type grantRef struct {
		ID, OwnerUserID string
	}
	grantPresent := func(user string) bool {
		var active struct {
			Grants []grantRef
		}
		expectConsoleJSON(t, client, http.MethodGet, consoleBase, "/api/grants", nil, map[string]string{"Remote-User": user}, http.StatusOK, &active)
		return slices.ContainsFunc(active.Grants, func(row grantRef) bool {
			testutil.Require(t, row.ID != claims.GrantID || row.OwnerUserID == claims.UserID, "Console grant has the wrong owner")
			return row.ID == claims.GrantID
		})
	}
	testutil.Require(t, grantPresent(testUsername) && !grantPresent(otherUser), "authoritative grant list did not restrict the grant to its owner")
	postForm(t, client, base+"/oauth/revoke", url.Values{"client_id": {clientID}, "token": {current.Refresh}}, http.StatusOK)
	ownerStream.wait(t, "grants", func(payload string) bool {
		var notice map[string]string
		return json.Unmarshal([]byte(payload), &notice) == nil && len(notice) == 2 &&
			notice["grantId"] == claims.GrantID && notice["reason"] == "revoke_endpoint"
	})

	// The later broadcast makes absence on the other stream observable without
	// a sleep: any misrouted grant would already have been queued before it.
	expectConsoleJSON(t, client, http.MethodPut, consoleBase, "/api/admin/maintenance/log-level", map[string]string{"level": "info"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	name, payload, err := otherStream.next()
	testutil.Requiref(t, err == nil && name == "resync" && payload == "{}", "unrelated account event = %q, want only the broadcast resync (%v)", name, err)
	testutil.Require(t, !grantPresent(testUsername), "revoked grant remained in the owner's authoritative list")
	assertUnauthorized(t, client, base, initialAccess)
	assertUnauthorized(t, client, base, current.Access)
	refresh(t, client, base, clientID, current.Refresh, http.StatusBadRequest)
}

func checkGracefulProductShutdown(t *testing.T, client *http.Client, hub *process, consoleBase string) {
	t.Helper()
	stream := openProductEvents(t, client, consoleBase, testUsername)
	started := time.Now()
	if err := hub.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("signal Hub shutdown: %v", err)
	}
	for {
		_, _, err := stream.next()
		if errors.Is(err, io.EOF) {
			break
		}
		testutil.Requiref(t, err == nil, "Console stream did not close cleanly on SIGTERM: %v", err)
	}
	if elapsed := time.Since(started); elapsed >= 10*time.Second {
		t.Fatalf("Console stream stayed open for the HTTP drain budget: %v", elapsed)
	}
	ctx, cancel := context.WithDeadline(t.Context(), started.Add(30*time.Second))
	defer cancel()
	select {
	case <-hub.done:
		if hub.err != nil {
			t.Fatalf("Hub failed to drain: %v\n%s", hub.err, hub.logs.String())
		}
	case <-ctx.Done():
		t.Fatalf("Hub did not exit within its shutdown window:\n%s", hub.logs.String())
	}
}
