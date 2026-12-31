package apitest

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/console"
	"github.com/Ha1baraA1/open-remote-mcp/internal/console/eventstream"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type gatedResponseHeaders struct {
	http.ResponseWriter
	onHeader func()
}

func (w gatedResponseHeaders) Header() http.Header {
	w.onHeader()
	return w.ResponseWriter.Header()
}

func TestBulkSessionRevocationPreservesNewEventStream(t *testing.T) {
	broker := eventstream.NewBroker(eventstream.Hooks{})
	db, old, _ := authFixture(t, "builtin", func(cfg *console.Config) { cfg.Events = broker })
	const username = "bulk-session-admin"
	setupAdmin(t, old, username)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	u, err := db.UserByUsername(ctx, username)
	testutil.NoError(t, err)
	srv := httptest.NewServer(old.handler)
	defer srv.Close()
	defer broker.Close()
	open := func(b *authBrowser) *bufio.Reader {
		t.Helper()
		return readyEventStream(t, requestEventStream(t, ctx, srv, "", b.cookies["__Host-rmcp_console_session"]))
	}
	oldStream := open(old)
	committed := make(chan struct{})
	release := make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	defer finish()
	response := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := newJSONRequest(http.MethodPost, "/api/account/sessions/revoke-all", struct{}{}).WithContext(ctx)
		for _, c := range old.cookies {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		signalled := false
		old.handler.ServeHTTP(gatedResponseHeaders{ResponseWriter: w, onHeader: func() {
			if signalled {
				return
			}
			current, err := db.UserByUsername(ctx, username)
			if err == nil && current.SessionEpoch > u.SessionEpoch {
				signalled = true
				close(committed)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
		}}, req)
		response <- w
	}()
	select {
	case <-committed:
	case w := <-response:
		t.Fatalf("revocation completed before response gate: %d %s", w.Code, w.Body.String())
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	newBrowser := &authBrowser{handler: old.handler, cookies: map[string]*http.Cookie{}, ip: old.ip}
	csrf := authCSRF(t, newBrowser.request(http.MethodGet, "/auth/login", nil))
	requireStatus(t, newBrowser.request(http.MethodPost, "/auth/login/password", url.Values{
		"username": {username}, "password": {"correct horse battery staple"}, "csrf_token": {csrf},
	}), http.StatusSeeOther)
	newStream := open(newBrowser)
	finish()
	select {
	case w := <-response:
		requireStatus(t, w, http.StatusOK)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if got := readConsoleEvent(t, oldStream, "session"); got != `{"action":"revoked"}` {
		t.Fatalf("old stream session event = %s", got)
	}
	if _, err := oldStream.ReadByte(); err != io.EOF {
		t.Fatalf("revoked event stream stayed open: %v", err)
	}
	broker.ResyncAll()
	readConsoleEvent(t, newStream, "resync")
}

func TestBulkRevocationPreservesPATIssuedAfterCommit(t *testing.T) {
	beforeIssue := make(chan struct{})
	allowIssue := make(chan struct{})
	release := sync.OnceFunc(func() { close(allowIssue) })
	defer release()
	var gate atomic.Bool
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	f := newFixture(t, func(cfg *console.Config) {
		cfg.Now = func() time.Time {
			if gate.CompareAndSwap(true, false) {
				close(beforeIssue)
				select {
				case <-allowIssue:
				case <-ctx.Done():
				}
			}
			return time.Now()
		}
	})
	old := createPAT(t, f, "before-revoke", []string{})
	oldEpoch, err := f.db.Epoch(ctx)
	testutil.NoError(t, err)
	gate.Store(true)
	issued := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		issued <- f.json(http.MethodPost, "/api/tokens", map[string]any{"name": "after-revoke", "deviceScope": patScopeFor(nil)}, confirmReauth)
	}()
	select {
	case <-beforeIssue:
	case rsp := <-issued:
		t.Fatalf("issuance skipped gate: %d %s", rsp.Code, rsp.Body.String())
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	revoked := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		revoked <- f.json(http.MethodPost, "/api/admin/maintenance/revoke-all", struct{}{}, confirmReauth)
	}()

	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		epoch, err := f.db.Epoch(ctx)
		testutil.NoError(t, err)
		if epoch > oldEpoch {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-tick.C:
		}
	}
	release()
	select {
	case rsp := <-revoked:
		requireStatus(t, rsp, http.StatusOK)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var after credentialIssued
	select {
	case rsp := <-issued:
		after = decodeJSON[credentialIssued](t, rsp, http.StatusCreated)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	requireStatus(t, f.json(http.MethodPost, patClaimPath(old.SecretKey), struct{}{}), http.StatusNotFound)
	secret := claimPAT(t, f, after.SecretKey)
	if _, err := f.db.AuthenticateAccessToken(ctx, store.HashPAT(secret.Token)); err != nil {
		t.Fatalf("new PAT lost its authorization: %v", err)
	}
}

func TestBulkRevocationPreservesApprovalsFromNewAuthorization(t *testing.T) {
	for _, scope := range []string{"global", "user"} {
		t.Run(scope, func(t *testing.T) {
			f := newFixture(t)
			f.create(t, "pc", "Test device")
			ctx := t.Context()
			testutil.NoError(t, f.db.SetToolPolicies(ctx, "pc", map[string]string{"run_command": "ask"}))
			before := f.beginCall(t, f.issueGrant(t, "before", true), "old request")
			defer before.cancel()
			waitPending(t, f.queue, 1)
			var impact store.TokenRevocation
			var err error
			if scope == "global" {
				impact, err = f.db.RevokeAllWithImpact(ctx)
			} else {
				u, userErr := f.db.UserByProxyUsername(ctx, "alice")
				testutil.NoError(t, userErr)
				impact, err = f.db.RevokeUserTokensForActor(ctx, store.Actor{
					UserID: u.ID, ProxyUsername: "alice", SessionEpoch: u.SessionEpoch, ProxyReauthConfirmed: true,
				})
			}
			testutil.NoError(t, err)
			after := f.beginCall(t, f.issueGrant(t, "after", true), "new request")
			defer after.cancel()
			waitPending(t, f.queue, 2)
			f.queue.CancelRevoked(impact)
			awaitCall(t, before, true)
			waitPending(t, f.queue, 1)
			pending := f.queue.PendingAudit()
			if len(pending) != 1 {
				t.Fatalf("pending approvals = %d after revocation", len(pending))
			}
			requireStatus(t, f.json(http.MethodPost, "/api/approvals/"+pending[0].ID+"/resolve", map[string]string{"decision": "approve"}), http.StatusOK)
			awaitCall(t, after, false)
		})
	}
}

type gatedBulkJobInvalidation struct {
	*jobs.Service
	entered, release chan struct{}
}

func (g *gatedBulkJobInvalidation) wait(ctx context.Context) error {
	close(g.entered)
	select {
	case <-g.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gatedBulkJobInvalidation) InvalidateSnapshots(ctx context.Context, jobs []store.Job) error {
	if err := g.wait(ctx); err != nil {
		return err
	}
	return g.Service.InvalidateSnapshots(ctx, jobs)
}

func TestBulkCleanupPreservesJobsSubmittedAfterCommit(t *testing.T) {
	for _, action := range []string{"pause", "revoke-all", "revoke-user"} {
		t.Run(action, func(t *testing.T) {
			f := newFixture(t)
			f.create(t, "pc", "Test device")
			grant := f.issueGrant(t, "before", true)
			old := createConsoleJob(t, f, grant, "pc", "read_file", "job_before")
			gate := &gatedBulkJobInvalidation{Service: jobs.NewService(f.db, nil, jobs.Config{}),
				entered: make(chan struct{}), release: make(chan struct{}),
			}
			defer func() {
				select {
				case <-gate.release:
				default:
					close(gate.release)
				}
			}()
			attachJobs(t, f, gate)
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			response := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				switch action {
				case "pause":
					response <- f.json(http.MethodPut, "/api/admin/maintenance/paused", map[string]bool{"paused": true})
				case "revoke-all":
					response <- f.json(http.MethodPost, "/api/admin/maintenance/revoke-all", struct{}{}, confirmReauth)
				case "revoke-user":
					response <- f.json(http.MethodPost, "/api/account/tokens/revoke-all", struct{}{}, confirmReauth)
				}
			}()
			select {
			case <-gate.entered:
			case w := <-response:
				t.Fatalf("mutation completed before job cleanup: %d %s", w.Code, w.Body.String())
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if action == "pause" {
				requireStatus(t, f.json(http.MethodPut, "/api/admin/maintenance/paused", map[string]bool{"paused": false}), http.StatusOK)
			} else {
				grant = f.issueGrant(t, "after", true)
			}
			newJob := createConsoleJob(t, f, grant, "pc", "read_file", "job_after")
			close(gate.release)
			select {
			case w := <-response:
				requireStatus(t, w, http.StatusOK)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			old, err := f.db.GetJob(ctx, old.ID, false)
			if err != nil || old.Status != store.JobCancelled {
				t.Fatalf("job before commit: status = %s, err = %v", old.Status, err)
			}
			newJob, err = f.db.GetJob(ctx, newJob.ID, false)
			if err != nil || newJob.Status != store.JobQueued {
				t.Fatalf("job after commit: status = %s, err = %v", newJob.Status, err)
			}
		})
	}
}
