package toolpolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

type approvalStoreStub struct {
	pending func(string) ([]ApprovalItem, error)
	count   func(string) (int, error)
	resolve func(string, string, bool, ApprovalSource) error
	audit   func() ([]ApprovalItem, error)
}

func TestApprovalHubRechecksConsoleActorAfterPolicyWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewHumanQueue(nil)
		defer q.Close()
		enqueue(q, t.Context(), Pending{OwnerUserID: "alice", DeviceID: "pc", ToolName: "read_file"})
		id := awaitPending(t, q, 1)[0].ID
		entered, release := make(chan struct{}), make(chan struct{})
		updateDone := make(chan error, 1)
		hub := NewApprovalHub(q, nil)
		calls := 0
		check := func(context.Context, store.Actor) error {
			calls++
			if calls > 1 {
				return store.ErrInvalid
			}
			go func() {
				updateDone <- q.UpdatePolicies(t.Context(), "pc", map[string]string{"read_file": "ask"}, func([]Pending) ([]string, error) {
					close(entered)
					<-release
					return nil, nil
				})
			}()
			<-entered
			return nil
		}
		done := make(chan error, 1)
		go func() {
			_, err := hub.ResolveForActor(t.Context(), check, store.Actor{UserID: "alice"}, id, true)
			done <- err
		}()
		<-entered
		synctest.Wait()
		close(release)
		if err := <-updateDone; err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, store.ErrInvalid) || calls != 2 || q.PendingCountForUser("alice") != 1 {
			t.Fatalf("stale actor consumed approval or skipped recheck: check calls=%d, error=%v", calls, err)
		}
	})
}

func (s approvalStoreStub) PendingForUser(_ context.Context, userID string) ([]ApprovalItem, error) {
	return s.pending(userID)
}

func (s approvalStoreStub) PendingCountForUser(_ context.Context, userID string) (int, error) {
	return s.count(userID)
}

func (s approvalStoreStub) ResolveApproval(_ context.Context, userID, id string, approve bool, source ApprovalSource) error {
	return s.resolve(userID, id, approve, source)
}

func (s approvalStoreStub) ResolveApprovalForActor(_ context.Context, actor store.Actor, id string, approve bool, source ApprovalSource) (ApprovalItem, error) {
	err := s.resolve(actor.UserID, id, approve, source)
	return ApprovalItem{ID: id, OwnerUserID: actor.UserID, Mode: "async"}, err
}

func (s approvalStoreStub) ListPendingAudit(context.Context) ([]ApprovalItem, error) {
	return s.audit()
}

func TestApprovalHubListsAndCountsByOwner(t *testing.T) {
	const previewBudget = 64 << 10
	q := NewHumanQueue(nil)
	t.Cleanup(q.Close)
	args := json.RawMessage(`{"content":"` + strings.Repeat("字", previewBudget) + `","path":"report.txt"}`)
	enqueue(q, t.Context(), Pending{OwnerUserID: "alice", ToolName: "write_file", Args: args})
	enqueue(q, t.Context(), Pending{OwnerUserID: "bob", ToolName: "read_file"})
	pending := awaitPending(t, q, 2)
	firstExpiry := pending[0].ExpiresAt.Add(-time.Second)
	lastExpiry := pending[1].ExpiresAt.Add(time.Second)
	async := approvalStoreStub{
		pending: func(userID string) ([]ApprovalItem, error) {
			testutil.Requiref(t, userID == "alice", "pending query owner = %q", userID)
			return []ApprovalItem{
				{ID: "job_later", OwnerUserID: userID, ExpiresAt: lastExpiry},
				{ID: "job_earlier", OwnerUserID: userID, ExpiresAt: firstExpiry, Args: json.RawMessage(`{"path":"earlier.txt"}`)},
				{ID: "job_other", OwnerUserID: "bob", ExpiresAt: firstExpiry},
			}, nil
		},
		count: func(userID string) (int, error) {
			testutil.Requiref(t, userID == "alice", "count query owner = %q", userID)
			return 2, nil
		},
	}
	hub := NewApprovalHub(q, async)
	items, err := hub.ListForUser(t.Context(), "alice")
	if err != nil || len(items) != 3 || items[0].ID != "job_earlier" || items[2].ID != "job_later" {
		t.Fatalf("approval order or count = %d (%v)", len(items), err)
	}
	for i, mode := range []string{"async", "sync", "async"} {
		if items[i].Mode != mode || items[i].OwnerUserID != "alice" {
			t.Fatalf("approval %d has mode %q and owner %q", i, items[i].Mode, items[i].OwnerUserID)
		}
	}
	testutil.Require(t, string(items[0].Args) == `{"path":"earlier.txt"}`, "async approval preview was lost")
	preview := items[1]
	var fields struct{ Path string }
	if err := json.Unmarshal(preview.Args, &fields); err != nil || fields.Path != "report.txt" ||
		len(preview.Args) > previewBudget || !preview.ArgsTruncated || preview.ArgsBytes != int64(len(args)) {
		t.Fatalf("bounded preview lost required fields, bytes = %d, path = %q, err = %v", len(preview.Args), fields.Path, err)
	}
	if count, err := hub.CountForUser(t.Context(), "alice"); err != nil || count != 3 {
		t.Fatalf("pending count = %d, err = %v", count, err)
	}
	if _, err := hub.ListForUser(t.Context(), ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty owner list err = %v", err)
	}
}

func TestApprovalHubAuditReadsMetadataOnly(t *testing.T) {
	q := NewHumanQueue(nil)
	t.Cleanup(q.Close)
	enqueue(q, t.Context(), Pending{OwnerUserID: "alice", Args: json.RawMessage(`{"path":"private"}`)})
	pending := awaitPending(t, q, 1)
	hub := NewApprovalHub(q, approvalStoreStub{
		audit: func() ([]ApprovalItem, error) {
			return []ApprovalItem{{
				ID: "job_audit", OwnerUserID: "bob", ExpiresAt: pending[0].ExpiresAt.Add(-time.Second),
				Args: json.RawMessage(`{"path":"accidentally returned"}`),
			}}, nil
		},
	})
	items, err := hub.ListAudit(t.Context())
	if err != nil || len(items) != 2 || items[0].Mode != "async" || items[0].OwnerUserID != "bob" ||
		items[1].Mode != "sync" || items[1].OwnerUserID != "alice" {
		t.Fatalf("audit count = %d, err = %v", len(items), err)
	}
	for _, item := range items {
		if item.Args != nil {
			t.Fatalf("audit contained arguments for %s", item.ID)
		}
	}
}

func TestApprovalHubResolveChecksOwnerAndJobID(t *testing.T) {
	q := NewHumanQueue(nil)
	t.Cleanup(q.Close)
	done := enqueue(q, t.Context(), Pending{OwnerUserID: "alice"})
	id := awaitPending(t, q, 1)[0].ID
	var jobCalls int
	hub := NewApprovalHub(q, approvalStoreStub{
		resolve: func(userID, jobID string, approve bool, source ApprovalSource) error {
			jobCalls++
			if jobID != "job_valid" || approve || source != ApprovalHuman {
				t.Fatalf("unexpected job decision for %q, approve = %t, source = %q", jobID, approve, source)
			}
			if userID != "alice" {
				return fmt.Errorf("job unavailable: %w", store.ErrDenied)
			}
			return nil
		},
	})
	ctx := t.Context()
	if err := hub.ResolveForUser(ctx, "bob", id, true); err != store.ErrNotFound {
		t.Fatalf("foreign sync decision err = %v", err)
	}
	if err := hub.ResolveForUser(ctx, "alice", id, true); err != nil {
		t.Fatalf("owner sync decision err = %v", err)
	}
	awaitDecision(t, done, "approved")
	if err := hub.ResolveForUser(ctx, "alice", id, true); err != store.ErrNotFound {
		t.Fatalf("consumed sync decision err = %v", err)
	}
	if err := hub.ResolveForUser(ctx, "alice", "job_", false); err != store.ErrNotFound || jobCalls != 0 {
		t.Fatalf("invalid job ID err = %v, job calls = %d", err, jobCalls)
	}
	if err := hub.ResolveForUser(ctx, "bob", "job_valid", false); err != store.ErrNotFound {
		t.Fatalf("foreign job decision err = %v", err)
	}
	if err := hub.ResolveForUser(ctx, "alice", "job_valid", false); err != nil || jobCalls != 2 {
		t.Fatalf("owner job decision err = %v, job calls = %d", err, jobCalls)
	}
}
