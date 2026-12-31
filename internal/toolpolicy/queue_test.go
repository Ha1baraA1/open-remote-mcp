package toolpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func awaitPending(t *testing.T, q *HumanQueue, count int) []Pending {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pending := q.PendingAudit(); len(pending) == count {
			return pending
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("approval count = %d, want %d", len(q.PendingAudit()), count)
	return nil
}

func awaitDecision(t *testing.T, done <-chan string, want string) {
	t.Helper()
	select {
	case got := <-done:
		testutil.Requiref(t, got == want, "approval decision = %q, want %q", got, want)
	case <-time.After(2 * time.Second):
		t.Fatal("approval did not finish")
	}
}

func waitForTest(q *HumanQueue, ctx context.Context, request Pending) string {
	call := routedCall{
		target:   device.ResolvedTarget{DeviceID: request.DeviceID, OwnerUserID: request.OwnerUserID},
		request:  device.ExecRequest{Name: request.ToolName, Args: request.Args},
		identity: device.CallInfo{OwnerUserID: request.OwnerUserID, GrantID: request.GrantID},
	}
	ctx = q.track(ctx, &call)
	defer q.finish(&call)
	e, status := q.reserve(ctx, &call, store.Approval{HumanTimeoutSeconds: 1})
	if status != "" {
		return status
	}
	defer q.complete(e, nil)
	return q.wait(ctx, &call, e).status
}

func enqueue(q *HumanQueue, ctx context.Context, request Pending) <-chan string {
	if request.OwnerUserID == "" {
		request.OwnerUserID = "test-user"
	}
	done := make(chan string, 1)
	go func() { done <- waitForTest(q, ctx, request) }()
	return done
}

func resolveApprovalForTest(q *HumanQueue, id string, approve bool) bool {
	_, ok := q.ResolvePendingForUser(context.Background(), "test-user", id, approve)
	return ok
}

func TestRouterBindsApprovedArgumentsAndConsumesDecisionOnce(t *testing.T) {
	router, next, q, target := testRouter(t, ModeAsk)
	args := json.RawMessage(`{"command":"printf secret"}`)
	done := callAsync(identityContext(t.Context()), router, target, device.ExecRequest{Name: "run_command", Args: args})
	awaitPending(t, q, 1)
	pending := q.PendingPreviewForUser("user", 64)
	args[0] = '['
	pending[0].Args[0] = '['
	testutil.Require(t, q.PendingPreviewForUser("user", 64)[0].Args[0] == '{', "approval arguments share memory with a caller")
	resolveHumanApproval(t, q, pending[0], true)
	if _, ok := q.ResolvePendingForUser(t.Context(), "user", pending[0].ID, true); ok {
		t.Fatal("approval was not consumed exactly once")
	}
	if result := awaitCall(t, done); result.IsError || len(next.calls()) != 1 || next.calls()[0].args[0] != '{' {
		t.Fatal("dispatch used different arguments than the approval preview")
	}
	awaitPending(t, q, 0)
}

func TestRouterKeepsRevisionThroughHumanApproval(t *testing.T) {
	router, next, q, target := testRouter(t, ModeAsk)
	edits := `[{"old_text":"x","new_text":"` + strings.Repeat("<p>&</p>", 3500) + `"},{"old_text":"y","new_text":"z"}]`
	original := `{"path":"a",` + reviewRevisionArg + `,"edits":` + edits + `}`
	args := json.RawMessage(original)
	done := callAsync(identityContext(t.Context()), router, target, device.ExecRequest{Name: device.ToolEditFile, Args: args})
	awaitPending(t, q, 1)
	pending := q.PendingPreviewForUser("user", maxApprovalArgsPreview)[0]
	if pending.ArgsTruncated || pending.ArgsBytes != len(original) ||
		string(pending.Args) != `{"condition":"if_revision","edits":`+edits+`,"path":"a"}` {
		t.Fatalf("file preview lost the edits or condition: truncated=%t bytes=%d", pending.ArgsTruncated, len(pending.Args))
	}
	args[strings.Index(original, "r1.")+3] = 'B'
	resolveHumanApproval(t, q, pending, true)
	if result := awaitCall(t, done); result.IsError || len(next.calls()) != 1 || string(next.calls()[0].args) != original {
		t.Fatal("approval did not dispatch the original file revision exactly once")
	}
}

func TestQueueCancellationExpiryAndLimits(t *testing.T) {
	q := NewHumanQueue(nil)
	q.limit = 1
	defer q.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := enqueue(q, ctx, Pending{GrantID: "a"})
	id := awaitPending(t, q, 1)[0].ID
	if got := waitForTest(q, context.Background(), Pending{OwnerUserID: "test-user"}); got != "busy" {
		t.Fatalf("capacity did not reject call: %q", got)
	}
	cancel()
	testutil.Require(t, !resolveApprovalForTest(q, id, true), "approved a cancelled call")
	awaitDecision(t, done, "cancelled")
	awaitPending(t, q, 0)
	expiring := enqueue(q, context.Background(), Pending{})
	id = awaitPending(t, q, 1)[0].ID
	awaitDecision(t, expiring, "approval_timeout")
	testutil.Require(t, !resolveApprovalForTest(q, id, true), "approved an expired call")
	awaitPending(t, q, 0)
}

func TestQueueSelectiveCancellationAndClose(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	a := enqueue(q, context.Background(), Pending{DeviceID: "pc", GrantID: "a"})
	b := enqueue(q, context.Background(), Pending{DeviceID: "nas", GrantID: "b"})
	awaitPending(t, q, 2)
	q.CancelGrant("a")
	awaitDecision(t, a, "denied")
	remaining := awaitPending(t, q, 1)
	testutil.Require(t, remaining[0].GrantID == "b", "grant cancellation affected an unrelated call")
	q.CancelDevice("nas")
	awaitDecision(t, b, "denied")
	c := enqueue(q, context.Background(), Pending{GrantID: "c"})
	awaitPending(t, q, 1)
	q.CancelAll()
	awaitDecision(t, c, "denied")
	d := enqueue(q, context.Background(), Pending{})
	awaitPending(t, q, 1)
	q.Close()
	awaitDecision(t, d, "denied")
	if got := waitForTest(q, context.Background(), Pending{OwnerUserID: "test-user"}); got != "denied" {
		t.Fatalf("closed queue accepted a request: %q", got)
	}
}

func TestQueueNotifiesOwnerOnPendingChanges(t *testing.T) {
	for _, approve := range []bool{true, false} {
		name := "resolve"
		if !approve {
			name = "cancel"
		}
		t.Run(name, func(t *testing.T) {
			type event struct {
				owner        string
				delta, count int
			}
			events := make(chan event, 2)
			q := NewHumanQueue(func(owner string, pending, delta int) {
				events <- event{owner: owner, delta: delta, count: pending}
			})
			defer q.Close()
			wantEvent := func(want event) {
				t.Helper()
				select {
				case got := <-events:
					testutil.Requiref(t, got == want, "pending event = %+v, want %+v", got, want)
				case <-time.After(time.Second):
					t.Fatal("pending event did not arrive")
				}
			}
			done := enqueue(q, t.Context(), Pending{OwnerUserID: "owner", Args: json.RawMessage(`{"path":"notes.txt"}`)})
			wantEvent(event{owner: "owner", delta: 1, count: 1})
			if approve {
				id := q.PendingAudit()[0].ID
				if _, ok := q.ResolvePendingForUser(t.Context(), "owner", id, true); !ok {
					t.Fatal("approval could not be resolved")
				}
				awaitDecision(t, done, "approved")
			} else {
				q.CancelUser("owner")
				awaitDecision(t, done, "denied")
			}
			wantEvent(event{owner: "owner", delta: -1, count: 0})
			select {
			case got := <-events:
				t.Fatalf("unexpected pending event: %+v", got)
			default:
			}
		})
	}
}

func TestQueueUserViewsAndResolutionAreIsolated(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	a := enqueue(q, context.Background(), Pending{OwnerUserID: "user-a", DeviceID: "pc-a", Args: json.RawMessage(`{"secret":"a"}`)})
	b := enqueue(q, context.Background(), Pending{OwnerUserID: "user-b", DeviceID: "pc-b", Args: json.RawMessage(`{"secret":"b"}`)})
	awaitPending(t, q, 2)

	testutil.Require(t, q.PendingCountForUser("") == 0 && len(q.PendingPreviewForUser("", 0)) == 0, "empty user ID exposed approvals")
	items := q.PendingPreviewForUser("user-a", 64)
	if q.PendingCountForUser("user-a") != 1 || len(items) != 1 || items[0].OwnerUserID != "user-a" || items[0].DeviceID != "pc-a" {
		t.Fatalf("incorrect user view: %+v", items)
	}
	if _, ok := q.ResolvePendingForUser(context.Background(), "user-b", items[0].ID, true); ok {
		t.Fatal("another user resolved the approval")
	}
	if _, ok := q.ResolvePendingForUser(context.Background(), "", items[0].ID, true); ok {
		t.Fatal("empty user ID resolved the approval")
	}
	testutil.Require(t, q.PendingCountForUser("user-a") == 1, "unauthorized resolution consumed the approval")
	audit := q.PendingAudit()
	if len(audit) != 2 {
		t.Fatalf("audit count = %d, want 2", len(audit))
	}
	for _, item := range audit {
		if item.Args != nil || item.ArgsBytes == 0 || !item.ArgsTruncated || item.OwnerUserID == "" {
			t.Fatalf("audit exposed arguments or lost metadata: %+v", item)
		}
	}
	resolved, ok := q.ResolvePendingForUser(context.Background(), "user-a", items[0].ID, true)
	testutil.Requiref(t, ok && resolved.OwnerUserID == "user-a" && resolved.Args == nil, "owner could not resolve approval: %+v, %v", resolved, ok)
	awaitDecision(t, a, "approved")
	q.CancelUser("user-b")
	awaitDecision(t, b, "denied")
}

func TestQueueUserBudgetsAreIndependentAndReclaimed(t *testing.T) {
	for _, test := range []struct {
		name          string
		userLimit     int
		userByteLimit int
		firstArgs     string
		secondArgs    string
	}{
		{name: "count", userLimit: 1, userByteLimit: 16, firstArgs: "a", secondArgs: "b"},
		{name: "bytes", userLimit: 4, userByteLimit: 4, firstArgs: "abc", secondArgs: "de"},
	} {
		t.Run(test.name, func(t *testing.T) {
			q := NewHumanQueue(nil)
			q.userLimit, q.userByteLimit = test.userLimit, test.userByteLimit
			defer q.Close()
			a := enqueue(q, context.Background(), Pending{OwnerUserID: "user-a", Args: json.RawMessage(test.firstArgs)})
			awaitPending(t, q, 1)
			if got := waitForTest(q, context.Background(), Pending{OwnerUserID: "user-a", Args: json.RawMessage(test.secondArgs)}); got != "busy" {
				t.Fatalf("user quota accepted additional request: %q", got)
			}
			b := enqueue(q, context.Background(), Pending{OwnerUserID: "user-b", Args: json.RawMessage(test.firstArgs)})
			awaitPending(t, q, 2)
			q.CancelUser("user-a")
			awaitDecision(t, a, "denied")
			reused := enqueue(q, context.Background(), Pending{OwnerUserID: "user-a", Args: json.RawMessage(test.secondArgs)})
			awaitPending(t, q, 2)
			q.CancelAll()
			awaitDecision(t, b, "denied")
			awaitDecision(t, reused, "denied")
		})
	}
}

// pausePolicyUpdate returns once the policy callback has the snapshot, before it commits.
func pausePolicyUpdate(t *testing.T, q *HumanQueue, update func([]Pending) ([]string, error)) (func(), <-chan error) {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	t.Cleanup(resume)
	done := make(chan error, 1)
	go func() {
		done <- q.UpdatePolicies(t.Context(), "pc", map[string]string{"run_command": "deny"}, func(items []Pending) ([]string, error) {
			close(started)
			<-release
			if update != nil {
				return update(items)
			}
			return nil, nil
		})
	}()
	<-started
	return resume, done
}

func TestPolicyUpdateSerializesApprovalResolution(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	done := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "run_command", Args: json.RawMessage(`{"private":true}`)})
	id := awaitPending(t, q, 1)[0].ID
	release, updated := pausePolicyUpdate(t, q, func(pending []Pending) ([]string, error) {
		if len(pending) != 1 || pending[0].ID != id || len(pending[0].Args) != 0 {
			return nil, errors.New("incorrect policy update metadata")
		}
		return []string{id}, nil
	})
	resolved := make(chan bool, 1)
	go func() { resolved <- resolveApprovalForTest(q, id, true) }()
	release()
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
	testutil.Require(t, !<-resolved, "approval resolved after its policy changed")
	awaitDecision(t, done, "denied")
}

func TestPolicyUpdateDoesNotBlockUnrelatedQueueWork(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	a := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "run_command"})
	b := enqueue(q, context.Background(), Pending{DeviceID: "nas", ToolName: "read_file"})
	pending := awaitPending(t, q, 2)
	ids := make(map[string]string)
	for _, p := range pending {
		ids[p.DeviceID] = p.ID
	}
	resume, updated := pausePolicyUpdate(t, q, func(got []Pending) ([]string, error) {
		if len(got) != 1 || got[0].ID != ids["pc"] {
			return nil, errors.New("wrong policy update snapshot")
		}
		return []string{ids["pc"]}, nil
	})

	unrelated := make(chan bool, 1)
	go func() {
		ok := q.PendingCount() == 2 && resolveApprovalForTest(q, ids["nas"], true)
		q.CancelDevice("other")
		q.CancelGrant("other")
		unrelated <- ok
	}()
	select {
	case ok := <-unrelated:
		testutil.Require(t, ok, "unrelated queue operations returned wrong results")
	case <-time.After(time.Second):
		t.Fatal("unrelated queue operations blocked on policy I/O")
	}
	awaitDecision(t, b, "approved")

	resolveStarted, resolved := make(chan struct{}), make(chan bool, 1)
	go func() {
		close(resolveStarted)
		resolved <- resolveApprovalForTest(q, ids["pc"], true)
	}()
	<-resolveStarted
	select {
	case <-resolved:
		t.Fatal("approval resolved while its policy was being updated")
	case <-time.After(20 * time.Millisecond):
	}
	resume()
	if err := <-updated; err != nil {
		t.Fatal(err)
	}
	testutil.Require(t, !<-resolved, "approval succeeded after its effective policy changed")
	awaitDecision(t, a, "denied")
}

func TestFailedPolicyUpdatePreservesApprovals(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	done := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "run_command"})
	id := awaitPending(t, q, 1)[0].ID
	resume, updated := pausePolicyUpdate(t, q, func([]Pending) ([]string, error) {
		return nil, errors.New("write failed")
	})
	resolved := make(chan bool, 1)
	go func() { resolved <- resolveApprovalForTest(q, id, true) }()
	resume()
	testutil.Require(t, <-updated != nil, "failed write reported success")
	testutil.Require(t, <-resolved, "failed write invalidated the pending approval")
	awaitDecision(t, done, "approved")
}

func TestPolicyUpdateWaitingForWriterHonorsCancellation(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	resume, first := pausePolicyUpdate(t, q, nil)
	ctx, cancel := context.WithCancel(context.Background())
	attempted, callback := make(chan struct{}), make(chan struct{}, 1)
	second := make(chan error, 1)
	go func() {
		close(attempted)
		second <- q.UpdatePolicies(ctx, "pc", map[string]string{"run_command": "ask"}, func([]Pending) ([]string, error) {
			callback <- struct{}{}
			return nil, nil
		})
	}()
	<-attempted
	cancel()
	select {
	case err := <-second:
		testutil.Requiref(t, errors.Is(err, context.Canceled), "cancelled policy update returned %v", err)
	case <-time.After(time.Second):
		t.Fatal("cancelled policy update waited for an unrelated writer")
	}
	select {
	case <-callback:
		t.Fatal("cancelled policy update ran its callback")
	default:
	}
	resume()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

func TestPolicyUpdateDoesNotDelayCancellationOrClose(t *testing.T) {
	for _, cancel := range []struct {
		name string
		run  func(*HumanQueue)
	}{
		{"device", func(q *HumanQueue) { q.CancelDevice("pc") }},
		{"user", func(q *HumanQueue) { q.CancelUser("test-user") }},
		{"close", (*HumanQueue).Close},
	} {
		t.Run(cancel.name, func(t *testing.T) {
			q := NewHumanQueue(nil)
			defer q.Close()
			done := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "run_command"})
			id := awaitPending(t, q, 1)[0].ID
			resume, updated := pausePolicyUpdate(t, q, nil)
			resolved := make(chan bool, 1)
			go func() { resolved <- resolveApprovalForTest(q, id, true) }()
			cancel.run(q)
			select {
			case ok := <-resolved:
				testutil.Require(t, !ok, "cancelled approval succeeded")
			case <-time.After(time.Second):
				t.Fatal("cancellation waited on policy I/O")
			}
			awaitDecision(t, done, "denied")
			resume()
			if err := <-updated; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCloseReleasesWaitBeforeEnqueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewHumanQueue(nil)
		resume, updated := pausePolicyUpdate(t, q, nil)
		defer resume()
		done := enqueue(q, t.Context(), Pending{DeviceID: "pc", ToolName: "run_command"})
		synctest.Wait()
		q.Close()
		awaitDecision(t, done, "denied")
		resume()
		if err := <-updated; err != nil {
			t.Fatal(err)
		}
	})
}

func TestPolicyUpdateResolutionHonorsCallerCancellation(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	done := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "run_command"})
	id := awaitPending(t, q, 1)[0].ID
	resume, updated := pausePolicyUpdate(t, q, func([]Pending) ([]string, error) {
		return nil, errors.New("write failed")
	})
	ctx, cancel := context.WithCancel(context.Background())
	resolved := make(chan bool, 1)
	go func() {
		_, ok := q.ResolvePendingForUser(ctx, "test-user", id, true)
		resolved <- ok
	}()
	cancel()
	select {
	case ok := <-resolved:
		testutil.Require(t, !ok, "cancelled resolution succeeded")
	case <-time.After(time.Second):
		t.Fatal("cancelled resolution waited on policy I/O")
	}
	testutil.Require(t, q.PendingCount() == 1, "cancelled resolution consumed the approval")
	resume()
	testutil.Require(t, <-updated != nil, "failed write reported success")
	testutil.Require(t, resolveApprovalForTest(q, id, true), "approval did not survive failed update and cancelled resolution")
	awaitDecision(t, done, "approved")
}

func TestQueueAggregateByteBudgetIsReclaimed(t *testing.T) {
	q := NewHumanQueue(nil)
	q.byteLimit = 512 << 10
	defer q.Close()
	large := json.RawMessage(bytes.Repeat([]byte{'x'}, q.byteLimit/4))
	var decisions []<-chan string
	for i := range 4 {
		decisions = append(decisions, enqueue(q, context.Background(), Pending{Args: large}))
		awaitPending(t, q, i+1)
	}
	if got := waitForTest(q, context.Background(), Pending{OwnerUserID: "test-user", Args: json.RawMessage(`{}`)}); got != "busy" {
		t.Fatalf("aggregate argument budget accepted extra bytes: %q", got)
	}
	first := q.PendingAudit()[0]
	testutil.Require(t, resolveApprovalForTest(q, first.ID, false), "could not reject a pending request")
	extra := enqueue(q, context.Background(), Pending{Args: json.RawMessage(`{}`)})
	awaitPending(t, q, 4)
	q.CancelAll()
	for _, done := range append(decisions, extra) {
		awaitDecision(t, done, "denied")
	}
	q.mu.Lock()
	used := q.bytes
	q.mu.Unlock()
	testutil.Requiref(t, used == 0, "argument budget leaked %d bytes", used)
}

func TestQueueAcceptsLargeArgumentsAndRejectsOversizedItem(t *testing.T) {
	args, err := json.Marshal(map[string]string{"content": string(bytes.Repeat([]byte{'<'}, 1<<20))})
	testutil.NoError(t, err)
	if len(args) <= 4<<20 {
		t.Fatal("fixture must exceed the old per-request limit after JSON escaping")
	}
	// Previewing a large payload under -race must not consume the approval deadline.
	synctest.Test(t, func(t *testing.T) {
		q := NewHumanQueue(nil)
		defer q.Close()
		done := enqueue(q, t.Context(), Pending{DeviceID: "pc", ToolName: "write_file", Args: args})
		synctest.Wait()
		pending := q.PendingPreviewForUser("test-user", len(args))
		testutil.Require(t, len(pending) == 1, "large request missing from approval queue")
		testutil.Require(t, bytes.Equal(pending[0].Args, args), "large arguments changed in preview")
		testutil.Require(t, resolveApprovalForTest(q, pending[0].ID, true), "could not approve large request")
		awaitDecision(t, done, "approved")
	})

	small := NewHumanQueue(nil)
	small.argumentLimit = 8
	defer small.Close()
	if got := waitForTest(small, context.Background(), Pending{OwnerUserID: "test-user", Args: json.RawMessage(`{"a":123}`)}); got != "denied" {
		t.Fatalf("oversized approval item was accepted: %q", got)
	}
}

func TestQueuePendingPreviewTruncatesOnUTF8Boundary(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	// Multi-byte UTF-8 payload exceeding the preview limit while keeping small fields intact.
	args := json.RawMessage(`{"content":"` + string(bytes.Repeat([]byte("汉"), 200)) + `","path":"notes.txt"}`)
	done := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "write_file", Args: args})
	awaitPending(t, q, 1)

	preview := q.PendingPreviewForUser("test-user", 256)
	if len(preview) != 1 {
		t.Fatalf("expected 1 preview item, got %d", len(preview))
	}
	if !preview[0].ArgsTruncated || preview[0].ArgsBytes != len(args) {
		t.Fatalf("unexpected preview metadata: truncated=%v bytes=%d want=%d", preview[0].ArgsTruncated, preview[0].ArgsBytes, len(args))
	}
	var decoded struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(preview[0].Args, &decoded); err != nil {
		t.Fatalf("preview is not valid JSON: %v (%s)", err, preview[0].Args)
	}
	if decoded.Path != "notes.txt" || len(decoded.Content) >= len(args) {
		t.Fatalf("preview did not preserve path or truncate content: path=%q contentLen=%d", decoded.Path, len(decoded.Content))
	}
	q.CancelAll()
	awaitDecision(t, done, "denied")
}

func TestQueuePendingPreviewBoundsManyFields(t *testing.T) {
	q := NewHumanQueue(nil)
	defer q.Close()
	fields := map[string]any{"path": "notes.txt"}
	for i := range 80 {
		fields[fmt.Sprintf("field-%02d", i)] = strings.Repeat("x", 100)
	}
	args, err := json.Marshal(fields)
	testutil.NoError(t, err)
	done := enqueue(q, context.Background(), Pending{DeviceID: "pc", ToolName: "write_file", Args: args})
	awaitPending(t, q, 1)
	preview := q.PendingPreviewForUser("test-user", 128)
	if len(preview) != 1 || !preview[0].ArgsTruncated || preview[0].ArgsBytes != len(args) || len(preview[0].Args) > 128 || !json.Valid(preview[0].Args) {
		t.Fatalf("invalid bounded preview: %+v", preview)
	}
	q.CancelAll()
	awaitDecision(t, done, "denied")
}
