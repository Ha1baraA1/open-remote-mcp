package jobs

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/toolpolicy"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/hub"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

type testTransport struct {
	mu       sync.Mutex
	hash     string
	owner    string
	online   bool
	frames   []string
	prepared chan struct{}
	release  chan struct{}
}

func (t *testTransport) IsOnline(id string) bool {
	return id == "pc" && t.online
}
func (t *testTransport) StartJob(ctx context.Context, target device.ResolvedTarget, _ string, _ int, prepare func(context.Context) (hub.JobStart, error), _ func(context.Context, hub.JobStartFailure) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.online {
		return hub.ErrJobOffline
	}
	if target.OwnerUserID != t.owner || target.TokenHash != t.hash {
		return hub.ErrJobCredentialChanged
	}
	job, err := prepare(ctx)
	if err != nil {
		return err
	}
	if t.prepared != nil {
		close(t.prepared)
		<-t.release
	}
	t.frames = append(t.frames, "start:"+job.ID)
	return nil
}
func (t *testTransport) CancelJob(ctx context.Context, id, owner, jobID string, prepare func(context.Context) (bool, error)) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	send, err := prepare(ctx)
	if send && err == nil && t.online && owner == t.owner {
		t.frames = append(t.frames, "cancel:"+jobID)
	}
	return err
}
func (t *testTransport) WithJobDevice(ctx context.Context, id string, fn func(context.Context, device.Info, string, bool) error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.IsOnline(id) {
		return fn(ctx, device.Info{ID: id}, "", false)
	}
	return fn(ctx, device.Info{ID: id, OwnerUserID: t.owner, Online: true}, t.hash, true)
}
func (t *testTransport) snapshot() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.frames...)
}

// Hooks replace individual operations; unset hooks delegate to the embedded implementation.
type hookStore struct {
	jobStore
	createJob                func(context.Context, store.Job, store.JobCreateOptions) (store.Job, device.PolicyDecision, error)
	getJob                   func(context.Context, string, bool) (store.Job, error)
	getMCPJob                func(context.Context, string, bool, device.CallInfo) (store.Job, error)
	activeJobsWithPolicies   func(context.Context) ([]store.JobWithPolicy, error)
	evaluateToolCall         func(context.Context, device.ResolvedTarget, string, device.CallInfo) (device.PolicyDecision, error)
	startJob                 func(context.Context, string, string, int) (store.Job, error)
	terminateJob             func(context.Context, string, store.JobTermination) (store.Job, bool, error)
	completeJob              func(context.Context, string, store.JobCompletion) (store.Job, bool, error)
	terminateUnauthorizedJob func(context.Context, string, string, string, int64) (store.Job, bool, error)
	requeueUnsentJob         func(context.Context, string, int64, string) (store.Job, bool, error)
	pendingCountOwned        func(context.Context, string) (int, error)
}

func (db *hookStore) CreateJob(ctx context.Context, job store.Job, opts store.JobCreateOptions) (store.Job, device.PolicyDecision, error) {
	if db.createJob != nil {
		return db.createJob(ctx, job, opts)
	}
	return db.jobStore.CreateJob(ctx, job, opts)
}

func (db *hookStore) GetJob(ctx context.Context, id string, result bool) (store.Job, error) {
	if db.getJob != nil {
		return db.getJob(ctx, id, result)
	}
	return db.jobStore.GetJob(ctx, id, result)
}

func (db *hookStore) GetMCPJob(ctx context.Context, id string, result bool, call device.CallInfo) (store.Job, error) {
	if db.getMCPJob != nil {
		return db.getMCPJob(ctx, id, result, call)
	}
	return db.jobStore.GetMCPJob(ctx, id, result, call)
}

func (db *hookStore) ActiveJobsWithPolicies(ctx context.Context) ([]store.JobWithPolicy, error) {
	if db.activeJobsWithPolicies != nil {
		return db.activeJobsWithPolicies(ctx)
	}
	return db.jobStore.ActiveJobsWithPolicies(ctx)
}

func (db *hookStore) EvaluateToolCall(ctx context.Context, target device.ResolvedTarget, tool string, call device.CallInfo) (device.PolicyDecision, error) {
	if db.evaluateToolCall != nil {
		return db.evaluateToolCall(ctx, target, tool, call)
	}
	return db.jobStore.EvaluateToolCall(ctx, target, tool, call)
}

func (db *hookStore) StartJob(ctx context.Context, id, deviceID string, max int) (store.Job, error) {
	if db.startJob != nil {
		return db.startJob(ctx, id, deviceID, max)
	}
	return db.jobStore.StartJob(ctx, id, deviceID, max)
}

func (db *hookStore) TerminateJob(ctx context.Context, id string, termination store.JobTermination) (store.Job, bool, error) {
	if db.terminateJob != nil {
		return db.terminateJob(ctx, id, termination)
	}
	return db.jobStore.TerminateJob(ctx, id, termination)
}

func (db *hookStore) CompleteJob(ctx context.Context, id string, completion store.JobCompletion) (store.Job, bool, error) {
	if db.completeJob != nil {
		return db.completeJob(ctx, id, completion)
	}
	return db.jobStore.CompleteJob(ctx, id, completion)
}

func (db *hookStore) TerminateUnauthorizedJob(ctx context.Context, id, owner, grant string, revision int64) (store.Job, bool, error) {
	if db.terminateUnauthorizedJob != nil {
		return db.terminateUnauthorizedJob(ctx, id, owner, grant, revision)
	}
	return db.jobStore.TerminateUnauthorizedJob(ctx, id, owner, grant, revision)
}

func (db *hookStore) RequeueUnsentJob(ctx context.Context, id string, revision int64, claimID string) (store.Job, bool, error) {
	if db.requeueUnsentJob != nil {
		return db.requeueUnsentJob(ctx, id, revision, claimID)
	}
	return db.jobStore.RequeueUnsentJob(ctx, id, revision, claimID)
}

func (db *hookStore) PendingJobCountOwned(ctx context.Context, ownerID string) (int, error) {
	if db.pendingCountOwned != nil {
		return db.pendingCountOwned(ctx, ownerID)
	}
	return db.jobStore.PendingJobCountOwned(ctx, ownerID)
}

// Unset transport hooks delegate to Transport; a set hook handles the call itself.
type hookTransport struct {
	Transport
	startJob      func(context.Context, device.ResolvedTarget, string, int, func(context.Context) (hub.JobStart, error), func(context.Context, hub.JobStartFailure) error) error
	withJobDevice func(context.Context, string, func(context.Context, device.Info, string, bool) error) error
}

func (t *hookTransport) StartJob(ctx context.Context, target device.ResolvedTarget, tool string, max int, prepare func(context.Context) (hub.JobStart, error), failed func(context.Context, hub.JobStartFailure) error) error {
	if t.startJob != nil {
		return t.startJob(ctx, target, tool, max, prepare, failed)
	}
	return t.Transport.StartJob(ctx, target, tool, max, prepare, failed)
}

func (t *hookTransport) WithJobDevice(ctx context.Context, id string, fn func(context.Context, device.Info, string, bool) error) error {
	if t.withJobDevice != nil {
		return t.withJobDevice(ctx, id, fn)
	}
	return t.Transport.WithJobDevice(ctx, id, fn)
}

func testStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dsn := storetest.PostgresDSN(t)
	db, err := store.Open(t.Context(), dsn)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	seedJobStore(t, db)
	return db, dsn
}

func seedJobStore(t *testing.T, db *store.Store) {
	t.Helper()
	if _, err := db.BootstrapAdmin(context.Background(), store.User{Username: "subject", DisplayName: "Subject", PasswordHash: "test"}); err != nil {
		t.Fatal(err)
	}
	client := store.Client{ID: "client", Name: "Test", AuthMethod: "none", RedirectURIs: []string{"https://example.com/callback"}, GrantTypes: []string{"authorization_code", "refresh_token"}}
	testutil.NoError(t, db.Register(context.Background(), client, 10))
}

func testGrant(t *testing.T, db *store.Store, id string) context.Context {
	t.Helper()
	ctx := context.Background()
	u, err := db.UserByUsername(ctx, "subject")
	testutil.NoError(t, err)
	return testGrantForUser(t, db, u, id)
}

func testGrantForUser(t *testing.T, db *store.Store, u store.User, id string) context.Context {
	t.Helper()
	ctx := context.Background()
	token, _, err := db.CreateAccessToken(ctx, store.CreateAccessTokenInput{
		Name: id, OwnerUserID: u.ID, ExpectedUserEpoch: u.TokenEpoch, DeviceScope: device.AllDevicesScope(),
	})
	testutil.NoError(t, err)
	return device.WithCallInfo(ctx, device.CallInfo{ClientID: "pat:" + token.ID, GrantID: token.GrantID,
		AuthType: "pat", TokenEpoch: token.Epoch, OwnerUserID: u.ID, UserEpoch: token.UserEpoch,
		RequestID: "request", DeviceScope: token.DeviceScope})
}

func revokeTestGrant(t *testing.T, db *store.Store, ctx context.Context) {
	t.Helper()
	call := device.CallInfoFrom(ctx)
	if _, err := db.RevokeAccessTokenOwned(ctx, strings.TrimPrefix(call.ClientID, "pat:"), call.OwnerUserID); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (*Service, *store.Store, *testTransport, context.Context, string) {
	t.Helper()
	db, dsn := testStore(t)
	s, transport, ctx := fixtureWithDB(t, db)
	return s, db, transport, ctx, dsn
}

type testTargetKey struct{}

func fixtureWithDB(t *testing.T, db *store.Store) (*Service, *testTransport, context.Context) {
	t.Helper()
	ctx := testGrant(t, db, "grant-a")
	if _, err := db.CreateDeviceOwned(ctx, "pc", "test", device.CallInfoFrom(ctx).OwnerUserID); err != nil {
		t.Fatal(err)
	}
	target := resolveTarget(t, db, ctx, "pc")
	transport := &testTransport{hash: target.TokenHash, owner: target.OwnerUserID, online: true}
	s := NewService(db, transport, Config{MaxJobsPerDevice: 1, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return s, transport, context.WithValue(ctx, testTargetKey{}, target)
}

func resolveTarget(t *testing.T, db *store.Store, ctx context.Context, id string) device.ResolvedTarget {
	t.Helper()
	d, err := db.Device(ctx, id)
	testutil.NoError(t, err)
	return device.ResolvedTarget{DeviceID: id, OwnerUserID: d.OwnerUserID, TokenHash: d.TokenHash}
}

func fixtureTarget(ctx context.Context) device.ResolvedTarget {
	return ctx.Value(testTargetKey{}).(device.ResolvedTarget)
}

func submit(t *testing.T, s *Service, ctx context.Context, name string) View {
	t.Helper()
	v, err := s.Submit(ctx, fixtureTarget(ctx), name, json.RawMessage(`{"secret":"do-not-log"}`), 30, 0)
	testutil.NoError(t, err)
	return v
}

func submitAndDispatch(t *testing.T, s *Service, ctx context.Context, name string) store.Job {
	t.Helper()
	job := submit(t, s, ctx, name).Job
	if stop, err := s.dispatch(ctx, job); err != nil || stop {
		t.Fatalf("dispatch %s: stop=%v, err=%v", job.ID, stop, err)
	}
	return job
}

func assertArgsCleared(t *testing.T, dsn, id string) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	testutil.NoError(t, err)
	defer db.Close()
	var args, shape string
	testutil.NoError(t, db.QueryRow(`SELECT args_json, args_shape_json FROM tool_jobs WHERE job_id = $1`, id).Scan(&args, &shape))
	if args != "{}" || strings.Contains(shape, "secret") || !strings.Contains(shape, `"string":1`) {
		t.Fatalf("terminal arguments/shape: args=%q shape=%q", args, shape)
	}
}

func TestGrantIsolationApprovalAndPolicyRecheck(t *testing.T) {
	s, db, _, owner, dsn := fixture(t)
	var logs bytes.Buffer
	s.cfg.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	other := testGrant(t, db, "grant-b")
	testutil.NoError(t, db.SetToolPolicies(owner, "pc", map[string]string{"write_file": "ask"}))
	job := submit(t, s, owner, "write_file")
	if job.Job.Status != store.JobPendingApproval {
		t.Fatalf("status: %s", job.Job.Status)
	}
	if _, err := s.Get(other, job.Job.ID, 0, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-grant Get: %v", err)
	}
	if _, err := s.Cancel(other, job.Job.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-grant Cancel: %v", err)
	}
	if _, err := s.Get(context.Background(), job.Job.ID, 0, true); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("anonymous Get: %v", err)
	}
	list, err := s.List(other, Filter{})
	testutil.Requiref(t, err == nil && len(list.Jobs) == 0, "cross-grant List: %+v, %v", list, err)
	approvals := toolpolicy.NewApprovalHub(toolpolicy.NewHumanQueue(nil), s)
	pending, err := approvals.ListForUser(context.Background(), device.CallInfoFrom(owner).OwnerUserID)
	testutil.Requiref(t, err == nil && len(pending) == 1 && strings.Contains(string(pending[0].Args), "do-not-log"), "admin preview: %+v, %v", pending, err)
	testutil.NoError(t, approvals.ResolveForUser(owner, device.CallInfoFrom(owner).OwnerUserID, job.Job.ID, true))
	testutil.NoError(t, db.SetToolPolicies(owner, "pc", map[string]string{"write_file": "deny"}))
	testutil.NoError(t, s.scan(owner))
	view, err := s.Get(owner, job.Job.ID, 0, true)
	if err != nil || view.Job.Status != store.JobDenied || view.Job.ApprovalSource != device.ApprovalHuman {
		t.Fatalf("policy recheck: %+v, %v", view.Job, err)
	}
	assertArgsCleared(t, dsn, job.Job.ID)
	var audit map[string]any
	if err := json.Unmarshal(logs.Bytes(), &audit); err != nil {
		t.Fatalf("job audit: %v", err)
	}
	if audit["event"] != "audit" || audit["audit_type"] != "mcp.job" || audit["outcome"] != "denied" ||
		audit["owner_user_id"] != job.Job.OwnerUserID || audit["approval_source"] != "human" || audit["auth_type"] != "pat" {
		t.Fatalf("unexpected job audit: %s", logs.Bytes())
	}
	if audit["status"] != nil || audit["agent_bridge_ms"] != nil || strings.Contains(logs.String(), "do-not-log") {
		t.Fatal("job audit included an old key or argument content")
	}
}

func TestFIFOBackpressureAndResultCommit(t *testing.T) {
	s, _, transport, ctx, dsn := fixture(t)
	first := submit(t, s, ctx, "read_file")
	second := submit(t, s, ctx, "read_file")
	testutil.NoError(t, s.scan(ctx))
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + first.Job.ID}) {
		t.Fatalf("FIFO dispatch: %v", got)
	}
	v, _ := s.Get(ctx, second.Job.ID, 0, false)
	if v.Job.Status != store.JobQueued {
		t.Fatalf("second job not queued: %s", v.Job.Status)
	}
	stats := &proto.ExecStats{ExecMs: 12, DroppedProgress: 1}
	if !s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, first.Job.ID, device.Result{Value: map[string]any{"ok": true}}, stats) {
		t.Fatal("committed result not acknowledged")
	}
	v, err := s.Get(ctx, first.Job.ID, 0, true)
	if err != nil || v.Job.Status != store.JobSucceeded || len(v.Job.ResultJSON) == 0 || !v.EventsTruncated || v.Job.ExecMS == nil || *v.Job.ExecMS != 12 {
		t.Fatalf("result: %+v, %v", v, err)
	}
	assertArgsCleared(t, dsn, first.Job.ID)
	testutil.NoError(t, s.scan(ctx))
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + first.Job.ID, "start:" + second.Job.ID}) {
		t.Fatalf("second dispatch: %v", got)
	}
	if !s.JobResult(ctx, "pc", transport.owner, transport.hash, 1, first.Job.ID, device.Result{}, nil) {
		t.Fatal("replayed committed result not acknowledged")
	}
}

func TestCancelWaitsForDispatchGate(t *testing.T) {
	s, _, transport, ctx, dsn := fixture(t)
	job := submit(t, s, ctx, "read_file")
	transport.prepared, transport.release = make(chan struct{}), make(chan struct{})
	dispatched := make(chan struct{})
	go func() { s.dispatch(ctx, job.Job); close(dispatched) }()
	<-transport.prepared
	cancelled := make(chan error, 1)
	go func() { _, err := s.Cancel(ctx, job.Job.ID); cancelled <- err }()
	close(transport.release)
	<-dispatched
	if err := <-cancelled; err != nil {
		t.Fatal(err)
	}
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + job.Job.ID, "cancel:" + job.Job.ID}) {
		t.Fatalf("frame ordering: %v", got)
	}
	view, err := s.Get(ctx, job.Job.ID, 0, false)
	if err != nil || view.Job.Status != store.JobCancelled {
		t.Fatalf("cancelled state: %+v, %v", view.Job, err)
	}
	assertArgsCleared(t, dsn, job.Job.ID)
}

func TestReconnectRechecksRevokedGrantAndAcknowledgesOnlyTerminal(t *testing.T) {
	s, db, transport, ctx, dsn := fixture(t)
	job := submit(t, s, ctx, "read_file")
	s.dispatch(ctx, job.Job)
	s.JobDisconnected(ctx, "pc", transport.owner, 1)
	revokeTestGrant(t, db, ctx)
	restarted := NewService(db, transport, Config{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	cancel, ack, err := restarted.JobConnected(context.Background(), "pc", transport.hash, 2, device.Info{ID: "pc", OwnerUserID: transport.owner}, []string{job.Job.ID}, nil)
	if err != nil || !reflect.DeepEqual(cancel, []string{job.Job.ID}) || len(ack) != 0 {
		t.Fatalf("reconnect: cancel=%v ack=%v err=%v", cancel, ack, err)
	}
	view, err := restarted.AdminGet(context.Background(), job.Job.ID, 0, true)
	testutil.Requiref(t, err == nil && view.Job.Status == store.JobCancelled && len(view.Events) == 0, "revoked: %+v, %v", view, err)
	assertArgsCleared(t, dsn, job.Job.ID)
	if !restarted.JobResult(context.Background(), "pc", transport.owner, transport.hash, 2, job.Job.ID, device.Result{}, nil) {
		t.Fatal("terminal result replay not acknowledged")
	}
	if !restarted.JobResult(context.Background(), "pc", transport.owner, transport.hash, 2, "job_missing", device.Result{}, nil) {
		t.Fatal("expired unknown result not acknowledged")
	}
}

func TestProgressBoundedAndGapReporting(t *testing.T) {
	var stream streams
	stream.restore(store.Job{ID: "job", DeviceID: "pc", OwnerUserID: "owner"})
	stream.append("job", "pc", "owner", "stdout", "before-start", false)
	view := stream.read("job", 0)
	testutil.Requiref(t, len(view.Events) == 0 && !view.EventsTruncated, "queued output accepted: %v %v", view.Events, view.EventsTruncated)
	stream.activate("job", "pc", "owner", false)
	for range limits.JobProgressBytes/limits.JobProgressChunkBytes + 2 {
		stream.append("job", "pc", "owner", "stdout", strings.Repeat("x", limits.JobProgressChunkBytes), false)
	}
	view = stream.read("job", 0)
	last := view.LastSeq
	if !view.EventsTruncated || len(view.Events) == 0 || last > 1<<53-1 {
		t.Fatalf("bounded output: count=%d truncated=%v last=%d", len(view.Events), view.EventsTruncated, last)
	}
	stream.append("job", "pc", "owner", "stderr", "tail", true)
	view = stream.read("job", last)
	testutil.Requiref(t, view.EventsTruncated && len(view.Events) == 1 && view.Events[0].Chunk == "tail", "dropped output: %+v %v", view.Events, view.EventsTruncated)
	stream.finish("job")
	stream.append("job", "pc", "owner", "stdout", "late", false)
	events := stream.read("job", last).Events
	testutil.Requiref(t, len(events) == 1, "output after terminal: %+v", events)
}

func TestApprovalAndCancelRace(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	for range 30 {
		job := submit(t, s, ctx, "write_file")
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() {
			<-start
			err := s.ResolveApproval(ctx, job.Job.OwnerUserID, job.Job.ID, true, device.ApprovalHuman)
			done <- err
		}()
		go func() { <-start; _, err := s.Cancel(ctx, job.Job.ID); done <- err }()
		close(start)
		for range 2 {
			err := <-done
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				t.Fatal(err)
			}
		}
		view, err := s.Get(ctx, job.Job.ID, 0, false)
		if err != nil || view.Job.Status != store.JobCancelled {
			t.Fatalf("cancel raced approval: %+v, %v", view.Job, err)
		}
	}
}

func TestCancelRetriesWhenApprovalChangesRevision(t *testing.T) {
	s, db, _, ctx, _ := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	job := submit(t, s, ctx, "write_file")
	var once sync.Once
	var approvalErr error
	s.db = &hookStore{jobStore: db, terminateJob: func(ctx context.Context, id string, change store.JobTermination) (store.Job, bool, error) {
		if change.Status == store.JobCancelled {
			once.Do(func() {
				var changed bool
				_, changed, approvalErr = db.ResolveJobApproval(ctx, id, store.JobApproval{OwnerUserID: job.Job.OwnerUserID,
					GrantID: job.Job.GrantID, ExpectedRevision: job.Job.Revision,
					Approve: true, QueueTTL: time.Minute, Source: device.ApprovalHuman})
				if approvalErr == nil && !changed {
					approvalErr = errors.New("approval did not win the race")
				}
			})
			if approvalErr != nil {
				return store.Job{}, false, approvalErr
			}
		}
		return db.TerminateJob(ctx, id, change)
	}}
	result, err := s.Cancel(ctx, job.Job.ID)
	testutil.Requiref(t, err == nil && result.Status == store.JobCancelled, "approval/cancel revision race: %+v, %v", result, err)
}

func TestMissedDisconnectAndNonzeroExit(t *testing.T) {
	s, _, transport, ctx, _ := fixture(t)
	job := submit(t, s, ctx, "run_command")
	s.dispatch(ctx, job.Job)
	transport.mu.Lock()
	transport.online = false
	transport.mu.Unlock()
	testutil.NoError(t, s.scan(ctx))
	view, err := s.Get(ctx, job.Job.ID, 0, false)
	if err != nil || view.Job.Status != store.JobOrphaned {
		t.Fatalf("missed disconnect: %+v, %v", view.Job, err)
	}
	transport.mu.Lock()
	transport.online = true
	transport.mu.Unlock()
	cancel, ack, err := s.JobConnected(ctx, "pc", transport.hash, 2, device.Info{ID: "pc", OwnerUserID: transport.owner}, []string{job.Job.ID}, nil)
	testutil.Requiref(t, err == nil && len(cancel) == 0 && len(ack) == 0, "reconcile: %v %v %v", cancel, ack, err)
	if !s.JobResult(ctx, "pc", transport.owner, transport.hash, 2, job.Job.ID, device.Result{
		Value: map[string]any{"exit_code": 7, "stdout": "retained"}, Meta: &device.ResultMeta{ExitCode: new(7)},
	}, &proto.ExecStats{ExecMs: 9}) {
		t.Fatal("result not acknowledged")
	}
	view, err = s.Get(ctx, job.Job.ID, 0, true)
	if err != nil || view.Job.Status != store.JobFailed || view.Job.ErrorCode != "nonzero_exit" || !view.Job.IsError || !strings.Contains(string(view.Job.ResultJSON), "retained") || !view.EventsTruncated {
		t.Fatalf("nonzero result: %+v, %v", view, err)
	}
}

func TestResultDoesNotAcknowledgeStoreFailure(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	job := submit(t, s, ctx, "read_file")
	s.dispatch(ctx, job.Job)
	testutil.NoError(t, db.Close())
	if s.JobResult(context.Background(), "pc", transport.owner, transport.hash, 1, job.Job.ID, device.Result{Value: map[string]any{"ok": true}}, nil) {
		t.Fatal("result acknowledged without a database commit")
	}
}

func TestRestartInvalidatesRevokedOfflineUnstartedJobs(t *testing.T) {
	s, db, transport, ctx, dsn := fixture(t)
	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))
	pending, err := s.Submit(ctx, fixtureTarget(ctx), "write_file", json.RawMessage(`{"secret":"do-not-log","if_absent":true}`), 30, 0)
	testutil.NoError(t, err)
	queued := submit(t, s, ctx, "read_file")
	revokeTestGrant(t, db, ctx)
	transport.online = false
	restarted := NewService(db, transport, Config{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	testutil.NoError(t, restarted.Start(context.Background()))
	defer restarted.Close()
	for _, expected := range []struct {
		id     string
		status store.JobStatus
	}{{pending.Job.ID, store.JobDenied}, {queued.Job.ID, store.JobCancelled}} {
		view, err := restarted.AdminGet(context.Background(), expected.id, 0, false)
		if err != nil || view.Job.Status != expected.status {
			t.Fatalf("recovery: %+v, %v", view.Job, err)
		}
		assertArgsCleared(t, dsn, expected.id)
	}
}

func TestScanCancelsRunningJobAfterMissedRevocation(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	job := submit(t, s, ctx, "read_file")
	s.dispatch(ctx, job.Job)
	revokeTestGrant(t, db, ctx)
	testutil.NoError(t, s.scan(context.Background()))
	view, err := s.AdminGet(context.Background(), job.Job.ID, 0, false)
	if err != nil || view.Job.Status != store.JobCancelled {
		t.Fatalf("missed revocation: %+v, %v", view.Job, err)
	}
	if got := transport.snapshot(); !reflect.DeepEqual(got, []string{"start:" + job.Job.ID, "cancel:" + job.Job.ID}) {
		t.Fatalf("frames: %v", got)
	}
}

type observedJobStore struct {
	*store.Store
	scanCalls                         atomic.Int64
	authCalls, getCalls, cleanupCalls atomic.Int32
	created                           chan store.Job
	firstGet                          chan struct{}
	releaseFirstGet                   chan struct{}
	cleanup                           chan struct{}
}

func (db *observedJobStore) ActiveJobsWithPolicies(ctx context.Context) ([]store.JobWithPolicy, error) {
	db.scanCalls.Add(1)
	return db.Store.ActiveJobsWithPolicies(ctx)
}

func (db *observedJobStore) CreateJob(ctx context.Context, job store.Job, opts store.JobCreateOptions) (store.Job, device.PolicyDecision, error) {
	created, decision, err := db.Store.CreateJob(ctx, job, opts)
	if err == nil && db.created != nil {
		db.created <- created
	}
	return created, decision, err
}

func (db *observedJobStore) GetJob(ctx context.Context, id string, result bool) (store.Job, error) {
	job, err := db.Store.GetJob(ctx, id, result)
	if db.getCalls.Add(1) == 1 && db.firstGet != nil {
		close(db.firstGet)
		if db.releaseFirstGet != nil {
			<-db.releaseFirstGet
		}
	}
	return job, err
}

func (db *observedJobStore) GetMCPJob(ctx context.Context, id string, result bool, call device.CallInfo) (store.Job, error) {
	db.authCalls.Add(1)
	job, err := db.Store.GetMCPJob(ctx, id, result, call)
	if db.getCalls.Add(1) == 1 && db.firstGet != nil {
		close(db.firstGet)
		if db.releaseFirstGet != nil {
			<-db.releaseFirstGet
		}
	}
	return job, err
}

func TestServiceInvalidateGrantDevicesAndLiveScopeEnforcement(t *testing.T) {
	s, db, transport, ctx, _ := fixture(t)
	call := device.CallInfoFrom(ctx)
	patID := strings.TrimPrefix(call.ClientID, "pat:")

	// Register a second device for the same owner.
	rawTok2, err := db.CreateDeviceOwned(ctx, "pc-2", "second host", call.OwnerUserID)
	testutil.NoError(t, err)
	row2, err := db.DeviceOwned(ctx, "pc-2", call.OwnerUserID)
	testutil.NoError(t, err)
	_ = rawTok2
	target1 := fixtureTarget(ctx)
	target2 := device.ResolvedTarget{
		DeviceID:    "pc-2",
		OwnerUserID: call.OwnerUserID,
		TokenHash:   row2.TokenHash,
		Info:        device.Info{ID: "pc-2", OwnerUserID: call.OwnerUserID, Online: true, Platform: "linux"},
	}

	testutil.NoError(t, db.SetToolPolicies(ctx, "pc", map[string]string{"write_file": "ask"}))

	// Submit one queued job on pc-2 (kept), plus one pending-approval job and one running job on pc (dropped).
	jKeep, err := s.Submit(ctx, target2, "read_file", json.RawMessage(`{"path":"keep.txt"}`), 30, 0)
	testutil.NoError(t, err)
	jAskDrop, err := s.Submit(ctx, target1, "write_file", json.RawMessage(`{"path":"ask.txt"}`), 30, 0)
	testutil.NoError(t, err)
	jRunDrop, err := s.Submit(ctx, target1, "read_file", json.RawMessage(`{"path":"run.txt"}`), 30, 0)
	testutil.NoError(t, err)

	transport.mu.Lock()
	transport.online = true
	transport.mu.Unlock()
	if stop, err := s.dispatch(ctx, jRunDrop.Job); stop || err != nil {
		t.Fatalf("dispatch pc running job: stop=%v err=%v", stop, err)
	}

	// Narrow the PAT scope to only "pc-2" and invoke InvalidateGrantDevices.
	nextScope := device.SelectedDevicesScope("pc-2")
	_, changed, narrowed, err := db.SetAccessTokenDeviceScopeOwned(ctx, patID, call.OwnerUserID, nextScope)
	if err != nil || !changed || !narrowed {
		t.Fatalf("narrow PAT scope: changed=%v narrowed=%v err=%v", changed, narrowed, err)
	}
	testutil.NoError(t, s.InvalidateGrantDevices(ctx, call.GrantID, nextScope.Allows))

	// Pending approval on pc becomes denied/revoked; running job on pc becomes cancelled/revoked + sends cancel frame; pc-2 job stays queued.
	askRow, err := db.GetJob(ctx, jAskDrop.Job.ID, false)
	if err != nil || askRow.Status != store.JobDenied || askRow.ErrorCode != "revoked" {
		t.Fatalf("pending job after scope narrowing = %+v (%v)", askRow, err)
	}
	runRow, err := db.GetJob(ctx, jRunDrop.Job.ID, false)
	if err != nil || runRow.Status != store.JobCancelled || runRow.ErrorCode != "revoked" {
		t.Fatalf("running job after scope narrowing = %+v (%v)", runRow, err)
	}
	if frames := transport.snapshot(); !reflect.DeepEqual(frames, []string{"start:" + jRunDrop.Job.ID, "cancel:" + jRunDrop.Job.ID}) {
		t.Fatalf("unexpected transport frames: %v", frames)
	}
	keepRow, err := db.GetJob(ctx, jKeep.Job.ID, false)
	if err != nil || keepRow.Status != store.JobQueued {
		t.Fatalf("kept device job was disturbed: %+v (%v)", keepRow, err)
	}

	// Console history remains visible even when the MCP grant loses device access.
	for _, dropID := range []string{jAskDrop.Job.ID, jRunDrop.Job.ID} {
		if _, err := s.Get(ctx, dropID, 0, true); !errors.Is(err, ErrNotFound) {
			t.Fatalf("MCP Get(%s) = %v, want ErrNotFound", dropID, err)
		}
		if _, err := s.Cancel(ctx, dropID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("MCP Cancel(%s) = %v, want ErrNotFound", dropID, err)
		}
		if _, err := s.UserGet(ctx, call.OwnerUserID, dropID, ProgressCursor{}, true); err != nil {
			t.Fatalf("Console UserGet(%s) failed: %v", dropID, err)
		}
	}
	mcpPage, err := s.List(ctx, Filter{Limit: 10})
	if err != nil || len(mcpPage.Jobs) != 1 || mcpPage.Jobs[0].Job.ID != jKeep.Job.ID {
		t.Fatalf("MCP List after narrowing = %+v (%v)", mcpPage, err)
	}

	// A disabled device is also hidden from MCP.
	testutil.NoError(t, db.SetDeviceEnabled(ctx, "pc-2", false))
	if _, err := s.Get(ctx, jKeep.Job.ID, 0, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("MCP Get on disabled device = %v, want ErrNotFound", err)
	}
	if _, err := s.Cancel(ctx, jKeep.Job.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("MCP Cancel on disabled device = %v, want ErrNotFound", err)
	}
	mcpPage, err = s.List(ctx, Filter{Limit: 10})
	if err != nil || len(mcpPage.Jobs) != 0 {
		t.Fatalf("MCP List on disabled device = %+v (%v)", mcpPage, err)
	}
	userPage, err := db.ListExecutions(ctx, store.ExecutionFilter{OwnerUserID: call.OwnerUserID, Mode: store.ExecutionAsync, Limit: 10})
	if err != nil || len(userPage.Records) != 3 {
		t.Fatalf("Console history = %d (%v), want 3", len(userPage.Records), err)
	}
}

func (db *observedJobStore) CleanupJobs(ctx context.Context, retain int) (int64, error) {
	db.cleanupCalls.Add(1)
	n, err := db.Store.CleanupJobs(ctx, retain)
	if db.cleanup != nil {
		select {
		case db.cleanup <- struct{}{}:
		default:
		}
	}
	return n, err
}
