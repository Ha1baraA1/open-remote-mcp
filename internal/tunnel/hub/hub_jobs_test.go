package hub

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func testJobStart(id, tool string) JobStart {
	return JobStart{
		ID: id, Name: tool, Args: json.RawMessage("{}"), TimeoutSeconds: 60,
		Trace: proto.CallTrace{RequestID: "request", GrantID: "grant"},
	}
}

func startJobTest(cp *hubFixture, ctx context.Context, id, tokenHash string, maxPerDevice int,
	prepare func(context.Context, device.Info) (JobStart, error), onFailure func(context.Context, JobStartFailure) error,
) error {
	const tool = "run_command"
	target := device.ResolvedTarget{DeviceID: id, OwnerUserID: cp.identity.OwnerUserID, TokenHash: tokenHash}
	return cp.jobs.StartJob(ctx, target, tool, maxPerDevice, func(ctx context.Context) (JobStart, error) {
		var info device.Info
		if s := cp.registry.session(id); s != nil {
			info = s.routingInfo()
		}
		start, err := prepare(ctx, info)
		if start.Trace == (proto.CallTrace{}) {
			start.Trace = proto.CallTrace{RequestID: "request", GrantID: "grant"}
		}
		return start, err
	}, onFailure)
}

func isolatedJobBridge(t *testing.T, info device.Info) (*JobBridge, *Session, device.ResolvedTarget) {
	t.Helper()
	registry := newRegistry()
	s := &Session{
		Channel:  proto.NewChannel(t.Context(), nil),
		Device:   DeviceRef{ID: "pc", Owner: "owner", TokenHash: "token-hash"},
		Epoch:    3,
		jobSlots: make(map[string]time.Time),
	}
	info.ID, info.OwnerUserID, info.Online = s.Device.ID, s.Device.Owner, true
	s.info.Store(&info)
	s.route.Open()
	registry.live[s.Device.ID] = s
	t.Cleanup(s.Cancel)
	target := device.ResolvedTarget{DeviceID: s.Device.ID, OwnerUserID: s.Device.Owner, TokenHash: s.Device.TokenHash, Generation: s.Epoch}
	return &JobBridge{registry: registry, gates: &deviceLocker{}}, s, target
}

func awaitJobEvent[T any](t *testing.T, events <-chan T) T {
	t.Helper()
	return testutil.Receive(t, events, 5*time.Second, "job event did not arrive")
}

func requireJobFrame(t *testing.T, c *websocket.Conn, kind proto.Kind, id string) any {
	t.Helper()
	env, payload := readTestFrame(t, c)
	if env.Type != kind || env.ID != id {
		t.Fatalf("job frame type=%s id=%q, want %s %q", env.Type, env.ID, kind, id)
	}
	return payload
}

func TestJobDispatchCancellationUsesSameLane(t *testing.T) {
	cp := testControlPlane(t, "pc")
	c := cp.connect(t, "pc")
	entered, release := make(chan struct{}), make(chan struct{})
	startDone := make(chan error, 1)
	go func() {
		startDone <- startJobTest(cp, t.Context(), "pc", hashToken(cp.tokens["pc"]), limits.JobSlots,
			func(ctx context.Context, _ device.Info) (JobStart, error) {
				close(entered)
				select {
				case <-release:
					return testJobStart("job_1", "run_command"), nil
				case <-ctx.Done():
					return JobStart{}, ctx.Err()
				}
			}, nil)
	}()
	awaitJobEvent(t, entered)
	cancelDone := make(chan error, 1)
	go func() {
		cancelDone <- cp.jobs.CancelJob(t.Context(), "pc", cp.identity.OwnerUserID, "job_1",
			func(context.Context) (bool, error) { return true, nil })
	}()
	close(release)
	testutil.NoError(t, awaitJobEvent(t, startDone))
	testutil.NoError(t, awaitJobEvent(t, cancelDone))
	start := requireJobFrame(t, c, proto.KindJobStart, "job_1").(*proto.JobStart)
	if start.Trace.RequestID != "request" || start.Trace.GrantID != "grant" {
		t.Fatalf("missing the job's correlation fields: %+v", start.Trace)
	}
	requireJobFrame(t, c, proto.KindJobCancel, "job_1")
}

func TestCancelledJobRetainsCapacityUntilResult(t *testing.T) {
	cp := testControlPlane(t, "pc")
	cp.jobs.SetJobHandler(&testJobHandler{result: func(context.Context, string, string, uint64, string, device.Result, *ExecStats) bool {
		return true
	}})
	c := cp.connect(t, "pc")
	start := func(id string, prepared *bool) error {
		return startJobTest(cp, t.Context(), "pc", hashToken(cp.tokens["pc"]), 1, func(context.Context, device.Info) (JobStart, error) {
			*prepared = true
			return testJobStart(id, "run_command"), nil
		}, nil)
	}
	var prepared bool
	if err := start("job_1", &prepared); err != nil || !prepared {
		t.Fatalf("first start: prepared=%v err=%v", prepared, err)
	}
	requireJobFrame(t, c, proto.KindJobStart, "job_1")
	testutil.NoError(t, cp.jobs.CancelJob(t.Context(), "pc", cp.identity.OwnerUserID, "job_1",
		func(context.Context) (bool, error) { return true, nil }))
	requireJobFrame(t, c, proto.KindJobCancel, "job_1")
	unlock, err := cp.jobs.gates.Lock(t.Context(), "pc")
	testutil.NoError(t, err)
	remaining := time.Until(cp.registry.session("pc").jobSlots["job_1"])
	unlock()
	if remaining <= 0 || remaining > jobCancelGrace {
		t.Fatalf("unexpected cancellation reservation: %s", remaining)
	}
	prepared = false
	if err := start("job_2", &prepared); !errors.Is(err, ErrJobBusy) || prepared {
		t.Fatalf("cancelled job released capacity early: prepared=%v err=%v", prepared, err)
	}
	writeTestFrame(t, c, proto.KindJobResult, "job_1", proto.ToolResult{Result: device.StatusFailure("cancelled", "cancelled")})
	requireJobFrame(t, c, proto.KindJobResultAck, "job_1")
	if err := start("job_2", &prepared); err != nil || !prepared {
		t.Fatalf("capacity not released after result: prepared=%v err=%v", prepared, err)
	}
	requireJobFrame(t, c, proto.KindJobStart, "job_2")
}

func TestExpiredJobReservationDoesNotBlockDevice(t *testing.T) {
	bridge, session, target := isolatedJobBridge(t, device.Info{})
	session.jobSlots["job_stale"] = time.Now().Add(-time.Second)
	err := bridge.StartJob(t.Context(), target, "read_file", 1, func(context.Context) (JobStart, error) {
		return testJobStart("job_new", "read_file"), nil
	}, nil)
	testutil.NoError(t, err)
	if len(session.jobSlots) != 1 || session.jobSlots["job_new"].IsZero() {
		t.Fatalf("incorrect slots after expiry: %v", session.jobSlots)
	}
}

func TestJobResultAcknowledgedOnlyAfterPersistence(t *testing.T) {
	cp := testControlPlane(t, "pc")
	entered := make(chan *ExecStats, 1)
	release := make(chan struct{})
	cp.jobs.SetJobHandler(&testJobHandler{result: func(ctx context.Context, id, hash string, epoch uint64, jobID string, result device.Result, stats *ExecStats) bool {
		if id != "pc" || hash != hashToken(cp.tokens["pc"]) || epoch == 0 || jobID != "job_1" || result.IsError {
			return false
		}
		entered <- stats
		select {
		case <-release:
			return true
		case <-ctx.Done():
			return false
		}
	}})
	c := cp.connect(t, "pc")
	writeTestFrame(t, c, proto.KindJobResult, "job_1", proto.ToolResult{
		Result: device.Result{Value: "done"}, Stats: &ExecStats{ExecMs: 23},
	})
	if stats := awaitJobEvent(t, entered); stats == nil || stats.ExecMs != 23 {
		t.Fatalf("missing execution stats: %+v", stats)
	}
	readCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	type readResult struct {
		frame proto.Envelope
		err   error
	}
	frames := make(chan readResult, 1)
	go func() {
		frame, _, err := readHubFrame(readCtx, c)
		frames <- readResult{frame: frame, err: err}
	}()
	select {
	case got := <-frames:
		t.Fatalf("ack before persistence: %+v", got)
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	got := awaitJobEvent(t, frames)
	testutil.Requiref(t, got.err == nil && got.frame.Type == proto.KindJobResultAck && got.frame.ID == "job_1", "unexpected acknowledgement: %+v", got)
}

type jobResultMarshalProbe struct{ calls int }

func (probe *jobResultMarshalProbe) MarshalJSON() ([]byte, error) {
	probe.calls++
	return []byte("{\"value\":\"probe\"}"), nil
}

func TestJobResultIsNotEncodedAgainUnderDeviceGate(t *testing.T) {
	bridge, session, _ := isolatedJobBridge(t, device.Info{})
	probe := &jobResultMarshalProbe{}
	bridge.SetJobHandler(&testJobHandler{result: func(_ context.Context, _, _ string, _ uint64, _ string, result device.Result, stats *ExecStats) bool {
		return result.Value == probe && stats == nil
	}})
	result := proto.ToolResult{Result: device.Result{Value: probe}, Stats: &ExecStats{ExecMs: math.MaxInt64}}
	err := bridge.WithJobDevice(t.Context(), "pc", func(context.Context, device.Info, string, bool) error {
		if !bridge.onResultLocked(session, "job_1", result) {
			return errors.New("the result was not acknowledged")
		}
		return nil
	})
	testutil.NoError(t, err)
	if probe.calls != 0 {
		t.Fatalf("Hub encoded the result %d times under the device gate", probe.calls)
	}
}

func TestOversizedJobFrameDoesNotReachPersistence(t *testing.T) {
	cp := testControlPlane(t, "pc")
	called := make(chan struct{}, 1)
	cp.jobs.SetJobHandler(&testJobHandler{result: func(context.Context, string, string, uint64, string, device.Result, *ExecStats) bool {
		called <- struct{}{}
		return true
	}})
	c := cp.connect(t, "pc")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	raw := "{\"type\":\"job.result\",\"id\":\"job_1\",\"payload\":{\"result\":{\"value\":\"" +
		strings.Repeat("x", proto.MaxResultMessage) + "\"}}}"
	testutil.NoError(t, c.Write(ctx, websocket.MessageText, []byte(raw)))
	assertDisconnected(t, c)
	select {
	case <-called:
		t.Fatal("oversized frame reached the persistence callback")
	default:
	}
}

func TestJobReconnectReconcilesBeforeAckAndIgnoresOldDisconnect(t *testing.T) {
	deviceNotices := make(chan string, 4)
	cp := testControlPlaneWithOptions(t, Options{
		Logger: jobTestLogger(),
		OnDeviceEvent: func(_, _, kind string) {
			deviceNotices <- kind
		},
	}, "pc")
	events := make(chan string, 8)
	cp.jobs.SetJobHandler(&testJobHandler{
		connected: func(_ context.Context, id, _ string, epoch uint64, _ device.Info, active, pending []string) ([]string, []string, error) {
			if epoch == 1 {
				events <- "first connected"
				return nil, nil, nil
			}
			if id != "pc" || len(active) != 1 || active[0] != "job_active" || len(pending) != 1 || pending[0] != "job_done" {
				return nil, nil, errors.New("bad registration snapshot")
			}
			events <- "second connected"
			return active, pending, nil
		},
		disconnected: func(_ context.Context, _ string, epoch uint64) {
			if epoch == 1 {
				events <- "first disconnected"
			} else {
				events <- "second disconnected"
			}
		},
	})
	first := cp.connect(t, "pc")
	registration := testRegistration("pc")
	registration.Jobs = proto.JobInventory{Active: []string{"job_active"}, PendingResult: []string{"job_done"}}
	second, _ := cp.register(t, registration)
	for _, want := range []string{"first connected", "first disconnected", "second connected"} {
		if got := awaitJobEvent(t, events); got != want {
			t.Fatalf("event order: got %q, want %q", got, want)
		}
	}
	for range 2 {
		if got := awaitJobEvent(t, deviceNotices); got != "online" {
			t.Fatalf("successful takeover reported a false device transition: %s", got)
		}
	}
	requireJobFrame(t, second, proto.KindJobCancel, "job_active")
	requireJobFrame(t, second, proto.KindJobResultAck, "job_done")
	_ = first.CloseNow()
	select {
	case event := <-events:
		t.Fatalf("stale connection disconnected again: %q", event)
	case notice := <-deviceNotices:
		t.Fatalf("stale connection emitted a device notice: %q", notice)
	case <-time.After(30 * time.Millisecond):
	}
}

func TestConnectionIsUnpublishedUntilReconciliationFinishes(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "failure"}[fail], func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			entered, release := make(chan struct{}), make(chan struct{})
			disconnected := make(chan uint64, 2)
			cp.jobs.SetJobHandler(&testJobHandler{
				connected: func(ctx context.Context, _, _ string, epoch uint64, _ device.Info, _, _ []string) ([]string, []string, error) {
					if epoch == 1 {
						close(entered)
						select {
						case <-release:
						case <-ctx.Done():
							return nil, nil, ctx.Err()
						}
						if fail {
							return nil, nil, errors.New("reconciliation failed")
						}
					}
					return nil, nil, nil
				},
				disconnected: func(_ context.Context, _ string, epoch uint64) { disconnected <- epoch },
			})
			srv := cp.serve()
			c := dialTestAgent(t, srv.URL, "pc", cp.tokens["pc"])
			writeTestFrame(t, c, proto.KindRegister, "", testRegistration("pc"))
			awaitJobEvent(t, entered)
			testutil.Require(t, !cp.registry.Live("pc").Online, "connection was visible during reconciliation")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if got := jsonValue(t, cp.call(ctx, "pc", "read_file", json.RawMessage("{}"))); got["status"] != "offline" {
				t.Fatalf("call reached incomplete connection: %#v", got)
			}
			close(release)
			if fail {
				assertDisconnected(t, c)
				if epoch := awaitJobEvent(t, disconnected); epoch != 1 {
					t.Fatalf("failed generation cleanup: %d", epoch)
				}
				cp.connect(t, "pc")
				select {
				case epoch := <-disconnected:
					t.Fatalf("stale disconnect after reconnect: %d", epoch)
				default:
				}
				return
			}
			ack := requireJobFrame(t, c, proto.KindRegisterAck, "").(*proto.RegisterAck)
			awaitPublishedTestConnection(t, cp, "pc", ack.ConnID)
		})
	}
}

func TestBlockedJobPersistenceDoesNotBlockPongsOrProgress(t *testing.T) {
	cp := testControlPlane(t, "pc")
	entered, release := make(chan struct{}), make(chan struct{})
	const burst = proto.MaxCalls*4 + 32
	var progressCount atomic.Int32
	allReceived := make(chan struct{})
	cp.jobs.SetJobHandler(&testJobHandler{
		result: func(ctx context.Context, _, _ string, _ uint64, _ string, _ device.Result, _ *ExecStats) bool {
			close(entered)
			select {
			case <-release:
				return true
			case <-ctx.Done():
				return false
			}
		},
		progress: func(id string, _ uint64, jobID string, progress JobProgress) {
			if id == "pc" && jobID == "job_2" && progress.Stream == "stdout" && progressCount.Add(1) == burst {
				close(allReceived)
			}
		},
	})
	c := cp.connect(t, "pc")
	writeTestFrame(t, c, proto.KindJobResult, "job_1", proto.ToolResult{Result: device.Result{Value: "done"}})
	awaitJobEvent(t, entered)
	session := cp.registry.session("pc")
	previousPong := session.lastPong.Load()
	writeTestFrame(t, c, proto.KindPong, "", nil)
	for range burst {
		writeTestFrame(t, c, proto.KindJobProgress, "job_2", proto.JobProgress{Stream: "stdout", Chunk: "line\n"})
	}
	awaitJobEvent(t, allReceived)
	if session.lastPong.Load() <= previousPong || cp.registry.session("pc") != session {
		t.Fatal("inline events were interrupted by result persistence")
	}
	close(release)
	requireJobFrame(t, c, proto.KindJobResultAck, "job_1")
}

func TestFullControlQueueAllowsResultReplay(t *testing.T) {
	bridge, session, _ := isolatedJobBridge(t, device.Info{})
	bridge.SetJobHandler(&testJobHandler{result: func(context.Context, string, string, uint64, string, device.Result, *ExecStats) bool {
		return true
	}})
	for range cap(session.Control) {
		session.Control <- proto.Outbound{}
	}
	done := make(chan error, 1)
	go func() {
		done <- bridge.WithJobDevice(t.Context(), "pc", func(context.Context, device.Info, string, bool) error {
			result := proto.ToolResult{Result: device.Result{Value: "persisted"}}
			if bridge.onResultLocked(session, "job_1", result) {
				return errors.New("full control queue silently dropped the acknowledgement")
			}
			return nil
		})
	}()
	testutil.NoError(t, awaitJobEvent(t, done))
}

type jobGateWaitContext struct {
	context.Context
	waiting chan struct{}
	once    sync.Once
}

func (c *jobGateWaitContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

func TestJobGateWaitHonorsCancellation(t *testing.T) {
	for _, operation := range []string{"reconcile", "start", "cancel"} {
		t.Run(operation, func(t *testing.T) {
			bridge, _, target := isolatedJobBridge(t, device.Info{})
			unlock, err := bridge.gates.Lock(t.Context(), target.DeviceID)
			testutil.NoError(t, err)
			defer unlock()
			cancelCtx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx := &jobGateWaitContext{Context: cancelCtx, waiting: make(chan struct{})}
			done := make(chan error, 1)
			callbackErr := errors.New("callback ran after cancellation")
			go func() {
				switch operation {
				case "reconcile":
					done <- bridge.WithJobDevice(ctx, "pc", func(context.Context, device.Info, string, bool) error { return callbackErr })
				case "start":
					done <- bridge.StartJob(ctx, target, "read_file", limits.JobSlots,
						func(context.Context) (JobStart, error) { return JobStart{}, callbackErr }, nil)
				case "cancel":
					done <- bridge.CancelJob(ctx, "pc", target.OwnerUserID, "job_1", func(context.Context) (bool, error) { return false, callbackErr })
				}
			}()
			awaitJobEvent(t, ctx.waiting)
			cancel()
			if err := awaitJobEvent(t, done); !errors.Is(err, context.Canceled) {
				t.Fatalf("unexpected cancellation result: %v", err)
			}
		})
	}
}

func TestSyncExecStatsDeliveredToMatchingCaller(t *testing.T) {
	cp := testControlPlane(t, "pc")
	c := cp.connect(t, "pc")
	ctx := device.WithCallInfo(t.Context(), cp.identity)
	target := catalogTarget(t, cp, cp.identity.OwnerUserID, "pc")
	done := make(chan device.CallResult, 1)
	go func() { done <- cp.catalog.Call(ctx, target, "read_file", nil) }()
	call, _ := readTestFrame(t, c)
	if call.Type != proto.KindToolCall {
		t.Fatalf("expected tool call, got %s", call.Type)
	}
	value := device.Result{Value: "done"}
	writeTestFrame(t, c, proto.KindToolResult, "other", proto.ToolResult{Result: value, Stats: &ExecStats{ExecMs: 999}})
	writeTestFrame(t, c, proto.KindToolResult, call.ID, proto.ToolResult{Result: value, Stats: &ExecStats{ExecMs: 17}})
	result := awaitJobEvent(t, done)
	if result.IsError || !result.ReceivedReply || result.ExecMS == nil || *result.ExecMS != 17 || result.ConnID != target.Generation {
		t.Fatalf("wrong call result or connection generation: %+v", result)
	}
}

func TestJobDispatchChecksLiveRulesBeforeClaim(t *testing.T) {
	tests := []struct {
		name   string
		info   device.Info
		source device.ApprovalSource
		adjust func(*Session, *device.ResolvedTarget)
		want   error
	}{
		{name: "denied", info: device.Info{Deny: []string{"read_file"}}, want: ErrJobToolDenied},
		{name: "unapproved ask", info: device.Info{Ask: []string{"read_file"}}, want: ErrJobToolDenied},
		{name: "human approval", info: device.Info{Ask: []string{"read_file"}}, source: device.ApprovalHuman},
		{name: "model cannot override ask", info: device.Info{Ask: []string{"read_file"}}, source: device.ApprovalAuto, want: ErrJobToolDenied},
		{name: "timeout cannot override ask", info: device.Info{Ask: []string{"read_file"}}, source: device.ApprovalTimeout, want: ErrJobToolDenied},
		{name: "offline credential is valid", adjust: func(_ *Session, target *device.ResolvedTarget) { target.Generation = 0 }},
		{name: "stale epoch", adjust: func(_ *Session, target *device.ResolvedTarget) { target.Generation-- }, want: ErrJobCredentialChanged},
		{name: "wrong owner", adjust: func(_ *Session, target *device.ResolvedTarget) { target.OwnerUserID = "other" }, want: ErrJobCredentialChanged},
		{name: "rotated offline credential", adjust: func(_ *Session, target *device.ResolvedTarget) {
			target.Generation, target.TokenHash = 0, "stale-hash"
		}, want: ErrJobCredentialChanged},
		{name: "draining", adjust: func(s *Session, _ *device.ResolvedTarget) { s.route.Drain() }, want: ErrJobBusy},
		{name: "full queue", adjust: func(s *Session, _ *device.ResolvedTarget) {
			for range cap(s.Outgoing) {
				s.Outgoing <- proto.Outbound{}
			}
		}, want: ErrJobBusy},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bridge, session, target := isolatedJobBridge(t, tc.info)
			if tc.adjust != nil {
				tc.adjust(session, &target)
			}
			before := len(session.Outgoing)
			prepared := false
			target.ApprovalSource = tc.source
			err := bridge.StartJob(t.Context(), target, "read_file", limits.JobSlots,
				func(context.Context) (JobStart, error) {
					prepared = true
					start := testJobStart("job_1", "read_file")
					start.ApprovalSource = tc.source
					return start, nil
				}, nil)
			wantPrepare := tc.want == nil
			if !errors.Is(err, tc.want) || prepared != wantPrepare {
				t.Fatalf("dispatch error=%v prepared=%v, want error=%v prepared=%v", err, prepared, tc.want, wantPrepare)
			}
			wantQueued := before
			if wantPrepare {
				wantQueued++
			}
			if len(session.Outgoing) != wantQueued {
				t.Fatalf("queued frames=%d, want %d", len(session.Outgoing), wantQueued)
			}
		})
	}
}

// Detect the enqueue-to-disconnect boundary without a socket writer race.
type cancelAfterJobEnqueue struct {
	context.Context
	queue  <-chan proto.Outbound
	cancel context.CancelFunc
}

func (c *cancelAfterJobEnqueue) Err() error {
	if len(c.queue) != 0 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestJobDispatchFailureClassification(t *testing.T) {
	restoreErr := errors.New("restore failed")
	for _, tc := range []struct {
		name string
		fail JobStartFailure
		want error
	}{
		{name: "caller cancelled", fail: JobStartRetryUnsent, want: ErrJobSendFailed},
		{name: "disconnected before enqueue", fail: JobStartRetryUnsent, want: ErrJobSendFailed},
		{name: "writer filled after claim", fail: JobStartRetryUnsent, want: ErrJobBusy},
		{name: "compensation failed", fail: JobStartRetryUnsent, want: ErrJobCompensation},
		{name: "claimed job lacks approval", fail: JobStartDeniedUnsent, want: ErrJobToolDenied},
		{name: "invalid frame", fail: JobStartInvalidUnsent, want: proto.ErrInvalidPayload},
		{name: "disconnected after enqueue", fail: JobStartDeliveryUnknown, want: ErrJobSendFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := device.Info{}
			if tc.fail == JobStartDeniedUnsent {
				info.Ask = []string{"read_file"}
			}
			bridge, session, target := isolatedJobBridge(t, info)
			target.ApprovalSource = device.ApprovalHuman
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var failures []JobStartFailure
			err := bridge.StartJob(ctx, target, "read_file", limits.JobSlots, func(context.Context) (JobStart, error) {
				start := testJobStart("job_1", "read_file")
				switch tc.name {
				case "caller cancelled":
					cancel()
				case "disconnected before enqueue":
					session.Cancel()
				case "writer filled after claim", "compensation failed":
					for range cap(session.Outgoing) {
						session.Outgoing <- proto.Outbound{}
					}
				case "invalid frame":
					start.Args = json.RawMessage("{")
				case "disconnected after enqueue":
					session.Ctx = &cancelAfterJobEnqueue{Context: session.Ctx, queue: session.Outgoing, cancel: session.Cancel}
				}
				return start, nil
			}, func(recoveryCtx context.Context, failure JobStartFailure) error {
				if recoveryCtx.Err() != nil {
					t.Errorf("compensation context: %v", recoveryCtx.Err())
				}
				failures = append(failures, failure)
				if tc.want == ErrJobCompensation {
					return restoreErr
				}
				return nil
			})
			if !errors.Is(err, tc.want) || len(failures) != 1 || failures[0] != tc.fail {
				t.Fatalf("dispatch error=%v failures=%v, want error=%v failure=%v", err, failures, tc.want, tc.fail)
			}
			testutil.Requiref(t, errors.Is(err, restoreErr) == (tc.want == ErrJobCompensation), "compensation error not preserved: %v", err)
			switch tc.name {
			case "writer filled after claim", "compensation failed":
				if session.Ctx.Err() != nil || len(session.Outgoing) != cap(session.Outgoing) {
					t.Fatal("backpressure replaced a healthy connection or queued a job")
				}
			case "disconnected after enqueue":
				testutil.Require(t, len(session.Outgoing) == 1, "possible delivery did not retain the queued frame")
			default:
				testutil.Require(t, len(session.Outgoing) == 0, "definite failure queued a job")
			}
		})
	}
}

func TestJobDispatchRejectsLegacyWriteAfterRecovery(t *testing.T) {
	bridge, session, target := isolatedJobBridge(t, device.Info{})
	for _, tool := range []string{"write_file", "edit_file"} {
		var failures []JobStartFailure
		err := bridge.StartJob(t.Context(), target, tool, limits.JobSlots, func(context.Context) (JobStart, error) {
			start := testJobStart("legacy", tool)
			start.Args = json.RawMessage(`{"path":"x","content":"stale"}`)
			return start, nil
		}, func(_ context.Context, failure JobStartFailure) error {
			failures = append(failures, failure)
			return nil
		})
		if err == nil || len(failures) != 1 || failures[0] != JobStartInvalidUnsent || len(session.Outgoing) != 0 {
			t.Fatalf("%s error=%v failures=%v queued=%d", tool, err, failures, len(session.Outgoing))
		}
	}
}

func TestJobDispatchClaimErrorLeavesRecoveryWithCaller(t *testing.T) {
	bridge, session, target := isolatedJobBridge(t, device.Info{})
	claimErr := errors.New("uncertain claim commit")
	err := bridge.StartJob(t.Context(), target, "read_file", limits.JobSlots, func(context.Context) (JobStart, error) {
		return testJobStart("job_1", "read_file"), claimErr
	}, func(context.Context, JobStartFailure) error {
		t.Error("the bridge tried to recover a failed claim")
		return nil
	})
	if !errors.Is(err, claimErr) || len(session.Outgoing) != 0 || len(session.jobSlots) != 0 {
		t.Fatalf("failed claim state: error=%v queued=%d slots=%v", err, len(session.Outgoing), session.jobSlots)
	}
}

func TestCancelJobPersistsBeforeCheckingSessionOwner(t *testing.T) {
	for _, owner := range []string{"other", "owner"} {
		t.Run(owner, func(t *testing.T) {
			bridge, session, _ := isolatedJobBridge(t, device.Info{})
			persisted := false
			err := bridge.CancelJob(t.Context(), "pc", owner, "job_1", func(context.Context) (bool, error) {
				persisted = true
				if len(session.Outgoing) != 0 {
					return false, errors.New("cancel was queued before persistence")
				}
				return true, nil
			})
			testutil.Requiref(t, err == nil && persisted, "cancellation persistence: persisted=%v err=%v", persisted, err)
			if owner == session.Device.Owner {
				testutil.Require(t, len(session.Outgoing) == 1, "owner did not receive a cancellation")
			} else if len(session.Outgoing) != 0 {
				t.Fatal("cancellation was sent to another owner")
			}
		})
	}
}

func TestJobResultPersistenceFailureForcesReconnect(t *testing.T) {
	cp := testControlPlane(t, "pc")
	cp.jobs.SetJobHandler(&testJobHandler{result: func(context.Context, string, string, uint64, string, device.Result, *ExecStats) bool {
		return false
	}})
	c := cp.connect(t, "pc")
	writeTestFrame(t, c, proto.KindJobResult, "job_1", proto.ToolResult{Result: device.Result{Value: "kept by Agent"}})
	assertDisconnected(t, c)
}
