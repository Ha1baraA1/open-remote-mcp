package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/agent"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
	"github.com/coder/websocket"
)

func awaitTestRuntime(t *testing.T, cp *hubFixture, owner, previous string) RuntimeSnapshot {
	t.Helper()
	var snapshot RuntimeSnapshot
	await(t, func() bool {
		var err error
		snapshot, err = cp.runtime.AgentRuntimeOwned(t.Context(), "pc", owner)
		return err == nil && snapshot.Revision != previous
	})
	return snapshot
}

func (cp *hubFixture) requestRuntime(t *testing.T, ctx context.Context, conn *websocket.Conn, revision string, change RuntimeChange) (proto.Envelope, <-chan error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", revision, change, cp.actor)
		done <- err
	}()
	request, _ := readTestFrame(t, conn)
	if request.Type != proto.KindRuntimeSet {
		t.Fatalf("expected runtime.set, got %q", request.Type)
	}
	return request, done
}

func TestWindowsAgentRuntimeRegistrationAndUpdates(t *testing.T) {
	cp := testControlPlane(t, "pc")
	server := cp.serve()
	owner := cp.identity.OwnerUserID
	ctx := t.Context()
	const stateDir = `C:\state\pc`
	const logDir = `C:\logs\pc`
	defaults := proto.RuntimeState{LogOutput: "stdout"}
	current, isolated := defaults, []string{stateDir}
	facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{
		Workspace: `C:\Users\pc`,
		Shell:     `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
	}}
	managed := tunneltest.NewManaged(facts.Workspace)
	managed.SetLocal(&config.LocalRestrictions{Shells: []string{facts.Shell}})
	var mu sync.Mutex
	hooks := agent.AgentUpdateHooks{
		Info:   agentrelease.Agent{Version: "dev", OS: "windows", Arch: "amd64", Variant: agentrelease.DefaultVariant},
		Config: &agent.AgentConfigHooks{Current: managed.Current, Apply: managed.Apply},
		Runtime: &agent.AgentRuntimeHooks{
			Current: func() (proto.RuntimeBoot, []string) {
				mu.Lock()
				defer mu.Unlock()
				return proto.RuntimeBoot{RuntimeState: current, DefaultLogDirectory: logDir}, slices.Clone(isolated)
			},
			Apply: func(_ context.Context, requested proto.RuntimeSet) (proto.RuntimeState, []string, error) {
				mu.Lock()
				defer mu.Unlock()
				current, isolated = defaults, []string{stateDir}
				if !requested.Reset {
					current = proto.RuntimeState{
						Debug: requested.Debug, LogOutput: "file", LogDirectory: logDir, LogFile: logDir + `\agent.log`,
					}
					isolated = append(isolated, logDir)
				}
				return current, slices.Clone(isolated), nil
			},
		},
	}
	executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result {
		return device.Result{Value: "ok"}
	})
	startTestAgent(t, ctx, server.URL, "pc", cp.tokens["pc"], facts, executor, nil, hooks)
	initial := awaitTestRuntime(t, cp, owner, "")
	testutil.Requiref(t, initial.State == defaults && initial.DefaultLogDirectory == logDir, "runtime boot: %+v", initial)
	plan := func(candidate config.ManagedConfig) error {
		t.Helper()
		snapshot, err := cp.config.ConfigSnapshotOwned(ctx, "pc", owner)
		if err != nil {
			return err
		}
		result, err := PlanForVersion(snapshot, candidate, nil)
		if err != nil {
			return err
		}
		return result.Err()
	}
	if err := plan(config.ManagedConfig{
		Workspace: facts.Workspace,
		Terminal:  config.TerminalConfig{Shell: strings.ToLower(facts.Shell)},
	}); err != nil {
		t.Fatalf("case-insensitive Windows shell validation: %v", err)
	}
	if _, err := cp.runtime.AgentRuntimeOwned(ctx, "pc", "other-owner"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("runtime read outside owner scope: %v", err)
	}
	if _, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision, RuntimeChange{Reset: true}, store.Actor{UserID: "other-owner"}); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("runtime update outside owner scope: %v", err)
	}
	if _, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision,
		RuntimeChange{LogOutput: new("file"), LogDirectory: new("/home/pc/logs")}, cp.actor); !errors.Is(err, proto.ErrAgentRuntimeRejected) {
		t.Fatalf("Windows Agent accepted a non-Windows log directory: %v", err)
	}
	updated, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision, RuntimeChange{Debug: new(true), LogOutput: new("file")}, cp.actor)
	if err != nil || updated.Revision == initial.Revision || !updated.State.Debug || updated.State.LogDirectory != logDir {
		t.Fatalf("Windows runtime update: %+v, %v", updated, err)
	}
	state, err := cp.db.ConfigState(ctx, "pc")
	if err != nil || !slices.Equal(state.IsolatedPaths, []string{stateDir, logDir}) {
		t.Fatalf("log directory was not persisted before the waiter returned: %v / %v", state.IsolatedPaths, err)
	}
	logRoot := config.ManagedConfig{Workspace: `C:\logs`}
	if err := plan(logRoot); !hasCode(err, config.CodeIsolatedPath) {
		t.Fatalf("active log directory missing from configuration preflight: %v", err)
	}
	reset, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", updated.Revision, RuntimeChange{Reset: true}, cp.actor)
	if err != nil || reset.Revision == updated.Revision || reset.State != defaults || reset.DefaultLogDirectory != logDir {
		t.Fatalf("Windows runtime reset: %+v, %v", reset, err)
	}
	state, err = cp.db.ConfigState(ctx, "pc")
	if err != nil || !slices.Equal(state.IsolatedPaths, []string{stateDir}) {
		t.Fatalf("retired log directory still isolated: %v / %v", state.IsolatedPaths, err)
	}
	if err := plan(logRoot); err != nil {
		t.Fatalf("retired log directory still blocked at configuration preflight: %v", err)
	}
}

func TestRuntimeConfirmsMaximumEscapedPathFacts(t *testing.T) {
	const logName = "/agent.log"
	longPath := func(prefix string, length int) string {
		remaining := length - len(prefix)
		return prefix + strings.Repeat(strings.Repeat("<", 63)+"/", remaining/64) + strings.Repeat("<", remaining%64)
	}
	logDir := longPath("/logs/", device.MaxHostPathLength-len(logName))
	paths := make([]string, device.MaxAllowedRoots-1)
	for i := range paths {
		paths[i] = longPath(fmt.Sprintf("/private/%02d/", i), device.MaxHostPathLength)
	}
	wantPaths := append(slices.Clone(paths), logDir)
	for _, explicit := range []bool{false, true} {
		name := "registered default directory"
		requestedDir := ""
		if explicit {
			name = "explicit directory"
			requestedDir = logDir
		}
		t.Run(name, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			server := cp.serve()
			owner := cp.identity.OwnerUserID
			hooks := testUpdateHooks("pc")
			var mu sync.Mutex
			current, isolated := proto.RuntimeState{LogOutput: "stdout"}, paths
			applied := make(chan struct{}, 1)
			hooks.Runtime = &agent.AgentRuntimeHooks{
				Current: func() (proto.RuntimeBoot, []string) {
					mu.Lock()
					defer mu.Unlock()
					return proto.RuntimeBoot{RuntimeState: current, DefaultLogDirectory: logDir}, isolated
				},
				Apply: func(_ context.Context, request proto.RuntimeSet) (proto.RuntimeState, []string, error) {
					dir := request.LogDirectory
					if dir == "" {
						dir = logDir
					}
					mu.Lock()
					defer mu.Unlock()
					current = proto.RuntimeState{LogOutput: request.LogOutput, Debug: request.Debug, LogDirectory: dir, LogFile: dir + logName}
					isolated = append(slices.Clone(paths), dir)
					applied <- struct{}{}
					return current, isolated, nil
				},
			}
			executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result { return device.Result{Value: "ok"} })
			startTestAgent(t, t.Context(), server.URL, "pc", cp.tokens["pc"], testRegistration("pc").Facts, executor, jobTestLogger(), hooks)
			initial := awaitTestRuntime(t, cp, owner, "")
			epoch := cp.registry.Live("pc").Epoch
			updated, err := cp.runtime.SetAgentRuntimeForActor(t.Context(), "pc", initial.Revision, RuntimeChange{
				LogOutput: new("file"), LogDirectory: new(requestedDir), Debug: new(true),
			}, cp.actor)
			if err != nil || updated.Revision == initial.Revision || !updated.State.Debug || updated.State.LogFile != logDir+logName {
				t.Fatalf("valid path facts were not confirmed, Agent applied = %v: %v", len(applied) != 0, err)
			}
			stored, err := cp.db.ConfigState(t.Context(), "pc")
			if err != nil || !slices.Equal(stored.IsolatedPaths, wantPaths) {
				t.Fatalf("persisted %d path facts, want %d unchanged paths: %v", len(stored.IsolatedPaths), len(wantPaths), err)
			}
			if live := cp.registry.Live("pc"); live.Epoch != epoch {
				t.Fatal("valid path facts caused the Agent to reconnect")
			}
		})
	}
}

func TestRuntimeConfirmsMaxIsolatedPathsCount(t *testing.T) {
	const logDir = "/var/log/remote-mcp"
	const logFile = logDir + "/agent.log"
	basePaths := make([]string, device.MaxIsolatedPaths-1)
	for i := range basePaths {
		basePaths[i] = fmt.Sprintf("/opt/caps/cap-%04d/script.sh", i)
	}
	wantPaths := append(slices.Clone(basePaths), logDir)

	cp := testControlPlane(t, "pc")
	server := cp.serve()
	owner := cp.identity.OwnerUserID
	hooks := testUpdateHooks("pc")
	var mu sync.Mutex
	current, isolated := proto.RuntimeState{LogOutput: "stdout"}, slices.Clone(basePaths)
	hooks.Runtime = &agent.AgentRuntimeHooks{
		Current: func() (proto.RuntimeBoot, []string) {
			mu.Lock()
			defer mu.Unlock()
			return proto.RuntimeBoot{RuntimeState: current, DefaultLogDirectory: logDir}, slices.Clone(isolated)
		},
		Apply: func(_ context.Context, request proto.RuntimeSet) (proto.RuntimeState, []string, error) {
			mu.Lock()
			defer mu.Unlock()
			current = proto.RuntimeState{LogOutput: request.LogOutput, Debug: request.Debug, LogDirectory: logDir, LogFile: logFile}
			isolated = append(slices.Clone(basePaths), logDir)
			return current, slices.Clone(isolated), nil
		},
	}
	executor := testExecutor(func(context.Context, string, json.RawMessage) device.Result { return device.Result{Value: "ok"} })
	startTestAgent(t, t.Context(), server.URL, "pc", cp.tokens["pc"], testRegistration("pc").Facts, executor, jobTestLogger(), hooks)

	initial := awaitTestRuntime(t, cp, owner, "")
	epoch := cp.registry.Live("pc").Epoch
	updated, err := cp.runtime.SetAgentRuntimeForActor(t.Context(), "pc", initial.Revision, RuntimeChange{
		LogOutput: new("file"), Debug: new(true),
	}, cp.actor)
	if err != nil || updated.Revision == initial.Revision || !updated.State.Debug || updated.State.LogFile != logFile {
		t.Fatalf("runtime update with %d isolated paths failed: %+v, %v", len(wantPaths), updated, err)
	}
	stored, err := cp.db.ConfigState(t.Context(), "pc")
	if err != nil || !slices.Equal(stored.IsolatedPaths, wantPaths) {
		t.Fatalf("persisted %d isolated paths, want %d: %v", len(stored.IsolatedPaths), len(wantPaths), err)
	}
	if live := cp.registry.Live("pc"); live.Epoch != epoch {
		t.Fatal("valid capability-scale isolated paths caused the Agent to reconnect")
	}
	if err := cp.db.RecordRuntime(t.Context(), "pc", append(slices.Clone(wantPaths), "/opt/caps/overflow.sh")); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("RecordRuntime exceeding MaxIsolatedPaths = %v, want ErrInvalid", err)
	}
}

func TestCanceledRuntimeWaiterStillConfirmsSentRequest(t *testing.T) {
	cp := testControlPlane(t, "pc")
	owner := cp.identity.OwnerUserID
	peer := cp.connect(t, "pc")
	initial := awaitTestRuntime(t, cp, owner, "")
	requestCtx, cancelRequest := context.WithCancel(t.Context())
	defer cancelRequest()
	change := RuntimeChange{LogOutput: new("stdout"), Debug: new(true)}
	request, completed := cp.requestRuntime(t, requestCtx, peer, initial.Revision, change)
	cancelRequest()
	err := testutil.Receive(t, completed, 5*time.Second, "canceled waiter did not return before the acknowledgement")
	testutil.Requiref(t, errors.Is(err, proto.ErrAgentRuntimeUnconfirmed), "sent runtime request returned %v", err)
	paths := []string{"/agent-control"}
	state := proto.RuntimeState{LogOutput: "stdout", Debug: true}
	writeTestFrame(t, peer, proto.KindRuntimeAck, request.ID, proto.RuntimeAck{State: &state, IsolatedPaths: paths})
	if confirmed := awaitTestRuntime(t, cp, owner, initial.Revision); confirmed.Revision != request.ID || confirmed.State != state {
		t.Fatalf("late ACK did not confirm the sent runtime settings: %+v", confirmed)
	}
	stored, err := cp.db.ConfigState(t.Context(), "pc")
	if err != nil || !slices.Equal(stored.IsolatedPaths, paths) {
		t.Fatalf("late ACK isolation paths: %v, %v", stored.IsolatedPaths, err)
	}
}

func TestAgentRuntimeConfirmsAndSurvivesReconnect(t *testing.T) {
	cp := testControlPlane(t, "pc")
	server := cp.serve()
	owner := cp.identity.OwnerUserID
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	applyStarted, applyRelease := make(chan struct{}, 1), make(chan struct{})
	toolStarted, toolRelease := make(chan struct{}, 1), make(chan struct{})
	defaults := proto.RuntimeState{LogOutput: "stdout"}
	const stateDir = "/var/lib/remote-mcp/pc"
	startAgent := func() func() {
		current := defaults
		var mu sync.Mutex
		hooks := agent.AgentUpdateHooks{
			Info:   agentrelease.Agent{Version: "dev", OS: "linux", Arch: "amd64", Variant: agentrelease.DefaultVariant},
			Config: testConfigHooks("pc"),
			Runtime: &agent.AgentRuntimeHooks{
				Current: func() (proto.RuntimeBoot, []string) {
					mu.Lock()
					defer mu.Unlock()
					return proto.RuntimeBoot{RuntimeState: current}, []string{stateDir}
				},
				Apply: func(ctx context.Context, requested proto.RuntimeSet) (proto.RuntimeState, []string, error) {
					if requested.Debug {
						applyStarted <- struct{}{}
						select {
						case <-applyRelease:
						case <-ctx.Done():
							return proto.RuntimeState{}, nil, ctx.Err()
						}
					}
					mu.Lock()
					defer mu.Unlock()
					current = proto.RuntimeState{LogOutput: "stdout", Debug: requested.Debug}
					return current, []string{stateDir}, nil
				},
			},
		}
		executor := testExecutor(func(ctx context.Context, _ string, _ json.RawMessage) device.Result {
			toolStarted <- struct{}{}
			select {
			case <-toolRelease:
				return device.Result{Value: "completed"}
			case <-ctx.Done():
				return device.Failure(ctx.Err().Error())
			}
		})
		facts := proto.HostFacts{ResolvedPaths: proto.ResolvedPaths{Workspace: "/home/pc", Shell: "/bin/sh"}}
		return startTestAgent(t, ctx, server.URL, "pc", cp.tokens["pc"], facts, executor, nil, hooks)
	}
	stop := startAgent()
	initial := awaitTestRuntime(t, cp, owner, "")
	if _, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision, RuntimeChange{LogOutput: new("file")}, cp.actor); !errors.Is(err, proto.ErrAgentRuntimeRejected) {
		t.Fatalf("empty log directory for Agent without a default: %v", err)
	}
	type reply struct {
		snapshot RuntimeSnapshot
		err      error
	}
	done := make(chan reply, 1)
	go func() {
		snapshot, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision, RuntimeChange{Debug: new(true), LogOutput: new("stdout")}, cp.actor)
		done <- reply{snapshot, err}
	}()
	select {
	case <-applyStarted:
	case got := <-done:
		t.Fatalf("settings returned early: %+v", got)
	case <-ctx.Done():
		t.Fatal("settings never reached the Agent")
	}
	observed, err := cp.runtime.AgentRuntimeOwned(ctx, "pc", owner)
	testutil.Requiref(t, err == nil && observed == initial, "unacknowledged settings became visible: %+v, %v", observed, err)
	if _, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", initial.Revision, RuntimeChange{Reset: true}, cp.actor); !errors.Is(err, proto.ErrAgentRuntimeConflict) {
		t.Fatalf("concurrent settings request: %v", err)
	}
	record, found, err := cp.catalog.GetDevice(ctx, owner, "pc")
	if err != nil || !found || record.Epoch == 0 {
		t.Fatalf("resolve online device: %v / %v / %v", record.Epoch, found, err)
	}
	target := device.ResolvedTarget{DeviceID: "pc", OwnerUserID: owner, TokenHash: record.TokenHash, Generation: record.Epoch, Info: record.Info}
	toolDone := make(chan device.Result, 1)
	callCtx := device.WithCallInfo(ctx, cp.identity)
	go func() {
		toolDone <- cp.catalog.Call(callCtx, target, "run_command", json.RawMessage("{}")).Result
	}()
	select {
	case <-toolStarted:
	case result := <-toolDone:
		t.Fatalf("tool did not reach the Agent: %+v", result)
	case <-ctx.Done():
		t.Fatal("pending runtime settings stalled tool dispatch")
	}
	close(applyRelease)
	confirmed := receiveBefore(t, ctx, done, "missing acknowledgement")
	if confirmed.err != nil || !confirmed.snapshot.State.Debug || confirmed.snapshot.Revision == initial.Revision {
		t.Fatalf("acknowledged settings: %+v", confirmed)
	}
	close(toolRelease)
	if result := receiveBefore(t, ctx, toolDone, "tool did not finish after the runtime update"); result.IsError {
		t.Fatalf("runtime update interrupted a running tool: %+v", result)
	}
	cp.registry.session("pc").Close()
	reconnected := awaitTestRuntime(t, cp, owner, confirmed.snapshot.Revision)
	testutil.Require(t, reconnected.State.Debug, "reconnecting reset the running process's settings")
	if _, err := cp.runtime.SetAgentRuntimeForActor(ctx, "pc", confirmed.snapshot.Revision, RuntimeChange{Reset: true}, cp.actor); !errors.Is(err, proto.ErrAgentRuntimeConflict) {
		t.Fatalf("settings sent using the previous connection revision: %v", err)
	}
	stop()
	await(t, func() bool {
		_, err := cp.runtime.AgentRuntimeOwned(ctx, "pc", owner)
		return errors.Is(err, proto.ErrAgentRuntimeUnavailable)
	})
	startAgent()
	restarted := awaitTestRuntime(t, cp, owner, reconnected.Revision)
	testutil.Requiref(t, restarted.State == defaults, "restarted Agent inherited a runtime override: %+v", restarted)
}

func TestRuntimeAckRequiresIsolationInAgentPlatform(t *testing.T) {
	for _, invalid := range []string{"missing isolation", "foreign path"} {
		t.Run(invalid, func(t *testing.T) {
			cp := testControlPlane(t, "pc")
			owner := cp.identity.OwnerUserID
			conn := cp.connect(t, "pc")
			initial := awaitTestRuntime(t, cp, owner, "")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			change := RuntimeChange{Debug: new(true), LogOutput: new("stdout")}
			set, done := cp.requestRuntime(t, ctx, conn, initial.Revision, change)
			if invalid == "missing isolation" {
				frame, err := json.Marshal(proto.Envelope{Type: proto.KindRuntimeAck, ID: set.ID,
					Payload: json.RawMessage(`{"state":{"debug":true,"log_output":"stdout"}}`)})
				testutil.NoError(t, err)
				testutil.NoError(t, conn.Write(ctx, websocket.MessageText, frame))
			} else {
				writeTestFrame(t, conn, proto.KindRuntimeAck, set.ID, proto.RuntimeAck{
					State: &proto.RuntimeState{Debug: true, LogOutput: "stdout"}, IsolatedPaths: []string{`C:\state\pc`},
				})
			}
			err := receiveBefore(t, ctx, done, "invalid acknowledgement did not fence the connection")
			testutil.Requiref(t, errors.Is(err, proto.ErrAgentRuntimeUnconfirmed), "invalid acknowledgement returned %v", err)
			await(t, func() bool {
				_, err := cp.runtime.AgentRuntimeOwned(t.Context(), "pc", owner)
				return errors.Is(err, proto.ErrAgentRuntimeUnavailable)
			})
		})
	}
}

func TestRuntimeFailureAcknowledgementKeepsConfirmedState(t *testing.T) {
	cp := testControlPlane(t, "pc")
	owner := cp.identity.OwnerUserID
	conn := cp.connect(t, "pc")
	initial := awaitTestRuntime(t, cp, owner, "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	set, delivered := cp.requestRuntime(t, ctx, conn, initial.Revision, RuntimeChange{Reset: true})
	writeTestFrame(t, conn, proto.KindRuntimeAck, set.ID, proto.RuntimeAck{Error: &proto.WireError{
		Code: "log_destination", Message: "private-agent-detail",
	}})
	err := receiveBefore(t, ctx, delivered, "failure acknowledgement did not unblock the waiter")
	if !errors.Is(err, proto.ErrAgentRuntimeLogDestination) || strings.Contains(err.Error(), "private-agent-detail") {
		t.Fatalf("unexpected surfaced failure: %v", err)
	}
	if got, err := cp.runtime.AgentRuntimeOwned(ctx, "pc", owner); err != nil || got != initial {
		t.Fatalf("failure acknowledgement changed runtime: %+v, %v", got, err)
	}
}

func startTestExchange(t *testing.T) (*Session, *ExchangeCall[proto.RuntimeAck], proto.Outbound) {
	t.Helper()
	s := &Session{Channel: proto.NewChannel(t.Context(), nil)}
	t.Cleanup(s.Cancel)
	s.route.Open()
	call, err := s.runtime.exchange.Begin(s.Ctx, s, proto.KindRuntimeSet, proto.RuntimeSet{Reset: true})
	testutil.NoError(t, err)
	return s, call, <-s.Outgoing
}

func TestExchangeCancellationKeepsOnlyConceivablySentRequest(t *testing.T) {
	for _, started := range []bool{false, true} {
		name := "queued"
		if started {
			name = "started"
		}
		t.Run(name, func(t *testing.T) {
			_, call, frame := startTestExchange(t)
			x := call.exchange
			wait, cancel := context.WithCancel(t.Context())
			testutil.Require(t, !started || frame.Valid(), "request did not start")
			cancel()
			expect := ErrExchangeUnavailable
			if started {
				expect = ErrExchangeUnconfirmed
			}
			if _, err := call.Wait(wait); !errors.Is(err, expect) || x.Pending() != started {
				t.Fatalf("wait returned %v, pending = %v", err, x.Pending())
			}
			if !started {
				testutil.Require(t, !frame.Valid() && !x.Complete(call.id, proto.RuntimeAck{}, nil), "cancelled queued request retained its wire slot")
				return
			}
			if !x.Complete(call.id, proto.RuntimeAck{State: &proto.RuntimeState{LogOutput: "stdout"}}, nil) {
				t.Fatal("late acknowledgement discarded")
			}
		})
	}
	t.Run("route drains before write without waiter", func(t *testing.T) {
		s, call, frame := startTestExchange(t)
		if call.unsent() || !s.route.Drain() || frame.Valid() || !call.unsent() || call.exchange.Pending() {
			t.Fatal("draining did not discard the unsent request for reconciliation")
		}
	})
}

func TestExchangePersistenceAndExpiryFence(t *testing.T) {
	for _, mode := range []string{"confirmed", "lost", "persistence failure"} {
		t.Run(mode, func(t *testing.T) {
			s, call, frame := startTestExchange(t)
			x := call.exchange
			testutil.Require(t, frame.Valid(), "request did not start")
			if _, err := x.Begin(s.Ctx, s, proto.KindRuntimeSet, proto.RuntimeSet{Reset: true}); !errors.Is(err, ErrExchangeBusy) {
				t.Fatalf("second exchange trampled first: %v", err)
			}
			testutil.Require(t, !x.Expired(time.Now().Add(time.Hour)), "confirmation expired before the request finished writing")
			frame.AfterWrite(nil)
			deadline := call.deadline
			testutil.Require(t, !x.Expired(deadline.Add(-time.Nanosecond)), "exchange expired early")
			if mode == "lost" {
				if !x.Expired(deadline) || x.Complete(call.id, proto.RuntimeAck{}, nil) {
					t.Fatal("lost acknowledgement did not fence the exchange")
				}
			} else {
				saving, release := make(chan struct{}), make(chan struct{})
				confirmed := make(chan bool, 1)
				go func() {
					confirmed <- x.Complete(call.id, proto.RuntimeAck{}, func() error {
						close(saving)
						<-release
						if mode == "persistence failure" {
							return errors.New("write failed")
						}
						return nil
					})
				}()
				select {
				case <-saving:
				case <-confirmed:
					t.Fatal("acknowledgement did not enter persistence")
				}
				prematureExpiry := x.Expired(deadline)
				wait, cancel := context.WithCancel(t.Context())
				cancel()
				_, waitErr := call.Wait(wait)
				close(release)
				if got := <-confirmed; prematureExpiry || !errors.Is(waitErr, ErrExchangeUnconfirmed) || got != (mode == "confirmed") {
					t.Fatalf("confirmed = %v, premature expiry = %v, wait before persistence = %v", got, prematureExpiry, waitErr)
				}
			}
			_, err := call.Wait(t.Context())
			if mode == "confirmed" {
				testutil.Requiref(t, err == nil && !x.Expired(deadline.Add(time.Second)), "persisted acknowledgement unavailable: %v", err)
			} else {
				testutil.Requiref(t, errors.Is(err, ErrExchangeUnconfirmed), "wait after fenced exchange: %v", err)
				if _, err := x.Begin(s.Ctx, s, proto.KindRuntimeSet, proto.RuntimeSet{Reset: true}); !errors.Is(err, ErrExchangeUnavailable) {
					t.Fatalf("fenced exchange accepted another request: %v", err)
				}
			}
		})
	}
}
