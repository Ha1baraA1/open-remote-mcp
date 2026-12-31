package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/agentupdate"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func startOnlineUpdateTestAgent(t *testing.T, hooks AgentUpdateHooks, executor device.Executor) *testHub {
	t.Helper()
	h := startTCPAgent(t, hooks, executor, RunOptions{})
	t.Cleanup(func() {
		h.cancel()
		h.wait()
	})
	if reg := h.accept(); reg.Agent != hooks.Info {
		t.Fatalf("expected Agent registration for %+v, got %+v", hooks.Info, reg.Agent)
	}
	return h
}

func onlineUpdateTestHooks() AgentUpdateHooks {
	hooks := testUpdateHooks("pc")
	hooks.Info.Version = "v1.0.0"
	hooks.Info.CanUpdate = true
	hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
		return nil, nil, errors.New("unexpected update")
	}
	hooks.Confirm = func(context.Context) error { return nil }
	return hooks
}

func onlineUpdateTestOffer(info agentrelease.Agent, version string) *agentrelease.Offer {
	return &agentrelease.Offer{
		Version: version, TunnelProto: proto.Version, OS: info.OS, Arch: info.Arch, Variant: info.Variant,
		URL:    "https://releases.example.test/" + version + "/" + agentrelease.AssetRelPath(info.OS, info.Arch, info.Variant),
		SHA256: strings.Repeat("a", 64), Size: 123,
	}
}

func (h *testHub) readPrepared(revision uint64) {
	h.t.Helper()
	step := h.read(proto.KindUpdatePrepared, "").(*proto.UpdateStep)
	if step.Revision != revision {
		h.t.Fatalf("expected update.prepared for revision %d, got %+v", revision, step)
	}
}

func (h *testHub) ackUpdate(info agentrelease.Agent, version string) {
	h.t.Helper()
	h.ack(1)
	h.write(proto.KindUpdateOffer, "", proto.UpdateOffer{Revision: 1, Offer: onlineUpdateTestOffer(info, version)})
}

func (h *testHub) readReady(revision uint64) proto.UpdateStep {
	h.t.Helper()
	ready := h.read(proto.KindUpdateReady, "").(*proto.UpdateStep)
	if ready.Revision != revision {
		h.t.Fatalf("expected update.ready for revision %d, got %+v", revision, ready)
	}
	return *ready
}

func (h *testHub) stage(revision uint64) proto.UpdateStep {
	h.t.Helper()
	h.readPrepared(revision)
	h.write(proto.KindUpdateDrain, "", proto.UpdateStep{Revision: revision})
	return h.readReady(revision)
}

func (h *testHub) readAbort(revision uint64, stage, reason string) *proto.UpdateAborted {
	h.t.Helper()
	abort := h.read(proto.KindUpdateAborted, "").(*proto.UpdateAborted)
	if abort.Revision != revision || abort.Stage != stage || abort.Reason != reason {
		h.t.Fatalf("expected update.aborted for revision %d (%s, %s), got %+v", revision, stage, reason, abort)
	}
	return abort
}

func TestAgentRetriesConfirmationBeforePreparation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var steps []string
		hooks := onlineUpdateTestHooks()
		hooks.UpdateStatus = func(_ context.Context, _ time.Time, change func(*agentconfig.AgentLocalStatus) error) error {
			var status agentconfig.AgentLocalStatus
			if err := change(&status); err != nil || status.State != agentconfig.StatusConnected {
				return err
			}
			steps = append(steps, "receipt")
			if len(steps) == 1 {
				return errors.New("receipt locked")
			}
			return nil
		}
		hooks.Confirm = func(context.Context) error {
			steps = append(steps, "confirm")
			if len(steps) == 3 {
				return errors.New("temporary confirmation failure")
			}
			return nil
		}
		hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
			steps = append(steps, "prepare")
			return func() error { return errors.New("unexpected activation") }, func() {}, nil
		}
		h := startPipeAgent(t, hooks, noToolResult, nil, RunOptions{})
		h.accept()
		h.ackUpdate(hooks.Info, "v1.1.0")
		h.readPrepared(1)
		want := []string{"receipt", "receipt", "confirm", "confirm", "prepare"}
		synctest.Wait()
		testutil.Requiref(t, slices.Equal(steps, want), "update order = %v, want %v", steps, want)
		_ = h.peer.CloseNow()
		h.wait()
	})
}

func TestAgentOnlineUpdateReportsPreparationFailure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		wrongProto   bool
		reason       string
		wantPrepared bool
	}{
		{name: "signature failure", reason: "signature_invalid", wantPrepared: true},
		{name: "different protocol", wrongProto: true, reason: "invalid_offer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const secret = "private-prepare-value"
			prepared := make(chan struct{}, 1)
			hooks := onlineUpdateTestHooks()
			hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
				prepared <- struct{}{}
				return nil, nil, &agentupdate.Error{
					Reason: agentupdate.ReasonSignatureInvalid,
					Err:    errors.New("signature mismatch token=" + secret + " " + strings.Repeat("界", 100)),
				}
			}
			h := startOnlineUpdateTestAgent(t, hooks, noToolResult)
			h.ack(1)
			offer := onlineUpdateTestOffer(hooks.Info, "v1.1.0")
			if tc.wrongProto {
				offer.TunnelProto++
			}
			h.write(proto.KindUpdateOffer, "", proto.UpdateOffer{Revision: 2, Offer: offer})
			abort := h.readAbort(2, "prepare", tc.reason)
			if gotPrepared := len(prepared) == 1; gotPrepared != tc.wantPrepared {
				t.Fatalf("Prepare called = %v, want %v", gotPrepared, tc.wantPrepared)
			}
			if abort.Message == "" || len(abort.Message) > 256 || !utf8.ValidString(abort.Message) || strings.Contains(abort.Message, secret) {
				t.Fatalf("invalid error summary: %q", abort.Message)
			}
		})
	}
}

func TestAgentOnlineUpdateDrainsBeforeActivation(t *testing.T) {
	hooks := onlineUpdateTestHooks()
	hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
		return func() error { return errors.New("simulated activation failure") }, func() {}, nil
	}
	executor := testExecutor(func(context.Context, device.ExecRequest) device.Result { return device.Result{Value: "done"} })
	h := startOnlineUpdateTestAgent(t, hooks, executor)
	h.ackUpdate(hooks.Info, "v1.1.0")
	h.readPrepared(1)
	trace := proto.CallTrace{RequestID: "update-test", GrantID: "update-test-grant"}
	h.write(proto.KindJobStart, "last-job", proto.JobStart{Name: "read_file", TimeoutSeconds: 10, Trace: trace})
	step := proto.UpdateStep{Revision: 1}
	h.write(proto.KindUpdateDrain, "", step)
	result := h.read(proto.KindJobResult, "last-job").(*proto.ToolResult)
	testutil.Requiref(t, result.Result.Value == "done", "expected result of the last admitted job, got %+v", result)
	h.ping()
	h.write(proto.KindJobResultAck, "last-job", nil)
	ready := h.readReady(1)
	h.write(proto.KindUpdateCommit, "", ready)
	h.readAbort(1, "activate", "activate_failed")
	h.write(proto.KindToolCall, "next-call", proto.ToolCall{Name: "read_file", Trace: trace})
	h.read(proto.KindToolResult, "next-call")
}

func TestAgentOnlineUpdateDiscardsSupersededPreparation(t *testing.T) {
	firstStarted, firstDiscarded := make(chan struct{}), make(chan struct{})
	hooks := onlineUpdateTestHooks()
	hooks.Prepare = func(ctx context.Context, offer agentrelease.Offer) (func() error, func(), error) {
		if offer.Version == "v1.1.0" {
			close(firstStarted)
			<-ctx.Done()
			return nil, func() { close(firstDiscarded) }, ctx.Err()
		}
		select {
		case <-firstDiscarded:
			return func() error { return errors.New("activated a stale revision") }, func() {}, nil
		default:
			return nil, nil, errors.New("previous preparation was still staged")
		}
	}
	h := startOnlineUpdateTestAgent(t, hooks, noToolResult)
	h.ackUpdate(hooks.Info, "v1.1.0")
	waitSignal(t, h.ctx, firstStarted)
	h.write(proto.KindUpdateOffer, "", proto.UpdateOffer{Revision: 2, Offer: onlineUpdateTestOffer(hooks.Info, "v1.2.0")})
	h.readAbort(1, "prepare", "canceled")
	ready := h.stage(2)
	ready.Revision = 1
	h.write(proto.KindUpdateCommit, "", ready)
	h.write(proto.KindUpdateReject, "", proto.UpdateReject{Revision: 2, Reason: "active_jobs"})
	h.readAbort(2, "ready", "canceled")
}

func TestAgentOnlineUpdateSharesDrainDeadlineWithCommit(t *testing.T) {
	for _, stage := range []string{"drain", "ready"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				log := jobTestLogger()
				c := &agentConnection{Channel: proto.NewChannel(ctx, nil), deviceID: "pc", log: log}
				c.jobs = newAgentJobs(ctx, c.deviceID, nil, log)
				defer func() {
					c.Cancel()
					c.Wait()
				}()
				hooks := onlineUpdateTestHooks()
				hooks.Prepare = func(context.Context, agentrelease.Offer) (func() error, func(), error) {
					return func() error { return errors.New("activated without commit") }, func() {}, nil
				}
				update := newAgentUpdateSession(c, hooks)
				readQueued := func(kind proto.Kind) any {
					t.Helper()
					item := <-c.Outgoing
					env, payload, err := proto.Decode(item.Frame, proto.SideAgent)
					if err != nil || env.Type != kind {
						t.Fatalf("expected queued %s, got %s: %v", kind, env.Type, err)
					}
					return payload
				}
				update.setOffer(1, onlineUpdateTestOffer(hooks.Info, "v1.1.0"))
				readQueued(proto.KindUpdatePrepared)
				start := time.Now()
				if stage == "ready" {
					time.Sleep(30 * time.Second)
					update.observeDrain(&proto.UpdateStep{Revision: 1})
					readQueued(proto.KindUpdateReady)
				}
				abort := readQueued(proto.KindUpdateAborted).(*proto.UpdateAborted)
				if elapsed := time.Since(start); elapsed != 45*time.Second || abort.Stage != stage || abort.Reason != "drain_timeout" || abort.Revision != 1 {
					t.Fatalf("unexpected update timeout after %v: %+v", elapsed, abort)
				}
			})
		})
	}
}
