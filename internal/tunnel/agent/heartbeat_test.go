package agent

import (
	"context"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

func TestPongReportsLiveExecutionAndPendingResults(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	finish := make(chan struct{})
	jobStarted := make(chan struct{})
	jobs := newAgentJobs(ctx, "pc", testExecutor(func(_ context.Context, req device.ExecRequest) device.Result {
		if req.Name == "run_command" {
			close(jobStarted)
			<-finish
		}
		return device.Result{Value: "done"}
	}), jobTestLogger())
	defer jobs.wait()
	defer cancel()
	defer close(finish)
	testutil.Require(t, jobs.start("completed", jobStart()), "completed job was rejected")
	jobs.wait()
	activeJob := jobStart()
	activeJob.Name = "run_command"
	testutil.Require(t, jobs.start("active", activeJob), "active job was rejected")
	<-jobStarted
	callStarted := make(chan struct{})
	c := callConnection(t, jobTestLogger(), testExecutor(func(context.Context, device.ExecRequest) device.Result {
		close(callStarted)
		<-finish
		return device.Result{Value: "done"}
	}))
	c.jobs = jobs
	testutil.Require(t, c.startCall("call", jobTestToolCall()), "call was rejected")
	<-callStarted
	jobs.mu.Lock()
	pendingBytes := jobs.pendingBytes
	jobs.mu.Unlock()
	testutil.Require(t, c.dispatch(proto.Envelope{Type: proto.KindPing}, nil, nil, nil, nil), "ping rejected")
	item := <-c.Control
	env, payload, err := proto.Decode(item.Frame, proto.SideAgent)
	stats, ok := payload.(*proto.HeartbeatStats)
	testutil.Requiref(t, err == nil && env.Type == proto.KindPong && ok, "invalid pong: env=%+v payload=%+v err=%v", env, payload, err)
	if stats.ActiveCalls != 1 || stats.ActiveJobs != 1 || stats.PendingResults != 1 || stats.PendingResultBytes != int64(pendingBytes) {
		t.Fatalf("incorrect load snapshot: %+v, pending bytes=%d", stats, pendingBytes)
	}
	if stats.UptimeSec < 0 || stats.MemBytes <= 0 || stats.MemLimitBytes < 0 || stats.Goroutines <= 0 {
		t.Fatalf("invalid process snapshot: %+v", stats)
	}
}
