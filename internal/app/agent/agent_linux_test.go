package agent

import (
	"context"
	"log/slog"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

type countingExecutor struct{ calls int }

func (e *countingExecutor) Execute(context.Context, device.ExecRequest) device.Result {
	e.calls++
	return device.Result{Value: map[string]any{"ok": true}}
}

func TestAgentDisabledToolsCannotReachExecutor(t *testing.T) {
	next := &countingExecutor{}
	e := &agentExecutor{next: next, disabled: map[string]bool{"run_command": true, "write_file": true}}
	for _, name := range []string{"run_command", "write_file"} {
		result := e.Execute(t.Context(), device.ExecRequest{Name: name, Args: []byte(`{}`)})
		if !result.IsError || result.Meta.Status != "denied" || next.calls != 0 {
			t.Fatalf("disabled %s reached execution: %+v, calls=%d", name, result, next.calls)
		}
	}
	if e.Execute(t.Context(), device.ExecRequest{Name: "read_file", Args: []byte(`{}`)}).IsError || next.calls != 1 {
		t.Fatal("enabled tool did not reach executor")
	}
}

func TestAgentMemoryLimitUsesProcessRuntimeSetting(t *testing.T) {
	original := debug.SetMemoryLimit(512 << 20)
	t.Cleanup(func() { debug.SetMemoryLimit(original) })
	t.Setenv("GOMEMLIMIT", "")
	applyAgentMemoryLimit(0, slog.Default())
	want := int64(128 << 20)
	if runtime.GOOS == "android" {
		want = 64 << 20
	}
	if got := debug.SetMemoryLimit(-1); got != want {
		t.Fatalf("default memory limit = %d, want %d", got, want)
	}
	applyAgentMemoryLimit(96, slog.Default())
	applyAgentMemoryLimit(-1, slog.Default())
	if got := debug.SetMemoryLimit(-1); got != 96<<20 || os.Getenv("GOMEMLIMIT") != "" {
		t.Fatalf("runtime limit = %d, GOMEMLIMIT = %q", got, os.Getenv("GOMEMLIMIT"))
	}
	t.Setenv("GOMEMLIMIT", "96MiB")
	applyAgentMemoryLimit(256, slog.Default())
	if got := debug.SetMemoryLimit(-1); got != 96<<20 {
		t.Fatalf("limit changed despite GOMEMLIMIT: %d", got)
	}
}

func TestSetLinuxProcessNameUpdatesComm(t *testing.T) {
	leaderComm := "/proc/self/task/" + strconv.Itoa(os.Getpid()) + "/comm"
	origRaw, err := os.ReadFile(leaderComm)
	if err != nil {
		t.Skipf("cannot read %s: %v", leaderComm, err)
	}
	orig := strings.TrimSpace(string(origRaw))
	t.Cleanup(func() { setLinuxProcessName(orig) })

	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		setLinuxProcessName("/home/alice/.local/bin/ha1bara-remote-mcp-agent")
		close(done)
	}()
	<-done

	gotRaw, err := os.ReadFile(leaderComm)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(gotRaw)); got != "ha1bara-remote-" {
		t.Fatalf("%s = %q, want %q", leaderComm, got, "ha1bara-remote-")
	}
}
