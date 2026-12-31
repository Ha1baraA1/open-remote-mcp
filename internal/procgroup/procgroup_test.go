//go:build linux || windows || darwin

package procgroup_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

const helperMode = "REMOTE_MCP_TEST_PROCGROUP_MODE"

func helperCommand(t *testing.T, test, mode string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	testutil.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^"+test+"$")
	cmd.Env = append(os.Environ(), helperMode+"="+mode, "GORACE=atexit_sleep_ms=0")
	return cmd
}

func readOutput(t *testing.T, read func() (string, error)) string {
	t.Helper()
	type result struct {
		output string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		output, err := read()
		done <- result{output: output, err: err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("read child output: %v", got.err)
		}
		return got.output
	case <-time.After(5 * time.Second):
		t.Fatal("waiting for child output timed out")
		return ""
	}
}

func TestRunPreservesCommandExitCode(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := helperCommand(t, "TestProcessHelper", "exit")
	err := procgroup.Run(ctx, cmd, procgroup.Options{HideWindow: true})
	var exitErr *exec.ExitError
	testutil.Requiref(t, errors.As(err, &exitErr) && exitErr.ExitCode() == 7, "Run() = %v, want exit code 7", err)
}

func TestRunDoesNotStartAnAlreadyCanceledCommand(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cmd := helperCommand(t, "TestProcessHelper", "exit")
	err := procgroup.Run(ctx, cmd, procgroup.Options{})
	if !errors.Is(err, context.Canceled) || cmd.Process != nil {
		t.Fatalf("Run() = %v, process = %v, want cancellation before launch", err, cmd.Process)
	}
}

func TestRunWithTiming(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := helperCommand(t, "TestProcessHelper", "delay")
	started := time.Now()
	duration, observed, err := procgroup.RunWithTiming(ctx, cmd, procgroup.Options{HideWindow: true})
	if err != nil || !observed || duration < 40*time.Millisecond || duration > time.Since(started) {
		t.Fatalf("RunWithTiming() = %v, %t, %v", duration, observed, err)
	}

	cmd = exec.Command("this-program-does-not-exist-remote-mcp")
	if _, observed, err := procgroup.RunWithTiming(ctx, cmd, procgroup.Options{}); err == nil || observed {
		t.Fatalf("failed start: observed = %t, err = %v", observed, err)
	}

	canceled, cancelNow := context.WithCancel(ctx)
	cancelNow()
	cmd = helperCommand(t, "TestProcessHelper", "exit")
	if _, observed, err := procgroup.RunWithTiming(canceled, cmd, procgroup.Options{}); !errors.Is(err, context.Canceled) || observed || cmd.Process != nil {
		t.Fatalf("cancelled start: observed = %t, process = %v, err = %v", observed, cmd.Process, err)
	}
}

func startWithPipes(t *testing.T, cmd *exec.Cmd, opts procgroup.Options) (*procgroup.Process, *bufio.Reader) {
	t.Helper()
	stdin, err := cmd.StdinPipe()
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = stdin.Close() })
	stdout, err := cmd.StdoutPipe()
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = stdout.Close() })
	p, err := procgroup.Start(cmd, opts)
	testutil.NoError(t, err)
	t.Cleanup(func() {
		p.Kill()
		_ = p.Wait(context.Background())
	})
	return p, bufio.NewReader(stdout)
}

func TestKillWhileWaitingReapsCommand(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := helperCommand(t, "TestProcessHelper", "block")
	p, reader := startWithPipes(t, cmd, procgroup.Options{HideWindow: true})
	if _, observed := p.Duration(); observed {
		t.Fatal("running process reported an exit duration")
	}
	if msg := readOutput(t, func() (string, error) { return reader.ReadString('\n') }); msg != "ready\n" {
		t.Fatalf("child output = %q", msg)
	}
	waited := make(chan error, 1)
	go func() { waited <- p.Wait(ctx) }()
	var killers sync.WaitGroup
	killers.Go(p.Kill)
	killers.Go(p.Kill)
	killers.Wait()
	err := <-waited
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || cmd.ProcessState == nil || cmd.ProcessState.Success() {
		t.Fatalf("Wait() = %v, state = %v, want killed process", err, cmd.ProcessState)
	}
	if duration, observed := p.Duration(); !observed || duration < 0 {
		t.Fatalf("killed process duration = %v, observed = %t", duration, observed)
	}
	p.Kill()
	if again := p.Wait(context.Background()); again != err {
		t.Fatalf("second Wait() = %v, want %v", again, err)
	}
}

func TestProcessHelper(t *testing.T) {
	switch os.Getenv(helperMode) {
	case "exit":
		os.Exit(7)
	case "delay":
		time.Sleep(60 * time.Millisecond)
		os.Exit(0)
	case "block":
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
}
