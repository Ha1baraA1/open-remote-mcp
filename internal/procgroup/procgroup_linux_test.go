package procgroup_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestStartClearsDescendantPipesBeforeWait(t *testing.T) {
	// Adopt the helper's child so the test can reap it even when init
	// does not reap orphans, as in some test containers.
	testutil.NoError(t, unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
	t.Cleanup(func() {
		if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0); err != nil {
			t.Error(err)
		}
	})
	var childPID int
	t.Cleanup(func() {
		if childPID > 0 {
			var status unix.WaitStatus
			if _, err := unix.Wait4(childPID, &status, 0, nil); err != nil {
				t.Errorf("reap helper child: %v", err)
			}
		}
	})
	cmd := helperCommand(t, "TestTreeHelper", "leader")
	p, reader := startWithPipes(t, cmd, procgroup.Options{})
	pidLine := readOutput(t, func() (string, error) { return reader.ReadString('\n') })
	childPID, err := strconv.Atoi(strings.TrimSpace(pidLine))
	if err != nil || childPID <= 0 {
		t.Fatalf("invalid child PID %q", pidLine)
	}
	if got := readOutput(t, func() (string, error) {
		data, err := io.ReadAll(reader)
		return string(data), err
	}); got != "" {
		t.Fatalf("unexpected trailing output: %q", got)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := p.Wait(ctx); err != nil {
		t.Fatalf("Wait() = %v, want leader's successful exit", err)
	}
}

func TestTreeHelper(t *testing.T) {
	switch os.Getenv(helperMode) {
	case "leader":
		leaf := helperCommand(t, "TestTreeHelper", "leaf")
		leaf.Stdin = os.Stdin
		leaf.Stderr = os.Stdout
		ready, err := leaf.StdoutPipe()
		testutil.NoError(t, err)
		testutil.NoError(t, leaf.Start())
		msg, err := bufio.NewReader(ready).ReadString('\n')
		testutil.Requiref(t, err == nil && msg == "ready\n", "child readiness: %q, %v", msg, err)
		_, _ = fmt.Fprintln(os.Stdout, leaf.Process.Pid)
		os.Exit(0)
	case "leaf":
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
}

func TestWaitAllowsGracefulTermination(t *testing.T) {
	cmd := helperCommand(t, "TestSignalHelper", "term")
	p, reader := startWithPipes(t, cmd, procgroup.Options{GracePeriod: 3 * time.Second})
	if msg := readOutput(t, func() (string, error) { return reader.ReadString('\n') }); msg != "ready\n" {
		t.Fatalf("child output = %q", msg)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait() = %v, want context.Canceled", err)
	}
	if got := cmd.ProcessState.ExitCode(); got != 17 {
		t.Fatalf("child exit code = %d, want 17 from its SIGTERM handler", got)
	}
}

func TestSignalHelper(t *testing.T) {
	if os.Getenv(helperMode) != "term" {
		return
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGTERM)
	defer signal.Stop(signals)
	_, _ = fmt.Fprintln(os.Stdout, "ready")
	select {
	case <-signals:
		os.Exit(17)
	case <-time.After(10 * time.Second):
		os.Exit(18)
	}
}
