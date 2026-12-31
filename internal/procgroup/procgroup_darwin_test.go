//go:build darwin

package procgroup_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

const darwinHelperMode = "REMOTE_MCP_TEST_DARWIN_PROCGROUP"

func startDarwinHelperPipe(t *testing.T, mode string, opts procgroup.Options) (*procgroup.Process, *bufio.Reader, *os.File) {
	t.Helper()
	exe, err := os.Executable()
	testutil.NoError(t, err)
	outR, outW, err := os.Pipe()
	testutil.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestDarwinProcgroupHelper$")
	cmd.Env = append(os.Environ(), darwinHelperMode+"="+mode, "GORACE=atexit_sleep_ms=0")
	cmd.Stdout = outW
	p, err := procgroup.Start(cmd, opts)
	_ = outW.Close()
	if err != nil {
		_ = outR.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.Kill()
		_ = outR.Close()
		_ = p.Wait(context.Background())
	})
	return p, bufio.NewReader(outR), outR
}

func TestDarwinKqueueReapsGrandchildAndFastGracefulStop(t *testing.T) {
	t.Run("timeout kills grandchild holding stdout pipe", func(t *testing.T) {
		p, reader, outR := startDarwinHelperPipe(t, "stubborn-tree", procgroup.Options{GracePeriod: 150 * time.Millisecond})

		line := readOutput(t, func() (string, error) { return reader.ReadString('\n') })
		grandPID, err := strconv.Atoi(strings.TrimSpace(line))
		testutil.NoError(t, err)

		drained := make(chan struct{})
		go func() {
			defer close(drained)
			_, _ = io.Copy(io.Discard, reader)
		}()

		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		waitDone := make(chan error, 1)
		go func() {
			waitDone <- p.Wait(ctx)
		}()

		select {
		case waitErr := <-waitDone:
			if !errors.Is(waitErr, context.DeadlineExceeded) {
				t.Fatalf("Wait() = %v, want DeadlineExceeded", waitErr)
			}
		case <-time.After(3 * time.Second):
			p.Kill()
			_ = outR.Close()
			t.Fatal("Wait hung while grandchild held stdout pipe")
		}

		select {
		case <-drained:
		case <-time.After(time.Second):
			t.Fatal("stdout pipe did not close after process group kill")
		}

		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if err := unix.Kill(grandPID, 0); errors.Is(err, unix.ESRCH) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("grandchild PID %d survived process group termination", grandPID)
	})

	t.Run("clean SIGTERM exit does not stall for full 3s grace period", func(t *testing.T) {
		p, reader, _ := startDarwinHelperPipe(t, "clean-sigterm", procgroup.Options{GracePeriod: 3 * time.Second})

		msg := readOutput(t, func() (string, error) { return reader.ReadString('\n') })
		if msg != "ready\n" {
			t.Fatalf("unexpected helper output %q", msg)
		}

		drained := make(chan struct{})
		go func() {
			defer close(drained)
			_, _ = io.Copy(io.Discard, reader)
		}()

		ctx, cancel := context.WithCancel(t.Context())
		cancelStart := time.Now()
		cancel()
		err := p.Wait(ctx)
		elapsed := time.Since(cancelStart)
		<-drained
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Wait() = %v, want context.Canceled", err)
		}
		if elapsed > 1200*time.Millisecond {
			t.Fatalf("graceful SIGTERM stop took %v, expected immediate return well below 3s grace", elapsed)
		}
		if dur, ok := p.Duration(); !ok || dur <= 0 {
			t.Fatalf("Duration() = (%v, %v), want observed > 0", dur, ok)
		}
	})
}

func TestDarwinProcgroupHelper(t *testing.T) {
	switch os.Getenv(darwinHelperMode) {
	case "stubborn-tree":
		signal.Ignore(syscall.SIGTERM)
		exe, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		child := exec.Command(exe, "-test.run=^TestDarwinProcgroupHelper$")
		child.Env = append(os.Environ(), darwinHelperMode+"=stubborn-leaf", "GORACE=atexit_sleep_ms=0")
		child.Stdout = os.Stdout
		if err := child.Start(); err != nil {
			os.Exit(3)
		}
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "stubborn-leaf":
		signal.Ignore(syscall.SIGTERM)
		_, _ = fmt.Fprintln(os.Stdout, os.Getpid())
		time.Sleep(10 * time.Second)
		os.Exit(0)
	case "clean-sigterm":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGTERM)
		_, _ = fmt.Fprintln(os.Stdout, "ready")
		select {
		case <-ch:
			os.Exit(0)
		case <-time.After(10 * time.Second):
			os.Exit(4)
		}
	}
}
