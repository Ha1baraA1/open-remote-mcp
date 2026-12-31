//go:build darwin

package procgroup

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestDarwinObserveExitDistinguishesUnreapedFromReaped(t *testing.T) {
	exe, err := os.Executable()
	testutil.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestObservationFailureDoesNotReportDuration$")
	cmd.Env = append(os.Environ(), "REMOTE_MCP_TEST_REAPED_PROCESS=1", "GORACE=atexit_sleep_ms=0")
	testutil.NoError(t, cmd.Start())

	reaped := false
	t.Cleanup(func() {
		if !reaped {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	// Wait for the child to reach SZOMB without reaping it via Wait(), forcing
	// Kevent(EV_ADD, EVFILT_PROC, NOTE_EXIT) down the ESRCH path.
	deadline := time.Now().Add(5 * time.Second)
	for {
		procs, sysctlErr := unix.SysctlKinfoProcSlice("kern.proc.pid", cmd.Process.Pid)
		testutil.NoError(t, sysctlErr)
		if len(procs) == 1 && procs[0].Proc.P_stat == darwinProcStatZombie {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("child pid %d did not reach SZOMB before deadline", cmd.Process.Pid)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := observeExit(cmd.Process); err != nil {
		t.Fatalf("observeExit on unreaped exited child = %v, want nil", err)
	}

	reaped = true
	testutil.NoError(t, cmd.Wait())

	if err := observeExit(cmd.Process); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("observeExit on reaped child = %v, want ESRCH", err)
	}
}

func TestDarwinFastCleanExitDoesNotRaceGroupKill(t *testing.T) {
	const workers = 4
	const perWorker = 15
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	for range workers {
		wg.Go(func() {
			for range perWorker {
				_, observed, err := RunWithTiming(t.Context(), exec.Command("/usr/bin/true"), Options{})
				if err != nil {
					errCh <- err
					return
				}
				if !observed {
					errCh <- errors.New("clean /usr/bin/true exit did not report duration")
					return
				}
			}
		})
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
