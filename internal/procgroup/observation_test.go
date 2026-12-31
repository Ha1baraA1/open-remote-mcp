//go:build linux || windows || darwin

package procgroup

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestObservationFailureDoesNotReportDuration(t *testing.T) {
	if os.Getenv("REMOTE_MCP_TEST_REAPED_PROCESS") == "1" {
		return
	}
	exe, err := os.Executable()
	testutil.NoError(t, err)
	cmd := exec.Command(exe, "-test.run=^TestObservationFailureDoesNotReportDuration$")
	cmd.Env = append(os.Environ(), "REMOTE_MCP_TEST_REAPED_PROCESS=1", "GORACE=atexit_sleep_ms=0")
	testutil.NoError(t, cmd.Run())
	p := &Process{cmd: cmd, start: time.Now(), exited: make(chan struct{}), killed: make(chan struct{})}
	close(p.killed)
	p.observe()
	if duration, observed := p.Duration(); observed {
		t.Fatalf("already reaped process reported duration %v", duration)
	}
}
