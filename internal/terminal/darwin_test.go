//go:build darwin

package terminal

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestDarwinShellDiscoveryAndLoginEnvironment(t *testing.T) {
	shells := discoverShells(nil)
	if len(shells) == 0 {
		t.Fatal("discoverShells returned empty on macOS")
	}
	autoCount := 0
	for _, s := range shells {
		if s.Auto {
			autoCount++
			if !s.Supported {
				t.Fatalf("auto-selected unsupported shell %+v", s)
			}
		}
	}
	if autoCount != 1 {
		t.Fatalf("expected 1 auto shell, got %d in %+v", autoCount, shells)
	}
	if !ShellUsable("/BIN/ZSH", nil) {
		t.Fatal("expected case-folded /BIN/ZSH to match discovered /bin/zsh on Darwin")
	}

	ws, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)
	host, err := New(t.Context(), Config{
		Workspace:       ws,
		InheritLoginEnv: true,
		ExtraEnv:        map[string]string{"RMCP_DARWIN_TEST": "ok"},
	}, nil)
	testutil.NoError(t, err)
	defer host.Close()

	res := host.Execute(t.Context(), device.ExecRequest{
		Name: device.ToolRunCommand,
		Args: json.RawMessage(`{"command":"printf '%s|%s' \"$RMCP_DARWIN_TEST\" \"$PATH\""}`),
	})
	if res.IsError {
		t.Fatalf("run_command failed: %+v", res.Value)
	}
	cr := res.Value.(commandResult)
	if !strings.HasPrefix(cr.Stdout, "ok|") || !strings.Contains(cr.Stdout, "/usr/bin") {
		t.Fatalf("unexpected stdout from login-env command: %q", cr.Stdout)
	}
}

func TestDarwinSessionBootstrapPeerAuthAndTmux(t *testing.T) {
	if os.Getenv("RMCP_DARWIN_BOOTSTRAP_CLIENT") == "1" {
		err := runSessionBootstrap(
			os.Getenv("RMCP_SOCK"),
			os.Getenv("RMCP_PARENT"),
			strconv.FormatInt(time.Now().Add(5*time.Second).UnixNano(), 10),
		)
		if err != nil {
			os.Exit(11)
		}
		os.Exit(0)
	}

	// Keep Unix domain socket paths well below Darwin's 104-byte sockaddr_un
	// limit (t.TempDir() under /private/var/folders/... + long test name exceeds 104).
	rawSockDir, err := os.MkdirTemp("/tmp", "rmcp-s.")
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(rawSockDir) })
	sockDir, err := filepath.EvalSymlinks(rawSockDir)
	testutil.NoError(t, err)
	testutil.NoError(t, os.Chmod(sockDir, 0o700))

	listener, sockPath, err := newSessionBootstrapInDir(sockDir, "0123456789abcdef0123456789abcdef")
	testutil.NoError(t, err)

	exe, err := os.Executable()
	testutil.NoError(t, err)
	client := exec.Command(exe, "-test.run=^TestDarwinSessionBootstrapPeerAuthAndTmux$")
	client.Env = append(os.Environ(),
		"RMCP_DARWIN_BOOTSTRAP_CLIENT=1",
		"RMCP_SOCK="+sockPath,
		"RMCP_PARENT="+strconv.Itoa(os.Getpid()),
	)
	outFile := filepath.Join(sockDir, "boot-out.txt")
	testutil.NoError(t, client.Start())

	err = sendSessionBootstrap(t.Context(), listener, client.Process.Pid, sessionBootstrapSpec{
		Program: "/bin/sh",
		Args:    []string{"/bin/sh", "-c", "printf '%s' \"$RMCP_BOOT_SECRET\" > " + outFile},
		Env:     []string{"RMCP_BOOT_SECRET=peercred-verified"},
	})
	testutil.NoError(t, err)
	testutil.NoError(t, client.Wait())
	testutil.NoError(t, listener.Close())

	if _, statErr := os.Lstat(sockPath); !os.IsNotExist(statErr) {
		t.Fatalf("bootstrap socket %q was not unlinked on Close: %v", sockPath, statErr)
	}
	got, err := os.ReadFile(outFile)
	if err != nil || string(got) != "peercred-verified" {
		t.Fatalf("bootstrapped program output = (%q, %v)", got, err)
	}

	// Optional end-to-end tmux verification when tmux is installed on the Mac.
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Log("tmux not installed; skipping live tmux session round-trip")
		return
	}
	ws, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)
	host, err := New(t.Context(), Config{Workspace: ws, InheritLoginEnv: true}, nil)
	testutil.NoError(t, err)
	defer host.Close()

	tmuxSock := filepath.Join(sockDir, "t.sock")
	host.StartSessions(tmuxSock)
	if slices.Contains(host.DisabledTools(), device.ToolSessionStart) {
		t.Fatalf("StartSessions failed for socket %q", tmuxSock)
	}

	startRes := host.Execute(t.Context(), device.ExecRequest{
		Name: device.ToolSessionStart,
		Args: json.RawMessage(`{"name":"mac_smoke"}`),
	})
	if startRes.IsError {
		t.Fatalf("session_start failed: %+v", startRes.Value)
	}
	t.Cleanup(func() {
		_ = host.Execute(context.Background(), device.ExecRequest{
			Name: device.ToolSessionKill,
			Args: json.RawMessage(`{"name":"mac_smoke"}`),
		})
	})

	marker := fmt.Sprintf("MAC_TMUX_OK_%d", time.Now().UnixNano())
	sendRes := host.Execute(t.Context(), device.ExecRequest{
		Name: device.ToolSessionSend,
		Args: json.RawMessage(fmt.Sprintf(`{"name":"mac_smoke","text":"echo %s","enter":true}`, marker)),
	})
	if sendRes.IsError {
		t.Fatalf("session_send failed: %+v", sendRes.Value)
	}

	deadline := time.Now().Add(5 * time.Second)
	seen := false
	for time.Now().Before(deadline) {
		readRes := host.Execute(t.Context(), device.ExecRequest{
			Name: device.ToolSessionRead,
			Args: json.RawMessage(`{"name":"mac_smoke","lines":50}`),
		})
		if !readRes.IsError {
			raw, _ := json.Marshal(readRes.Value)
			if strings.Contains(string(raw), marker) {
				seen = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !seen {
		t.Fatalf("session_read did not observe %q within 5s", marker)
	}

	killRes := host.Execute(t.Context(), device.ExecRequest{
		Name: device.ToolSessionKill,
		Args: json.RawMessage(`{"name":"mac_smoke"}`),
	})
	if killRes.IsError {
		t.Fatalf("session_kill failed: %+v", killRes.Value)
	}
}
