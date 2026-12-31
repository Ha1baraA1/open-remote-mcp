//go:build linux

package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func newTestTerminal(t *testing.T, cfg Config) *Host {
	t.Helper()
	return newTestTerminalOnSocket(t, cfg, filepath.Join(tmuxTestSocketDir(t), "socket"))
}

func newTestTerminalOnSocket(t *testing.T, cfg Config, socket string) *Host {
	t.Helper()
	if cfg.Workspace == "" {
		cfg.Workspace = t.TempDir()
	}
	if cfg.Shell == "" {
		cfg.Shell = "/bin/sh"
	}
	term, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	testutil.NoError(t, err)
	term.StartSessions(socket)
	t.Cleanup(func() { term.Close() })
	return term
}

func fakeShell(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "login-shell")
	testutil.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0700))
	return path
}

func TestCommandUsesOneSettingsSnapshotDuringInstall(t *testing.T) {
	oldWorkspace, newWorkspace := t.TempDir(), t.TempDir()
	for _, dir := range []string{oldWorkspace, newWorkspace} {
		testutil.NoError(t, os.Mkdir(filepath.Join(dir, "child"), 0700))
	}
	oldShell := fakeShell(t, `eval "$2" && printf 'old|%s|%s' "$PWD" "$SNAPSHOT_MARK"`+"\n")
	newShell := fakeShell(t, `eval "$2" && printf 'new|%s|%s' "$PWD" "$SNAPSHOT_MARK"`+"\n")
	term := newTestTerminal(t, Config{Workspace: oldWorkspace, Shell: oldShell, ExtraEnv: map[string]string{"SNAPSHOT_MARK": "old"}})
	old := term.cfg.Load()
	prepared, err := term.Prepare(context.Background(), Config{Workspace: newWorkspace, Shell: newShell, ExtraEnv: map[string]string{"SNAPSHOT_MARK": "new"}})
	testutil.NoError(t, err)
	prepared.Install()
	newSettings := term.cfg.Load()
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				term.cfg.Store(old)
				term.cfg.Store(newSettings)
				runtime.Gosched()
			}
		}
	}()
	defer func() { close(stop); <-done }()
	wantOld := "old|" + filepath.Join(oldWorkspace, "child") + "|old"
	wantNew := "new|" + filepath.Join(newWorkspace, "child") + "|new"
	for range 100 {
		result := execute(t, term, "run_command", map[string]any{"command": ":", "cwd": "child"})
		testutil.Requiref(t, !result.IsError, "command failed: %+v", result)
		output := result.Value.(commandResult).Stdout
		testutil.Requiref(t, output == wantOld || output == wantNew, "command mixed settings: %q, want %q or %q", output, wantOld, wantNew)
	}
}

// descendantFixture keeps the child blocked until cleanup. Its ready FIFO is
// held open by the child, so EOF proves it exited without a timed sleep.
type descendantFixture struct {
	readyFD       int
	parentRelease *os.File
}

func newControlFIFO(t *testing.T, workspace, name string) *os.File {
	t.Helper()
	path := filepath.Join(workspace, name)
	testutil.NoError(t, unix.Mkfifo(path, 0600))
	control, err := os.OpenFile(path, os.O_RDWR, 0)
	testutil.NoError(t, err)
	// Closing the FIFO releases the shell on test failure as well.
	t.Cleanup(func() { control.Close() })
	return control
}

func newDescendantFixture(t *testing.T, workspace string) *descendantFixture {
	t.Helper()
	readyPath := filepath.Join(workspace, "child-ready")
	testutil.NoError(t, unix.Mkfifo(readyPath, 0600))
	readyFD, err := unix.Open(readyPath, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	testutil.NoError(t, err)
	t.Cleanup(func() { unix.Close(readyFD) })
	newControlFIFO(t, workspace, "child-release")
	return &descendantFixture{readyFD: readyFD, parentRelease: newControlFIFO(t, workspace, "parent-release")}
}

func (f *descendantFixture) waitReady(t *testing.T) {
	t.Helper()
	revents := pollTestFIFO(t, f.readyFD)
	testutil.Requiref(t, revents&unix.POLLIN != 0 && revents&unix.POLLHUP == 0, "child did not remain alive after becoming ready: poll events %#x", revents)
	var ready [1]byte
	if n, err := unix.Read(f.readyFD, ready[:]); err != nil || n != 1 || ready[0] != 'R' {
		t.Fatalf("child readiness = %q (%d bytes, %v)", ready, n, err)
	}
}

func (f *descendantFixture) releaseParent(t *testing.T) {
	t.Helper()
	releaseTestFIFO(t, f.parentRelease)
}

func releaseTestFIFO(t *testing.T, control *os.File) {
	t.Helper()
	if _, err := control.WriteString("go\n"); err != nil {
		t.Fatal(err)
	}
}

func (f *descendantFixture) waitExited(t *testing.T) {
	t.Helper()
	if revents := pollTestFIFO(t, f.readyFD); revents&unix.POLLHUP == 0 {
		t.Fatalf("child did not exit: poll events %#x", revents)
	}
}

func pollTestFIFO(t *testing.T, fd int) int16 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatal("timed out waiting for child FIFO")
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(remaining.Milliseconds()+1))
		if err == unix.EINTR {
			continue
		}
		testutil.NoError(t, err)
		if n != 0 {
			return fds[0].Revents
		}
	}
}

func TestShellEnvironmentPaths(t *testing.T) {
	const prefix = "/data/data/com.termux/files/usr"
	for _, tc := range []struct {
		name, goos, prefix  string
		shells, envPrograms []string
	}{
		{"linux", "linux", prefix, []string{"/bin/bash", "/bin/sh"}, []string{"/usr/bin/env", "/bin/env"}},
		{"termux", "android", prefix, []string{prefix + "/bin/bash", prefix + "/bin/sh", "/system/bin/sh"}, []string{prefix + "/bin/env", "/system/bin/env"}},
		{"stock Android", "android", "", []string{"/system/bin/sh"}, []string{"/system/bin/env"}},
		{"relative prefix", "android", "workspace/usr", []string{"/system/bin/sh"}, []string{"/system/bin/env"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shells, envPrograms := shellEnvironmentPaths(tc.goos, tc.prefix)
			if !slices.Equal(shells, tc.shells) || !slices.Equal(envPrograms, tc.envPrograms) {
				t.Fatalf("shells = %v, env programs = %v; want %v and %v", shells, envPrograms, tc.shells, tc.envPrograms)
			}
		})
	}
}

func TestLoginEnvironmentSnapshot(t *testing.T) {
	t.Setenv("TERMINAL_AGENT_TOKEN", "agent-token-secret")
	t.Setenv("REMOTE_MCP_TEST_SECRET", "hub-secret")
	t.Setenv("agent_release_signing_key", "inherited-signing-key")
	t.Setenv("GOMEMLIMIT", "64MiB")
	t.Setenv("GOGC", "90")
	t.Setenv("GOMAXPROCS", "2")
	t.Setenv("HOST_INHERITED_VALUE", "kept-from-agent")
	shell := fakeShell(t, `if [ "$1" = -lic ]; then
    if [ -n "${TERMINAL_AGENT_TOKEN:-}${REMOTE_MCP_TEST_SECRET:-}${agent_release_signing_key:-}${GOMEMLIMIT:-}${GOGC:-}${GOMAXPROCS:-}" ]; then exit 9; fi
    printf 'startup noise without newline'
    export HOST_LOGIN_VALUE='from-login'
    export HOST_MULTILINE_VALUE='line one
line two=with-equals'
    export TERMINAL_AGENT_TOKEN='startup-token'
    export REMOTE_MCP_TEST_SECRET='startup-secret'
    export Agent_Release_Signing_Key='startup-signing-key'
    export GOGC=120
    /bin/sh -c "$2"
    printf 'trailing startup noise'
else
    exec /bin/sh -c "$2"
fi
`)
	term := newTestTerminal(t, Config{Shell: shell, InheritLoginEnv: true, TokenEnv: "TERMINAL_AGENT_TOKEN", ExtraEnv: map[string]string{
		"HOST_EXTRA_VALUE": "extra", "HOST_LOGIN_VALUE": "override", "GOMAXPROCS": "3",
	}})
	values := environmentMap(term.Environment())
	wantValues := map[string]string{
		"HOST_INHERITED_VALUE": "kept-from-agent", "HOST_LOGIN_VALUE": "override",
		"HOST_MULTILINE_VALUE": "line one\nline two=with-equals", "HOST_EXTRA_VALUE": "extra",
		"GOGC": "120", "GOMAXPROCS": "3",
	}
	for name, want := range wantValues {
		if values[name] != want {
			t.Errorf("environment %s = %q, want %q", name, values[name], want)
		}
	}
	for name := range values {
		key := strings.ToUpper(name)
		if name == "TERMINAL_AGENT_TOKEN" || name == "GOMEMLIMIT" || strings.HasPrefix(key, "REMOTE_MCP_") || strings.HasPrefix(key, "AGENT_RELEASE_SIGNING_") {
			t.Fatalf("agent environment inherited: %s", name)
		}
	}
	copy := term.Environment()
	copy[0] = "CHANGED=outside"
	testutil.Require(t, environmentMap(term.Environment())["CHANGED"] == "", "Environment must return a copy")
	for range 2 {
		result := execute(t, term, "run_command", map[string]any{"command": `printf '%s' "$HOST_EXTRA_VALUE"`})
		testutil.Requiref(t, !result.IsError && result.Value.(commandResult).Stdout == "extra", "snapshot command: %+v", result)
	}
}

func TestLoginEnvironmentFallbackAndTimeout(t *testing.T) {
	t.Setenv("HOST_FALLBACK_VALUE", "retained")
	shell := fakeShell(t, "printf 'startup-secret'\nexit 1\n")
	var logs bytes.Buffer
	term, err := New(context.Background(), Config{Workspace: t.TempDir(), Shell: shell, InheritLoginEnv: true}, slog.New(slog.NewTextHandler(&logs, nil)))
	testutil.NoError(t, err)
	defer term.Close()
	if environmentMap(term.Environment())["HOST_FALLBACK_VALUE"] != "retained" || !strings.Contains(logs.String(), "WARN") || strings.Contains(logs.String(), "startup-secret") {
		t.Fatalf("fallback environment or diagnostics are incorrect: %s", logs.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	blocking := fakeShell(t, "sleep 30\n")
	started := time.Now()
	if _, err := loginEnvironment(ctx, blocking, t.TempDir(), filterTerminalEnvironment(os.Environ(), "", false), time.Second); err == nil {
		t.Fatal("blocked login probe was not cancelled")
	}
	if time.Since(started) > 4*time.Second {
		t.Fatal("login probe did not honor cancellation")
	}
}

func TestShellCommandAndValidation(t *testing.T) {
	term := newTestTerminal(t, Config{ExtraEnv: map[string]string{"HOST_CUSTOM_VALUE": "hello host"}})
	result := execute(t, term, "run_command", map[string]any{"command": `printf '%s' "$HOST_CUSTOM_VALUE" | tr '[:lower:]' '[:upper:]' > answer.txt; cat answer.txt; printf 'diagnostic' >&2; exit 7`})
	testutil.Requiref(t, !result.IsError, "shell command failed: %+v", result)
	command := result.Value.(commandResult)
	testutil.Requiref(t, command.ExitCode == 7 && command.Stdout == "HELLO HOST" && command.Stderr == "diagnostic", "unexpected shell result: %+v", command)
	for _, args := range []map[string]any{{"argv": []string{"true"}}, {"command": ""}, {"command": "true", "timeout_seconds": 0}, {"command": "true", "timeout_seconds": 46}, {"command": "hello\x00world"}} {
		if got := execute(t, term, "run_command", args); !got.IsError {
			t.Errorf("invalid command accepted: %+v", args)
		}
	}
	result = execute(t, term, "run_command", map[string]any{"command": `head -c 70000 /dev/zero | tr '\000' x`})
	if result.IsError || result.Value.(commandResult).Truncated || len(result.Value.(commandResult).Stdout) != 70000 {
		t.Fatalf("command still used the former output limit: %+v", result.IsError)
	}
	result = execute(t, term, "run_command", map[string]any{"command": fmt.Sprintf("head -c %d /dev/zero | tr '\\000' x", maxOutput+1)})
	if result.IsError || result.Meta == nil || !result.Meta.Truncated || !result.Value.(commandResult).Truncated ||
		len(result.Value.(commandResult).Stdout) != maxOutput-4 {
		t.Fatalf("output limit not applied: %+v", result.IsError)
	}
	commandText := strings.Repeat(" ", maxInput-len("printf large-command")) + "printf large-command"
	result = execute(t, term, "run_command", map[string]any{"command": commandText})
	testutil.Require(t, !result.IsError && result.Value.(commandResult).Stdout == "large-command", "command at the expanded input boundary was rejected")
	if got := execute(t, term, "run_command", map[string]any{"command": commandText + " "}); !got.IsError {
		t.Fatal("command above the input byte limit was accepted")
	}
}

func TestCommandEnvironmentOverrides(t *testing.T) {
	term := newTestTerminal(t, Config{ExtraEnv: map[string]string{"CALL_VALUE": "configured", "CALL_EMPTY": "default"}})
	const command = `printf '%s|%s|%s' "$CALL_VALUE" "${CALL_EMPTY-unset}" "$GOMAXPROCS"`
	const special = "中文 'quote' \"double\" $value\nnext=line"
	job := testRequest(t, "run_command", map[string]any{
		"command": command, "env": map[string]string{"CALL_VALUE": special, "CALL_EMPTY": "", "GOMAXPROCS": "3"},
	})
	job.Timeout = time.Minute
	done := term.executeAsync(t.Context(), job)
	syncResult := execute(t, term, "run_command", map[string]any{
		"command": command, "env": map[string]string{"CALL_VALUE": "sync", "GOMAXPROCS": "2"},
	})
	jobResult := awaitCommand(t, done, 5*time.Second)
	unchanged := execute(t, term, "run_command", commandArgs{Command: command})
	for _, tc := range []struct {
		result device.Result
		want   string
	}{{syncResult, "sync|default|2"}, {jobResult, special + "||3"}, {unchanged, "configured|default|"}} {
		got, ok := tc.result.Value.(commandResult)
		if tc.result.IsError || !ok || got.ExitCode != 0 || got.Stdout != tc.want {
			t.Fatalf("command result = %+v, want stdout %q", tc.result, tc.want)
		}
	}
}

func TestRequestEnvironmentValidation(t *testing.T) {
	term := newTestTerminal(t, Config{TokenEnv: "CUSTOM_AGENT_TOKEN"})
	names := map[string]string{strings.Repeat("a", 128): ""}
	for i := range 31 {
		names[fmt.Sprintf("K%d", i)] = ""
	}
	full := strings.Repeat("x", 4096)
	limit := map[string]string{"A": full, "B": full, "C": full, "D": full[:4092]}
	for _, env := range []map[string]string{{}, names, limit} {
		if got := execute(t, term, "run_command", map[string]any{"command": "true", "env": env}); got.IsError {
			t.Fatalf("valid env: %+v", got)
		}
	}
	names["extra"] = ""
	limit["D"] += "x"
	for name, env := range map[string]any{
		"null":          nil,
		"null value":    map[string]any{"A": nil},
		"numeric value": map[string]int{"A": 1},
		"invalid name":  map[string]string{"BAD-NAME": ""},
		"NUL":           map[string]string{"A": "a\x00b"},
		"token":         map[string]string{"CUSTOM_AGENT_TOKEN": "x"},
		"private":       map[string]string{"remote_mcp_test": "x"},
		"signing":       map[string]string{"AGENT_RELEASE_SIGNING_TEST": "x"},
		"too many":      names,
		"long name":     map[string]string{strings.Repeat("a", 129): ""},
		"long value":    map[string]string{"A": strings.Repeat("界", 1366)},
		"total":         limit,
	} {
		t.Run(name, func(t *testing.T) {
			for tool, args := range map[string]map[string]any{
				"run_command":   {"command": "true", "env": env},
				"session_start": {"name": "reject", "env": env},
			} {
				got := execute(t, term, tool, args)
				if !got.IsError || !strings.Contains(got.Value.(map[string]string)["error"], "env") {
					t.Errorf("%s did not reject invalid env: %+v", tool, got)
				}
			}
		})
	}
}

func TestCommandStdin(t *testing.T) {
	term := newTestTerminal(t, Config{})
	fullStdin := "PREFIX_0000_" + strings.Repeat("<>&界\n", (maxInput-32)/7)
	fullStdin += strings.Repeat("Z", maxInput-len(fullStdin))
	fullCommand := strings.Repeat(" ", maxInput-len("cat")) + "cat"

	for _, tc := range []struct {
		name string
		raw  json.RawMessage
		args map[string]any
		want string
	}{
		{
			name: "omitted stdin sends immediate EOF",
			raw:  json.RawMessage(`{"command":"cat"}`),
			want: "",
		},
		{
			name: "empty stdin sends immediate EOF",
			args: map[string]any{"command": "cat", "stdin": ""},
			want: "",
		},
		{
			name: "multiline sh with positional arg and quotes",
			args: map[string]any{
				"command": "set -- arg-one\nIFS= read -r first\nrest=$(cat)\nprintf '%s|%s|%s' \"$1\" \"$first\" \"$rest\"",
				"stdin":   "line1 $1 'single' \"double\"\nline2 `literal` 界\nline3",
			},
			want: "arg-one|line1 $1 'single' \"double\"|line2 `literal` 界\nline3",
		},
		{
			name: "64 KiB command and 64 KiB stdin simultaneously",
			args: map[string]any{"command": fullCommand, "stdin": fullStdin},
			want: fullStdin,
		},
		{
			name: "child exits early without reading 64 KiB stdin",
			args: map[string]any{"command": "printf early-ok; exit 0", "stdin": fullStdin},
			want: "early-ok",
		},
		{
			name: "detached descendant inheriting stdin does not block early exit",
			args: map[string]any{"command": "(sleep 30 >/dev/null 2>&1) & printf detached-ok; exit 0", "stdin": fullStdin},
			want: "detached-ok",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := device.ExecRequest{Name: "run_command", Args: tc.raw}
			if tc.raw == nil {
				req = testRequest(t, "run_command", tc.args)
			}
			result := term.Execute(t.Context(), req)
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != 0 || value.Stdout != tc.want {
				t.Fatalf("unexpected result: error=%v exit=%d stdout_len=%d stderr=%q", result.IsError, value.ExitCode, len(value.Stdout), value.Stderr)
			}
		})
	}

	if _, err := exec.LookPath("python3"); err == nil {
		t.Run("python3 dash executes script from stdin", func(t *testing.T) {
			script := "import sys\nmsg = \"多行 $1 'single' \\\"double\\\"\"\nsys.stdout.write(f\"{sys.argv[1]}|{msg}\")\n"
			result := execute(t, term, "run_command", map[string]any{
				"command": `set -- py-arg; exec python3 - "$1"`,
				"stdin":   script,
			})
			value, ok := result.Value.(commandResult)
			want := `py-arg|多行 $1 'single' "double"`
			if result.IsError || !ok || value.ExitCode != 0 || value.Stdout != want {
				t.Fatalf("python3 - failed: %+v", result)
			}
		})
		t.Run("python3 child reads multiline UTF-8 stdin", func(t *testing.T) {
			payload := "FIRST_LINE_你好_$1\n" + strings.Repeat("middle-line-数据\n", 600) + "LAST_LINE_終"
			result := execute(t, term, "run_command", map[string]any{
				"command": `python3 -c 'import sys; sys.stdout.write(sys.stdin.read())'`,
				"stdin":   payload,
			})
			value, ok := result.Value.(commandResult)
			if result.IsError || !ok || value.ExitCode != 0 || value.Stdout != payload {
				t.Fatalf("python3 stdin mismatch: error=%v len=%d want_len=%d", result.IsError, len(value.Stdout), len(payload))
			}
		})
	}

	t.Run("async job execution streams stdin output", func(t *testing.T) {
		var streamed strings.Builder
		req := testRequest(t, "run_command", map[string]any{
			"command":         "cat",
			"stdin":           "async-job-stdin-界\nsecond-line",
			"timeout_seconds": 120,
		})
		req.Timeout = 5 * time.Minute
		req.Sink = func(stream, chunk string) {
			if stream == "stdout" {
				streamed.WriteString(chunk)
			}
		}
		result := term.Execute(t.Context(), req)
		value, ok := result.Value.(commandResult)
		if result.IsError || !ok || value.Stdout != "async-job-stdin-界\nsecond-line" || streamed.String() != value.Stdout {
			t.Fatalf("async stdin execution failed: result=%+v streamed=%q", result, streamed.String())
		}
	})

	for _, tc := range []struct {
		name string
		raw  json.RawMessage
	}{
		{
			name: "stdin exceeds 64 KiB",
			raw:  testRequest(t, "run_command", map[string]any{"command": "true", "stdin": strings.Repeat("a", maxInput+1)}).Args,
		},
		{
			name: "stdin contains NUL",
			raw:  testRequest(t, "run_command", map[string]any{"command": "true", "stdin": "before\x00after"}).Args,
		},
		{
			name: "stdin is explicit null",
			raw:  json.RawMessage(`{"command":"true","stdin":null}`),
		},
		{
			name: "stdin is non-string",
			raw:  json.RawMessage(`{"command":"true","stdin":123}`),
		},
		{
			name: "raw JSON exceeds expanded budget",
			raw:  json.RawMessage(`{"command":"true","stdin":"` + strings.Repeat(`\u0041`, 2*maxInput+maxEnvBytes+(8<<10)) + `"}`),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := term.Execute(t.Context(), device.ExecRequest{Name: "run_command", Args: tc.raw}); !got.IsError {
				t.Fatalf("invalid stdin request accepted: %s", tc.name)
			}
		})
	}
}

func TestCommandTimeoutKillsDescendants(t *testing.T) {
	t.Parallel()
	term := newTestTerminal(t, Config{})
	fixture := newDescendantFixture(t, term.Workspace())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := term.executeAsync(ctx, device.ExecRequest{Name: "run_command", Args: json.RawMessage(`{"command":"(exec 3>child-ready; printf R >&3; read -r ignored < child-release) & wait","timeout_seconds":1}`)})
	fixture.waitReady(t)
	checkCommandTimeout(t, awaitCommand(t, done, 5*time.Second), "command_timeout")
	fixture.waitExited(t)
}

func TestCommandTimeoutReturnsPartialOutputAndStatus(t *testing.T) {
	t.Parallel()
	term := newTestTerminal(t, Config{})
	result := execute(t, term, "run_command", map[string]any{
		"command":         "printf 'before-hang\\n'; printf 'warn-msg\\n' >&2; sleep 10",
		"timeout_seconds": 1,
	})
	checkCommandTimeout(t, result, "command_timeout")
	details := result.Value.(map[string]any)
	if details["stdout"] != "before-hang\n" || details["stderr"] != "warn-msg\n" {
		t.Fatalf("partial output lost on command_timeout: %+v", details)
	}
}

func TestCommandStreamDeliversOutputWhileRunning(t *testing.T) {
	t.Parallel()
	term := newTestTerminal(t, Config{})
	release := newControlFIFO(t, term.Workspace(), "parent-release")
	term.checkLiveOutput(t, device.ExecRequest{
		Name:    "run_command",
		Args:    json.RawMessage(`{"command":"printf 'first\\347'; printf diagnostic >&2; read -r ignored < parent-release; printf '\\225\\214last'"}`),
		Timeout: 10 * time.Second,
	}, streamExpectation{
		first: "first", stderr: "diagnostic", last: "界last",
		liveTimeout: 4 * time.Second, finishTimeout: 5 * time.Second,
		release: func() { releaseTestFIFO(t, release) },
	})
}

func TestCommandStreamContextDeadlineKillsDescendants(t *testing.T) {
	t.Parallel()
	term := newTestTerminal(t, Config{})
	fixture := newDescendantFixture(t, term.Workspace())
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	done := term.executeAsync(ctx, device.ExecRequest{
		Name:    "run_command",
		Args:    json.RawMessage(`{"command":"(exec 3>child-ready; printf R >&3; read -r ignored < child-release) & wait"}`),
		Timeout: 10 * time.Second,
		Sink:    func(string, string) {},
	})
	fixture.waitReady(t)
	checkCommandTimeout(t, awaitCommand(t, done, 5*time.Second), "timeout")
	fixture.waitExited(t)
}

func TestCommandProcessTiming(t *testing.T) {
	term := newTestTerminal(t, Config{})
	started := time.Now()
	result := execute(t, term, "run_command", map[string]any{"command": "sleep 0.05; exit 7"})
	if result.IsError || result.Meta == nil || result.Meta.ExitCode == nil || *result.Meta.ExitCode != 7 || result.ProcessMs == nil || *result.ProcessMs < 40 || *result.ProcessMs > time.Since(started).Milliseconds() {
		t.Fatalf("command timing or exit code missing: %+v", result)
	}

	invalid := execute(t, term, "run_command", map[string]any{"command": ""})
	testutil.Requiref(t, invalid.IsError && invalid.ProcessMs == nil, "invalid command acquired process timing: %+v", invalid)
	encoded, err := json.Marshal(result)
	testutil.Requiref(t, err == nil && !bytes.Contains(encoded, []byte("process_ms")), "local process timing leaked into tool result: %s, %v", encoded, err)
}

func commandWithBlockedChild(t *testing.T, command string) commandResult {
	t.Helper()
	term := newTestTerminal(t, Config{})
	fixture := newDescendantFixture(t, term.Workspace())
	const child = "(exec 3>child-ready; printf R >&3; read -r ignored < child-release) "
	done := term.executeAsync(t.Context(), testRequest(t, "run_command", commandArgs{Command: child + command}))
	fixture.waitReady(t)
	fixture.releaseParent(t)
	result := awaitCommand(t, done, 5*time.Second)
	testutil.Requiref(t, !result.IsError, "command failed: %+v", result)
	fixture.waitExited(t)
	return result.Value.(commandResult)
}

func TestCommandNormalExitKillsDetachedDescendants(t *testing.T) {
	commandWithBlockedChild(t, "</dev/null >/dev/null 2>&1 & read -r ignored < parent-release")
}

func TestCommandNormalExitKillsDescendantsHoldingOutputPipes(t *testing.T) {
	output := commandWithBlockedChild(t, "& read -r ignored < parent-release; printf parent; printf diagnostic >&2")
	testutil.Requiref(t, output.Stdout == "parent" && output.Stderr == "diagnostic", "unexpected command output: %+v", output)
}

func TestCommandCancellationPreservesChildCleanupOutput(t *testing.T) {
	term := newTestTerminal(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := term.executeAsync(ctx, device.ExecRequest{Name: "run_command", Args: json.RawMessage(`{"command":"(trap 'sleep 0.1; printf child-cleaned >&2; exit' TERM; printf ready > ready; while :; do sleep 1; done) & trap 'exit' TERM; while [ ! -f ready ]; do :; done; wait"}`)})
	waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "ready"))
	cancel()
	result := awaitCommand(t, done, 5*time.Second)
	details, ok := result.Value.(map[string]any)
	if !result.IsError || !ok || details["error"] != context.Canceled.Error() || result.Meta == nil || result.Meta.Status != "cancelled" || !strings.Contains(details["stderr"].(string), "child-cleaned") {
		t.Fatalf("cancelled command lost child cleanup output: %+v", result)
	}
}

func TestRealZshLoginEnvironment(t *testing.T) {
	shell, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh is unavailable")
	}
	dir := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(dir, ".zshrc"), []byte("printf 'zsh startup noise'\nexport HOST_ZSH_RC_VALUE=loaded\n"), 0600))
	env := environmentMap(filterTerminalEnvironment(os.Environ(), "", false))
	env["ZDOTDIR"] = dir
	snapshot, err := loginEnvironment(context.Background(), shell, dir, environmentList(env), 5*time.Second)
	testutil.Requiref(t, err == nil && environmentMap(snapshot)["HOST_ZSH_RC_VALUE"] == "loaded", "interactive login .zshrc not loaded: %v", err)
}

func TestRunCommandPOSIXShEnvOverridesAndCanonicalWorkspace(t *testing.T) {
	base := t.TempDir()
	realWS := filepath.Join(base, "real-workspace")
	aliasWS := filepath.Join(base, "workspace-link")
	testutil.NoError(t, os.Mkdir(realWS, 0700))
	testutil.NoError(t, os.Symlink(realWS, aliasWS))

	cpBin, err := exec.LookPath("cp")
	testutil.NoError(t, err)
	envBin, err := exec.LookPath("env")
	testutil.NoError(t, err)
	catBin, err := exec.LookPath("cat")
	testutil.NoError(t, err)

	shTerm := newTestTerminal(t, Config{
		Workspace:       aliasWS,
		Shell:           "/bin/sh",
		InheritLoginEnv: false,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"DEVICE_EXTRA": "sh-device-secret"},
	})
	testutil.Requiref(t, shTerm.Workspace() == realWS, "terminal Workspace() = %q, want canonical %q", shTerm.Workspace(), realWS)

	cmdlineFile := filepath.Join(base, "sh-cmdline")
	envFile := filepath.Join(base, "sh-env")
	specialVal := "a'b \"c\" $HOME $(echo NO) `echo NO`\nline2"
	res := execute(t, shTerm, "run_command", map[string]any{
		"command": fmt.Sprintf("# leading comment\n%q /proc/$$/cmdline %q\n%q -0 > %q\nprintf '%%s|%%s|%%s|%%s|%%s|%%s' \"$(pwd)\" \"$DEVICE_EXTRA\" \"${EMPTY_VAR+set}:$EMPTY_VAR\" \"$PATH\" \"$SPECIAL\" \"$(%q)\"", cpBin, cmdlineFile, envBin, envFile, catBin),
		"stdin":   "sh-stdin-ok",
		"env": map[string]string{
			"PATH":      "/nonexistent-sh-bin",
			"EMPTY_VAR": "",
			"SPECIAL":   specialVal,
		},
	})
	testutil.Requiref(t, !res.IsError && res.Value.(commandResult).ExitCode == 0, "/bin/sh run_command failed: %+v", res)
	wantStdout := realWS + "|sh-device-secret|set:|/nonexistent-sh-bin|" + specialVal + "|sh-stdin-ok"
	if got := res.Value.(commandResult).Stdout; got != wantStdout || res.Value.(commandResult).Stderr != "" {
		t.Fatalf("/bin/sh stdout=%q stderr=%q, want %q", got, res.Value.(commandResult).Stderr, wantStdout)
	}
	envBytes, err := os.ReadFile(envFile)
	testutil.NoError(t, err)
	for _, entry := range strings.Split(string(envBytes), "\x00") {
		if strings.HasPrefix(entry, "__RMCP_") || strings.HasPrefix(entry, "TERMINAL_AGENT_TOKEN=") {
			t.Fatalf("unexpected leaked /bin/sh env entry %q", entry)
		}
	}
	cmdlineBytes, err := os.ReadFile(cmdlineFile)
	testutil.NoError(t, err)
	for _, secret := range []string{"sh-device-secret", "/nonexistent-sh-bin", "TERMINAL_AGENT_TOKEN", "__RMCP_V_"} {
		if strings.Contains(string(cmdlineBytes), secret) {
			t.Fatalf("/bin/sh argv leaked %q in cmdline %q", secret, string(cmdlineBytes))
		}
	}

	// Login /bin/sh (.profile): scrub exported + unexported + case-folded token vars,
	// survive adversarial multiline values, and suppress xtrace secret leaks while restoring -x.
	shHome := filepath.Join(base, "sh-home")
	testutil.NoError(t, os.Mkdir(shHome, 0700))
	t.Setenv("HOME", shHome)
	testutil.NoError(t, os.WriteFile(filepath.Join(shHome, ".profile"), []byte(
		"IFS=':'\n"+
			"export REMOTE_MCP_SH_EXP='sh-exp-secret'\n"+
			"REMOTE_MCP_SH_UNEXP='sh-unexp-secret'\n"+
			"Agent_Release_Signing_Sh='sh-sign-secret'\n"+
			"terminal_agent_token='sh-case-token-secret'\n"+
			"ADVERSARIAL='line1\nREMOTE_MCP_BAD space=1\n* ? [a-z]'\n"+
			"set -x\n",
	), 0600))
	shLoginTerm := newTestTerminal(t, Config{
		Workspace:       realWS,
		Shell:           "/bin/sh",
		InheritLoginEnv: true,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"DEVICE_EXTRA": "sh-login-xtrace-secret"},
	})
	shLoginRes := execute(t, shLoginTerm, "run_command", map[string]any{
		"command": `opts="$-"; set +x; printf '%s|%s|%s|%s|%s|%s|%s' "$IFS" "$DEVICE_EXTRA" "${REMOTE_MCP_SH_EXP-ok}" "${REMOTE_MCP_SH_UNEXP-ok}" "${Agent_Release_Signing_Sh-ok}" "${terminal_agent_token-ok}" "$opts"`,
	})
	testutil.Requiref(t, !shLoginRes.IsError && shLoginRes.Value.(commandResult).ExitCode == 0, "/bin/sh login run_command failed: %+v", shLoginRes)
	shOut := shLoginRes.Value.(commandResult)
	if !strings.HasPrefix(shOut.Stdout, ":|sh-login-xtrace-secret|ok|ok|ok|ok|") || !strings.Contains(strings.Split(shOut.Stdout, "|")[6], "x") {
		t.Fatalf("/bin/sh login stdout = %q, want scrubbed vars and restored -x", shOut.Stdout)
	}
	for _, secret := range []string{"sh-login-xtrace-secret", "__RMCP_", "sh-exp-secret", "sh-unexp-secret", "sh-sign-secret", "sh-case-token-secret"} {
		if strings.Contains(shOut.Stderr, secret) {
			t.Fatalf("/bin/sh xtrace stderr leaked %q: %q", secret, shOut.Stderr)
		}
	}

	testutil.NoError(t, os.WriteFile(filepath.Join(shHome, ".profile"), []byte("readonly REMOTE_MCP_SH_LOCKED=1\n"), 0600))
	shReadonly := execute(t, shLoginTerm, "run_command", map[string]any{"command": "printf 'SHOULD_NOT_RUN'"})
	testutil.Requiref(t, !shReadonly.IsError && shReadonly.Value.(commandResult).ExitCode != 0 &&
		shReadonly.Value.(commandResult).Stdout == "", "/bin/sh readonly reserved var did not fail closed: %+v", shReadonly)
}

func TestRunCommandEnvOverridesZshStartupScriptsAndHonorsInheritLoginEnv(t *testing.T) {
	shell, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh is unavailable")
	}
	zdotdir := t.TempDir()
	callZdotdir := filepath.Join(zdotdir, "per-call-zdotdir")
	testutil.NoError(t, os.Mkdir(callZdotdir, 0700))
	testutil.NoError(t, os.WriteFile(filepath.Join(callZdotdir, ".zshenv"), []byte("echo UNTRUSTED_CALL_ZDOTDIR >&2\nexit 99\n"), 0600))
	t.Setenv("ZDOTDIR", zdotdir)
	// .zshenv runs on every zsh invocation (-c and -lc); .zprofile runs only on login (-lc).
	testutil.NoError(t, os.WriteFile(filepath.Join(zdotdir, ".zshenv"), []byte(
		"export PYTHONPATH=/from-zshenv\nexport CGO_ENABLED=1\nexport DEVICE_EXTRA=clobbered-by-zshenv\nexport TERMINAL_AGENT_TOKEN=leaked-from-zshenv\nexport REMOTE_MCP_ZSHENV_SECRET=leaked-zshenv-reserved\nexport Agent_Release_Signing_Zshenv=leaked-zshenv-signing\n",
	), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(zdotdir, ".zprofile"), []byte(
		"ZPROFILE_UNAME=$(uname -s)\nexport ZPROFILE_RAN=\"yes:$ZPROFILE_UNAME\"\nexport PYTHONPATH=/from-zprofile\nexport GOOS=plan9\nexport DEVICE_EXTRA=clobbered-by-zprofile\nexport TERMINAL_AGENT_TOKEN=leaked-from-zprofile\nexport REMOTE_MCP_PROFILE_SECRET=leaked-reserved\nexport AGENT_RELEASE_SIGNING_KEY=leaked-signing\nreadonly LOCKED_BY_PROFILE=1\n",
	), 0600))
	testutil.NoError(t, os.WriteFile(filepath.Join(zdotdir, ".zshrc"), []byte(
		"if [ \"${FAIL_INTERACTIVE_RC-}\" = 1 ]; then exit 77; fi\n",
	), 0600))

	assertNoReservedLeak := func(t *testing.T, rawEnv string) {
		t.Helper()
		for _, entry := range strings.Split(rawEnv, "\x00") {
			name, _, ok := strings.Cut(entry, "=")
			if !ok {
				continue
			}
			upper := strings.ToUpper(name)
			if strings.HasPrefix(name, "__RMCP_") || name == "TERMINAL_AGENT_TOKEN" ||
				strings.HasPrefix(upper, "REMOTE_MCP_") || strings.HasPrefix(upper, "AGENT_RELEASE_SIGNING_") {
				t.Fatalf("unexpected leaked env entry %q", entry)
			}
		}
	}

	loginTerm := newTestTerminal(t, Config{
		Shell:           shell,
		InheritLoginEnv: true,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"DEVICE_EXTRA": "device-secret-value"},
	})
	cpBin, err := exec.LookPath("cp")
	testutil.NoError(t, err)
	envBin, err := exec.LookPath("env")
	testutil.NoError(t, err)
	catBin, err := exec.LookPath("cat")
	testutil.NoError(t, err)
	cmdlineFile := filepath.Join(zdotdir, "cmdline")
	envFile := filepath.Join(zdotdir, "env")
	res := execute(t, loginTerm, "run_command", map[string]any{
		"command": fmt.Sprintf("# leading comment\n%q /proc/$$/cmdline %q\n%q -0 > %q\nprintf '%%s|%%s|%%s|%%s|%%s|%%s|%%s|%%s' \"$ZPROFILE_RAN\" \"$PYTHONPATH\" \"$CGO_ENABLED\" \"$GOOS\" \"$DEVICE_EXTRA\" \"${EMPTY_VAR+set}:$EMPTY_VAR\" \"$ZDOTDIR\" \"$(%q)\"", cpBin, cmdlineFile, envBin, envFile, catBin),
		"stdin":   "stdin-ok",
		"env": map[string]string{
			"PATH":        "/nonexistent-post-startup-bin",
			"ZDOTDIR":     callZdotdir,
			"PYTHONPATH":  "/from-call",
			"CGO_ENABLED": "0",
			"GOOS":        "windows",
			"EMPTY_VAR":   "",
			"SPECIAL":     "a'b $HOME\nline2",
		},
	})
	testutil.Requiref(t, !res.IsError && res.Value.(commandResult).ExitCode == 0, "login run_command failed: %+v", res)
	wantStdout := "yes:Linux|/from-call|0|windows|device-secret-value|set:|" + callZdotdir + "|stdin-ok"
	if got := res.Value.(commandResult).Stdout; got != wantStdout || res.Value.(commandResult).Stderr != "" {
		t.Fatalf("login run_command stdout=%q stderr=%q, want stdout=%q empty stderr", got, res.Value.(commandResult).Stderr, wantStdout)
	}
	envBytes, err := os.ReadFile(envFile)
	testutil.NoError(t, err)
	assertNoReservedLeak(t, string(envBytes))
	cmdlineBytes, err := os.ReadFile(cmdlineFile)
	testutil.NoError(t, err)
	for _, secret := range []string{"device-secret-value", "/from-call", "TERMINAL_AGENT_TOKEN", "__RMCP_V_"} {
		if strings.Contains(string(cmdlineBytes), secret) {
			t.Fatalf("argv leaked %q in cmdline %q", secret, string(cmdlineBytes))
		}
	}
	special := execute(t, loginTerm, "run_command", map[string]any{
		"command": `printf '%s' "$SPECIAL"`,
		"env":     map[string]string{"SPECIAL": "a'b $HOME\nline2\n"},
	})
	testutil.Requiref(t, !special.IsError && special.Value.(commandResult).Stdout == "a'b $HOME\nline2\n", "special env round-trip = %+v", special)

	// Device ExtraEnv PATH must not break login startup scripts (uname -s in .zprofile)
	// and must still take effect after startup scripts complete; interactive .zshrc
	// failure during Prepare falls back to -lc without leaking reserved variables.
	t.Setenv("FAIL_INTERACTIVE_RC", "1")
	extraPathTerm := newTestTerminal(t, Config{
		Shell:           shell,
		InheritLoginEnv: true,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"PATH": "/nonexistent-device-extra-bin"},
	})
	fallbackEnvFile := filepath.Join(zdotdir, "fallback-env")
	extraPathRes := execute(t, extraPathTerm, "run_command", map[string]any{
		"command": fmt.Sprintf("%q -0 > %q\nprintf '%%s|%%s' \"$ZPROFILE_RAN\" \"$PATH\"", envBin, fallbackEnvFile),
	})
	testutil.Requiref(t, !extraPathRes.IsError && extraPathRes.Value.(commandResult).ExitCode == 0 &&
		extraPathRes.Value.(commandResult).Stdout == "yes:Linux|/nonexistent-device-extra-bin" &&
		extraPathRes.Value.(commandResult).Stderr == "", "ExtraEnv PATH / -lc fallback run_command = %+v", extraPathRes)
	fallbackEnvBytes, err := os.ReadFile(fallbackEnvFile)
	testutil.NoError(t, err)
	assertNoReservedLeak(t, string(fallbackEnvBytes))
	t.Setenv("FAIL_INTERACTIVE_RC", "")

	readonlyConflict := execute(t, loginTerm, "run_command", map[string]any{
		"command": "printf 'SHOULD_NOT_RUN'",
		"env":     map[string]string{"LOCKED_BY_PROFILE": "2", "Z_AFTER": "skipped"},
	})
	testutil.Requiref(t, !readonlyConflict.IsError && readonlyConflict.Value.(commandResult).ExitCode != 0 &&
		readonlyConflict.Value.(commandResult).Stdout == "", "readonly env override did not fail closed: %+v", readonlyConflict)
	if bash, err := exec.LookPath("bash"); err == nil {
		bashEnvScript := filepath.Join(zdotdir, "bashenv.sh")
		testutil.NoError(t, os.WriteFile(bashEnvScript, []byte(
			"IFS=':'\nexport REMOTE_MCP_BASH_ENV=leaked-bash\nREMOTE_MCP_BASH_UNEXP=leaked-bash-unexp\nexport Agent_Release_Signing_Bash=leaked-bash-signing\nterminal_agent_token=leaked-bash-case-token\nexport TERMINAL_AGENT_TOKEN=leaked-bash-token\nset -x\n",
		), 0600))
		t.Setenv("BASH_ENV", bashEnvScript)
		bashTerm := newTestTerminal(t, Config{
			Shell:           bash,
			InheritLoginEnv: false,
			TokenEnv:        "TERMINAL_AGENT_TOKEN",
			ExtraEnv:        map[string]string{"DEVICE_EXTRA": "bash-xtrace-secret"},
		})
		bashEnvOut := filepath.Join(zdotdir, "bash-nonlogin-env")
		bashScrubRes := execute(t, bashTerm, "run_command", map[string]any{
			"command": fmt.Sprintf("%q -0 > %q\nprintf '%%s|%%s|%%s|%%s|%%s' \"$IFS\" \"$CALL_VAR\" \"${REMOTE_MCP_BASH_UNEXP-ok}\" \"${terminal_agent_token-ok}\" \"$-\"", envBin, bashEnvOut),
			"env":     map[string]string{"CALL_VAR": "bash-ok"},
		})
		testutil.Requiref(t, !bashScrubRes.IsError && bashScrubRes.Value.(commandResult).ExitCode == 0, "bash BASH_ENV scrub failed: %+v", bashScrubRes)
		bashOut := bashScrubRes.Value.(commandResult)
		if !strings.HasPrefix(bashOut.Stdout, ":|bash-ok|ok|ok|") || !strings.Contains(strings.Split(bashOut.Stdout, "|")[4], "x") {
			t.Fatalf("bash BASH_ENV stdout = %q", bashOut.Stdout)
		}
		for _, secret := range []string{"bash-xtrace-secret", "__RMCP_", "leaked-bash"} {
			if strings.Contains(bashOut.Stderr, secret) {
				t.Fatalf("bash xtrace stderr leaked %q: %q", secret, bashOut.Stderr)
			}
		}
		bashEnvBytes, err := os.ReadFile(bashEnvOut)
		testutil.NoError(t, err)
		assertNoReservedLeak(t, string(bashEnvBytes))

		bashReadonly := execute(t, bashTerm, "run_command", map[string]any{
			"command": "printf 'SHOULD_NOT_RUN'",
			"env":     map[string]string{"UID": "9999", "Z_AFTER": "skipped"},
		})
		testutil.Requiref(t, !bashReadonly.IsError && bashReadonly.Value.(commandResult).ExitCode != 0 &&
			bashReadonly.Value.(commandResult).Stdout == "", "bash readonly env override did not fail closed: %+v", bashReadonly)

		testutil.NoError(t, os.WriteFile(bashEnvScript, []byte("REMOTE_MCP_HIDDEN=1\nenable -n compgen\n"), 0600))
		bashNoCompgen := execute(t, bashTerm, "run_command", map[string]any{"command": "printf 'SHOULD_NOT_RUN'"})
		testutil.Requiref(t, !bashNoCompgen.IsError && bashNoCompgen.Value.(commandResult).ExitCode != 0 &&
			bashNoCompgen.Value.(commandResult).Stdout == "", "bash disabled compgen did not fail closed: %+v", bashNoCompgen)
		t.Setenv("BASH_ENV", "")
	}

	// Zsh KSH_ARRAYS + SH_WORD_SPLIT + GLOB_SUBST + set -x + unexported & case-variant token scrubbing,
	// plus symlinked sh -> zsh (emulate sh reading ~/.profile).
	kshZdot := filepath.Join(zdotdir, "ksh-zdot")
	testutil.NoError(t, os.Mkdir(kshZdot, 0700))
	testutil.NoError(t, os.WriteFile(filepath.Join(kshZdot, ".zshenv"), []byte(
		"setopt KSH_ARRAYS SH_WORD_SPLIT GLOB_SUBST\n"+
			"REMOTE_MCP_ZSH_UNEXP='zsh-unexp-secret'\n"+
			"terminal_agent_token='zsh-case-token-secret'\n"+
			"set -x\n",
	), 0600))
	t.Setenv("ZDOTDIR", kshZdot)
	kshZshTerm := newTestTerminal(t, Config{
		Shell:           shell,
		InheritLoginEnv: false,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"DEVICE_EXTRA": "zsh-ksh-xtrace-secret"},
	})
	kshRes := execute(t, kshZshTerm, "run_command", map[string]any{
		"command": `opts="$-"; set +x; printf '%s|%s|%s|%s' "$DEVICE_EXTRA" "${REMOTE_MCP_ZSH_UNEXP-ok}" "${terminal_agent_token-ok}" "$opts"`,
	})
	testutil.Requiref(t, !kshRes.IsError && kshRes.Value.(commandResult).ExitCode == 0, "zsh KSH_ARRAYS run_command failed: %+v", kshRes)
	kshOut := kshRes.Value.(commandResult)
	if !strings.HasPrefix(kshOut.Stdout, "zsh-ksh-xtrace-secret|ok|ok|") || !strings.Contains(strings.Split(kshOut.Stdout, "|")[3], "x") {
		t.Fatalf("zsh KSH_ARRAYS stdout = %q", kshOut.Stdout)
	}
	for _, secret := range []string{"zsh-ksh-xtrace-secret", "__RMCP_", "zsh-unexp-secret", "zsh-case-token-secret"} {
		if strings.Contains(kshOut.Stderr, secret) {
			t.Fatalf("zsh xtrace stderr leaked %q: %q", secret, kshOut.Stderr)
		}
	}

	shToZshDir := filepath.Join(zdotdir, "sh-to-zsh")
	testutil.NoError(t, os.Mkdir(shToZshDir, 0700))
	shToZsh := filepath.Join(shToZshDir, "sh")
	testutil.NoError(t, os.Symlink(shell, shToZsh))
	testutil.NoError(t, os.WriteFile(filepath.Join(shToZshDir, ".profile"), []byte(
		"export REMOTE_MCP_EMULATE_SH='emulate-sh-secret'\nREMOTE_MCP_EMULATE_UNEXP='emulate-unexp-secret'\n",
	), 0600))
	t.Setenv("HOME", shToZshDir)
	emulateShTerm := newTestTerminal(t, Config{
		Shell:           shToZsh,
		InheritLoginEnv: true,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"DEVICE_EXTRA": "emulate-sh-extra"},
	})
	emulateRes := execute(t, emulateShTerm, "run_command", map[string]any{
		"command": `printf '%s|%s|%s' "$DEVICE_EXTRA" "${REMOTE_MCP_EMULATE_SH-ok}" "${REMOTE_MCP_EMULATE_UNEXP-ok}"`,
	})
	testutil.Requiref(t, !emulateRes.IsError && emulateRes.Value.(commandResult).Stdout == "emulate-sh-extra|ok|ok", "sh -> zsh emulate sh failed: %+v", emulateRes)
	t.Setenv("ZDOTDIR", zdotdir)

	nonLoginTerm := newTestTerminal(t, Config{
		Shell:           shell,
		InheritLoginEnv: false,
		TokenEnv:        "TERMINAL_AGENT_TOKEN",
		ExtraEnv:        map[string]string{"DEVICE_EXTRA": "device-nonlogin"},
	})
	nonLoginEnvFile := filepath.Join(zdotdir, "nonlogin-env")
	nonLoginRes := execute(t, nonLoginTerm, "run_command", map[string]any{
		"command": `env -0 > "$ZDOTDIR/nonlogin-env"; printf '%s|%s|%s' "${ZPROFILE_RAN-no}" "$PYTHONPATH" "$DEVICE_EXTRA"`,
		"env":     map[string]string{"PYTHONPATH": "/nonlogin-call"},
	})
	testutil.Requiref(t, !nonLoginRes.IsError && nonLoginRes.Value.(commandResult).Stdout == "no|/nonlogin-call|device-nonlogin", "non-login run_command = %+v", nonLoginRes)
	nonLoginEnvBytes, err := os.ReadFile(nonLoginEnvFile)
	testutil.NoError(t, err)
	assertNoReservedLeak(t, string(nonLoginEnvBytes))
}

func TestTmuxLoginSessionEnvironment(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux is unavailable")
	}
	t.Setenv("REMOTE_MCP_TEST_SECRET", "never-in-tmux-server")
	term := newTestTerminal(t, Config{Shell: "/bin/bash", ExtraEnv: map[string]string{"HOST_SESSION_VALUE": "tmux-inherited"}})
	defer term.tmuxClient().runTmux(context.Background(), "kill-server")
	term.startTestSessions(t, "environment")
	if output, _, err := term.tmuxClient().runTmux(context.Background(), "show-environment", "-g"); err != nil || strings.Contains(output, "REMOTE_MCP_") || !strings.Contains(output, "HOST_SESSION_VALUE=tmux-inherited") {
		t.Fatalf("tmux server environment was not sanitized: %v", err)
	}
	command := `if shopt -q login_shell; then printf '%s' "$HOST_SESSION_VALUE" > login-result; fi`
	term.sendLine(t, "environment", command)
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, err := os.ReadFile(filepath.Join(term.Workspace(), "login-result"))
		if err == nil && string(data) == "tmux-inherited" {
			break
		}
		testutil.Requiref(t, !time.Now().After(deadline), "tmux shell did not start as a login shell: %s (%v)", data, err)
		time.Sleep(20 * time.Millisecond)
	}
	if result := execute(t, term, "session_kill", map[string]any{"name": "environment"}); result.IsError {
		t.Fatalf("session kill: %+v", result)
	}
}
