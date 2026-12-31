//go:build linux

package terminal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

// A wrapper can pause a single tmux operation either before execution
// or after capturing its output, so the test controls interleaving.
type tmuxGate struct {
	t    *testing.T
	term *Host
	dir  string
}

func quoteShell(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }

func wrappedTmuxTerminal(t *testing.T, match string) (*Host, *tmuxGate) {
	t.Helper()
	path, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("tmux is unavailable")
	}
	socketDir := tmuxTestSocketDir(t)
	controlDir, binDir := t.TempDir(), t.TempDir()
	script := "#!/bin/sh\n" + match + `
if [ "$match" = 1 ] && [ -e "$TMUX_TEST_DIR/arm" ] && mkdir "$TMUX_TEST_DIR/claimed" 2>/dev/null; then
    : > "$TMUX_TEST_DIR/entered"
    while [ ! -e "$TMUX_TEST_DIR/release" ]; do /bin/sleep 0.02; done
fi
exec ` + quoteShell(path) + ` "$@"
`
	testutil.NoError(t, os.WriteFile(filepath.Join(binDir, "tmux"), []byte(script), 0700))
	term := newTestTerminal(t, Config{Shell: "/bin/bash", ExtraEnv: map[string]string{
		"PATH": binDir + ":" + os.Getenv("PATH"), "TMUX_TMPDIR": socketDir, "TMUX_TEST_DIR": controlDir, "TMUX_REAL_PATH": path,
	}})
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(controlDir, "release"), nil, 0600)
		_, _, _ = term.tmuxClient().runTmux(context.Background(), "kill-server")
	})
	return term, &tmuxGate{t: t, term: term, dir: controlDir}
}

func tmuxTestSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rmcp-tmux-new-")
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func tmuxFixtureEnvironment(term *Host) map[string]string {
	current := environmentMap(term.Environment())
	fixture := make(map[string]string)
	for _, name := range []string{"PATH", "TMUX_TMPDIR", "TMUX_TEST_DIR", "TMUX_REAL_PATH"} {
		if value, ok := current[name]; ok {
			fixture[name] = value
		}
	}
	return fixture
}

func installTmuxTestEnvironment(t *testing.T, term *Host, env map[string]string) {
	t.Helper()
	prepared, err := term.Prepare(context.Background(), Config{
		Workspace: term.Workspace(), Shell: "/bin/bash", ExtraEnv: env,
	})
	testutil.NoError(t, err)
	prepared.Install()
}

func (g *tmuxGate) signal(name string) {
	g.t.Helper()
	if err := os.WriteFile(filepath.Join(g.dir, name), nil, 0600); err != nil {
		g.t.Fatal(err)
	}
}

func (g *tmuxGate) pause(ctx context.Context, prefix, tool, raw string) <-chan device.Result {
	g.t.Helper()
	g.signal(prefix + "arm")
	ctx, cancel := context.WithCancel(ctx)
	done := g.term.executeAsync(ctx, device.ExecRequest{Name: tool, Args: json.RawMessage(raw)})
	g.t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(g.dir, prefix+"release"), nil, 0600)
		cancel()
		<-done
	})
	waitForTmuxTestFile(g.t, filepath.Join(g.dir, prefix+"entered"))
	return done
}

func (g *tmuxGate) pauseStart(ctx context.Context, name string) <-chan device.Result {
	g.t.Helper()
	return g.pause(ctx, "", "session_start", fmt.Sprintf(`{"name":%q}`, name))
}

func (h *Host) startTestSessions(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if result := execute(t, h, "session_start", map[string]string{"name": name}); result.IsError {
			t.Fatalf("start %s: %+v", name, result)
		}
	}
}

func (h *Host) sendLine(t *testing.T, name, text string) {
	t.Helper()
	if result := execute(t, h, "session_send", map[string]any{"name": name, "text": text, "enter": true}); result.IsError {
		t.Fatalf("send to %s: %+v", name, result)
	}
}

func (h *Host) checkSessionCount(t *testing.T, ctx context.Context, want int) {
	t.Helper()
	listed := h.Execute(ctx, device.ExecRequest{Name: "session_list", Args: json.RawMessage(`{}`)})
	if listed.IsError || len(listed.Value.(map[string]any)["sessions"].([]sessionInfo)) != want {
		t.Fatalf("want %d published sessions, got %+v", want, listed)
	}
}

func (h *Host) restartOnSameSocket(t *testing.T, env map[string]string) *Host {
	t.Helper()
	testutil.NoError(t, h.Close())
	return newTestTerminalOnSocket(t, Config{Shell: "/bin/bash", ExtraEnv: env}, h.tmuxDriver().socket)
}

func waitForTmuxTestFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		testutil.Requiref(t, !time.Now().After(deadline), "tmux wrapper did not create %s", path)
		time.Sleep(10 * time.Millisecond)
	}
}

func restartServerWithReplacement(t *testing.T, ctx context.Context, term *Host, oldID string) {
	t.Helper()
	client := term.tmuxClient()
	socket := client.socket
	testutil.Require(t, socket != "", "restart requires an isolated tmux socket")
	if _, _, err := client.runTmux(ctx, "kill-server"); err != nil {
		t.Fatal(err)
	}
	// The kill-server reply can precede listener shutdown. The socket file can
	// remain after exit, so observe when it stops accepting connections.
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	var dialer net.Dialer
	for {
		conn, err := dialer.DialContext(ctx, "unix", socket)
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ECONNREFUSED) {
			break
		}
		testutil.Requiref(t, err == nil, "probe old tmux server: %v", err)
		_ = conn.Close()
		select {
		case <-ctx.Done():
			t.Fatalf("old tmux server still accepting connections: %v", ctx.Err())
		case <-ticker.C:
		}
	}
	if result := term.Execute(ctx, device.ExecRequest{Name: "session_start", Args: json.RawMessage(`{"name":"replacement"}`)}); result.IsError {
		t.Fatalf("start replacement: %+v", result)
	}
	replacement, err := term.tmuxClient().managedSession(ctx, "replacement")
	testutil.Requiref(t, err == nil && replacement.id == oldID, "server did not reuse the session ID: old=%s replacement=%+v err=%v", oldID, replacement, err)
}

const pausePaneSend = `match=0
if [ -f "$TMUX_TEST_DIR/pane" ]; then
    pane=$(cat "$TMUX_TEST_DIR/pane")
    case " $* " in *" send-keys -t "*".$pane "*) match=1 ;; esac
fi`

func pauseSendingToPane(t *testing.T, ctx context.Context, gate *tmuxGate, pane paneInfo, raw string) <-chan device.Result {
	t.Helper()
	testutil.NoError(t, os.WriteFile(filepath.Join(gate.dir, "pane"), []byte(pane.id), 0600))
	return gate.pause(ctx, "", "session_send", raw)
}

func TestTmuxUnrelatedSessionsRemainResponsive(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, pausePaneSend)
	term.startTestSessions(t, "slow", "fast")
	_, pane, err := term.tmuxClient().managedSessionPane(t.Context(), "slow")
	testutil.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	slowResult := pauseSendingToPane(t, ctx, gate, pane, `{"name":"slow","text":"hello"}`)

	sameCtx, sameCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer sameCancel()
	same := term.Execute(sameCtx, device.ExecRequest{Name: "session_read", Args: json.RawMessage(`{"name":"slow"}`)})
	if !same.IsError || same.Value.(map[string]string)["error"] != context.DeadlineExceeded.Error() {
		t.Fatalf("same-session read did not wait for send: %+v", same)
	}
	for _, call := range []struct {
		tool string
		args json.RawMessage
	}{
		{"session_read", json.RawMessage(`{"name":"fast"}`)},
		{"session_send", json.RawMessage(`{"name":"fast","text":"echo ready","enter":true}`)},
		{"session_list", json.RawMessage(`{}`)},
		{"session_start", json.RawMessage(`{"name":"another"}`)},
	} {
		callCtx, callCancel := context.WithTimeout(context.Background(), 2*time.Second)
		result := term.Execute(callCtx, device.ExecRequest{Name: call.tool, Args: call.args})
		callCancel()
		if result.IsError {
			t.Fatalf("unrelated %s blocked or failed: %+v", call.tool, result)
		}
	}
	gate.signal("release")
	if result := <-slowResult; result.IsError {
		t.Fatalf("slow send: %+v", result)
	}
}

func TestTmuxLinkedPaneSerializesSessions(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, pausePaneSend)
	term.startTestSessions(t, "first", "second")
	_, pane, err := term.tmuxClient().managedSessionPane(context.Background(), "first")
	testutil.NoError(t, err)
	second, _, err := term.tmuxClient().managedSessionPane(context.Background(), "second")
	testutil.NoError(t, err)
	if _, _, err := term.tmuxClient().runTmux(context.Background(), "link-window", "-s", pane.window, "-t", sessionTarget(second)+"10"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := term.tmuxClient().runTmux(context.Background(), "select-window", "-t", sessionTarget(second)+"10"); err != nil {
		t.Fatal(err)
	}
	_, linked, err := term.tmuxClient().managedSessionPane(context.Background(), "second")
	testutil.Requiref(t, err == nil && linked.id == pane.id, "sessions do not share a pane: %+v, %+v, %v", pane, linked, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	resultCh := pauseSendingToPane(t, ctx, gate, pane, `{"name":"first","text":"echo first","enter":true}`)
	for _, call := range []struct {
		tool string
		args json.RawMessage
	}{
		{"session_read", json.RawMessage(`{"name":"second"}`)},
		{"session_send", json.RawMessage(`{"name":"second","text":"echo second","enter":true}`)},
	} {
		waitCtx, waitCancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		result := term.Execute(waitCtx, device.ExecRequest{Name: call.tool, Args: call.args})
		waitCancel()
		if !result.IsError || result.Value.(map[string]string)["error"] != context.DeadlineExceeded.Error() {
			t.Fatalf("linked pane %s did not wait: %+v", call.tool, result)
		}
	}
	gate.signal("release")
	if result := <-resultCh; result.IsError {
		t.Fatalf("first send: %+v", result)
	}
	if result := term.Execute(ctx, device.ExecRequest{Name: "session_read", Args: json.RawMessage(`{"name":"second"}`)}); result.IsError {
		t.Fatalf("linked pane read after send: %+v", result)
	}
}

const pauseBeforeKillWindow = `match=0
case " $* " in *" kill-window -t "*) match=1 ;; esac`

func TestTmuxConcurrentStartsRespectLimit(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, pauseBeforeKillWindow)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	slowResult := gate.pauseStart(ctx, "slow")
	all, err := term.tmuxClient().listManaged(ctx)
	testutil.Requiref(t, err == nil && len(all) == 1 && strings.HasPrefix(all[0].Name, "tmp-"), "expected an initialized temporary session: %+v, %v", all, err)
	term.checkSessionCount(t, ctx, 0)

	results := make(chan device.Result, maxSessions-1)
	for i := range maxSessions - 1 {
		go func() {
			args := json.RawMessage(fmt.Sprintf(`{"name":"fast-%d"}`, i))
			results <- term.Execute(ctx, device.ExecRequest{Name: "session_start", Args: args})
		}()
	}
	for range maxSessions - 1 {
		if result := <-results; result.IsError {
			t.Fatalf("unrelated concurrent start failed: %+v", result)
		}
	}
	if result := term.Execute(ctx, device.ExecRequest{Name: "session_start", Args: json.RawMessage(`{"name":"overflow"}`)}); !result.IsError || result.Value.(map[string]string)["error"] != "managed session limit reached" {
		t.Fatalf("pending start did not count towards session limit: %+v", result)
	}
	term.checkSessionCount(t, ctx, maxSessions-1)
	gate.signal("release")
	if result := <-slowResult; result.IsError {
		t.Fatalf("slow start: %+v", result)
	}
	term.checkSessionCount(t, ctx, maxSessions)
}

func TestTmuxColdConcurrentStartsRespectLimit(t *testing.T) {
	term, _ := wrappedTmuxTerminal(t, "match=0")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const attempts = maxSessions + 3
	start := make(chan struct{})
	results := make(chan device.Result, attempts)
	for i := range attempts {
		go func() {
			<-start
			args := json.RawMessage(fmt.Sprintf(`{"name":"cold-%d"}`, i))
			results <- term.Execute(ctx, device.ExecRequest{Name: "session_start", Args: args})
		}()
	}
	close(start)
	successes := 0
	for range attempts {
		result := <-results
		if !result.IsError {
			successes++
		} else if result.Value.(map[string]string)["error"] != "managed session limit reached" {
			t.Errorf("concurrent cold start failed: %+v", result)
		}
	}
	testutil.Requiref(t, successes == maxSessions, "started %d sessions, want %d", successes, maxSessions)
}

// Hold the first armed listing or pane lookup after tmux takes its snapshot.
// A start can be paused independently while its staging window is visible.
const pauseSnapshot = pauseBeforeKillWindow + `
case " $* " in
    *" list-sessions "*|*" display-message -p -t =rmcp-tmp-"*)
        if [ -e "$TMUX_TEST_DIR/snapshot-arm" ] && mkdir "$TMUX_TEST_DIR/snapshot-claimed" 2>/dev/null; then
            "$TMUX_REAL_PATH" "$@" > "$TMUX_TEST_DIR/snapshot-output"
            status=$?
            : > "$TMUX_TEST_DIR/snapshot-entered"
            while [ ! -e "$TMUX_TEST_DIR/snapshot-release" ]; do /bin/sleep 0.02; done
            cat "$TMUX_TEST_DIR/snapshot-output"
            exit "$status"
        fi ;;
esac`

func nearSessionLimit(t *testing.T) (*Host, *tmuxGate, context.Context) {
	t.Helper()
	term, gate := wrappedTmuxTerminal(t, pauseSnapshot)
	for i := range maxSessions - 1 {
		term.startTestSessions(t, fmt.Sprintf("existing-%d", i))
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	return term, gate, ctx
}

func TestTmuxStartCountsCompletionsDuringListing(t *testing.T) {
	term, gate, ctx := nearSessionLimit(t)
	stale := gate.pause(ctx, "snapshot-", "session_start", `{"name":"stale"}`)
	if result := term.Execute(ctx, device.ExecRequest{Name: "session_start", Args: json.RawMessage(`{"name":"fifth"}`)}); result.IsError {
		t.Fatalf("fifth start: %+v", result)
	}
	gate.signal("snapshot-release")
	if result := <-stale; !result.IsError || result.Value.(map[string]string)["error"] != "managed session limit reached" {
		t.Fatalf("stale list admitted a sixth session: %+v", result)
	}
	term.checkSessionCount(t, ctx, maxSessions)
}

func TestTmuxStartRetriesAfterFailedConcurrentStart(t *testing.T) {
	checkFailedConcurrentStart(t, false)
}

func TestTmuxStartRetriesWhenSnapshotContainsFailedStart(t *testing.T) {
	checkFailedConcurrentStart(t, true)
}

func checkFailedConcurrentStart(t *testing.T, snapshotContainsStart bool) {
	t.Helper()
	term, gate, ctx := nearSessionLimit(t)
	failedCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var failed <-chan device.Result
	if snapshotContainsStart {
		failed = gate.pauseStart(failedCtx, "cancelled")
	}
	stale := gate.pause(ctx, "snapshot-", "session_start", `{"name":"stale"}`)
	if !snapshotContainsStart {
		failed = gate.pauseStart(failedCtx, "cancelled")
	}
	cancel()
	if result := <-failed; !result.IsError {
		t.Fatalf("cancelled start succeeded: %+v", result)
	}
	gate.signal("snapshot-release")
	if result := <-stale; result.IsError {
		t.Fatalf("stale limit check did not retry after failed start: %+v", result)
	}
	term.checkSessionCount(t, ctx, maxSessions)
}

func TestTmuxListHidesStartCompletedDuringListing(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, pauseSnapshot)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := gate.pauseStart(ctx, "ready")
	list := gate.pause(ctx, "snapshot-", "session_list", `{}`)
	gate.signal("release")
	if result := <-start; result.IsError {
		t.Fatalf("start: %+v", result)
	}
	gate.signal("snapshot-release")
	if result := <-list; result.IsError || len(result.Value.(map[string]any)["sessions"].([]sessionInfo)) != 0 {
		t.Fatalf("list exposed a completed start's temporary name: %+v", result)
	}
	term.checkSessionCount(t, ctx, 1)
}

func TestTmuxReadHidesPendingAndCompletedTemporarySession(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, pauseSnapshot)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := gate.pauseStart(ctx, "ready")
	sessions, err := term.tmuxClient().listManaged(ctx)
	if err != nil || len(sessions) != 1 || !strings.HasPrefix(sessions[0].Name, "tmp-") {
		t.Fatalf("could not find pending temporary session: %+v (%v)", sessions, err)
	}
	read := testRequest(t, "session_read", map[string]string{"name": sessions[0].Name})
	if result := term.Execute(ctx, read); !result.IsError {
		t.Fatalf("read exposed a pending temporary session: %+v", result)
	}
	lookup := gate.pause(ctx, "snapshot-", read.Name, string(read.Args))
	gate.signal("release")
	if result := <-start; result.IsError {
		t.Fatalf("start: %+v", result)
	}
	gate.signal("snapshot-release")
	if result := <-lookup; !result.IsError {
		t.Fatalf("read exposed a temporary session completed during lookup: %+v", result)
	}
	if result := term.Execute(ctx, device.ExecRequest{Name: "session_read", Args: json.RawMessage(`{"name":"ready"}`)}); result.IsError {
		t.Fatalf("completed session was not readable: %+v", result)
	}
}

func TestTmuxCancelledStartReleasesReservationAndCleansUp(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, pauseBeforeKillWindow)
	ctx, cancel := context.WithCancel(t.Context())
	resultCh := gate.pauseStart(ctx, "retry")
	cancel()
	select {
	case result := <-resultCh:
		testutil.Requiref(t, result.IsError, "cancelled start succeeded: %+v", result)
	case <-time.After(6 * time.Second):
		t.Fatal("cancelled start did not finish cleanup")
	}
	all, err := term.tmuxClient().listManaged(context.Background())
	testutil.Requiref(t, err == nil && len(all) == 0, "cancelled start left a managed session: %+v, %v", all, err)
	gate.signal("release")
	term.startTestSessions(t, "retry")
}

func TestTmuxFailedStartRemainsUnpublishedAfterRestart(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, `match=0
if [ -e "$TMUX_TEST_DIR/fail-publish-and-cleanup" ]; then
    case " $* " in *" rename-session "*|*" kill-session "*) exit 1 ;; esac
fi`)
	fail := filepath.Join(gate.dir, "fail-publish-and-cleanup")
	testutil.NoError(t, os.WriteFile(fail, nil, 0600))
	if result := execute(t, term, "session_start", map[string]any{"name": "interrupted"}); !result.IsError {
		t.Fatalf("failed publication succeeded: %+v", result)
	}
	testutil.NoError(t, os.Remove(fail))
	ctx := t.Context()
	output, _, err := term.tmuxClient().runTmux(ctx, "list-sessions", "-F", "#{session_name}")
	temporary := strings.TrimSpace(output)
	testutil.Requiref(t, err == nil && strings.HasPrefix(temporary, "rmcp-tmp-"), "cleanup failure did not leave the isolated fixture: %q, %v", output, err)
	const external = "rmcp-tmp-external"
	if _, _, err := term.tmuxClient().runTmux(ctx, "new-session", "-d", "-s", external, "/bin/sleep", "3600"); err != nil {
		t.Fatal(err)
	}
	fresh := term.restartOnSameSocket(t, tmuxFixtureEnvironment(term))
	result := execute(t, fresh, "session_list", struct{}{})
	if result.IsError || len(result.Value.(map[string]any)["sessions"].([]sessionInfo)) != 0 {
		t.Fatalf("after restart, session_list exposed an unpublished session: %+v", result)
	}
	if active := fresh.ActiveSessionsCounter()(ctx); active != 0 {
		t.Fatalf("unpublished session counted as active: %d", active)
	}
	result = execute(t, fresh, "session_read", map[string]any{"name": strings.TrimPrefix(temporary, "rmcp-")})
	testutil.Requiref(t, result.IsError, "after restart, unpublished session was readable: %+v", result)
	for i := range maxSessions {
		result = execute(t, fresh, "session_start", map[string]any{"name": fmt.Sprintf("tmp-user-%d", i)})
		testutil.Requiref(t, !result.IsError, "unpublished session took quota at slot %d: %+v", i, result)
	}
	fresh.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if _, _, err := fresh.tmuxClient().runTmux(ctx, "has-session", "-t", "="+temporary); err == nil {
		t.Fatal("orphaned temporary session survived the idle sweep")
	}
	if _, _, err := fresh.tmuxClient().runTmux(ctx, "has-session", "-t", "="+external); err != nil {
		t.Fatalf("idle sweep touched an external session: %v", err)
	}
}

func TestTmuxInterruptedPublicationAtFinalNameStaysUnpublished(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, `match=0
if [ -e "$TMUX_TEST_DIR/interrupted-publish" ]; then
    case " $* " in
    *" rename-session "*)
        socket=$2
        while [ "$1" != rename-session ]; do shift; done
        "$TMUX_REAL_PATH" -S "$socket" -f /dev/null rename-session -t "$3" "$4" || exit "$?"
        exit 1 ;;
    *" kill-session "*) exit 1 ;;
    esac
fi`)
	fail := filepath.Join(gate.dir, "interrupted-publish")
	testutil.NoError(t, os.WriteFile(fail, nil, 0600))
	const name = "final-name"
	args := map[string]any{"name": name}
	if result := execute(t, term, "session_start", args); !result.IsError {
		t.Fatalf("interrupted publication succeeded: %+v", result)
	}
	testutil.NoError(t, os.Remove(fail))
	ctx := t.Context()
	if _, _, err := term.tmuxClient().runTmux(ctx, "has-session", "-t", "=rmcp-"+name); err != nil {
		t.Fatalf("fixture did not rename the session: %v", err)
	}
	fresh := term.restartOnSameSocket(t, tmuxFixtureEnvironment(term))
	listed := execute(t, fresh, "session_list", struct{}{})
	if listed.IsError || len(listed.Value.(map[string]any)["sessions"].([]sessionInfo)) != 0 {
		t.Fatalf("renamed session appeared before publication: %+v", listed)
	}
	if result := execute(t, fresh, "session_read", args); !result.IsError {
		t.Fatalf("renamed unpublished session was readable: %+v", result)
	}
	fresh.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if result := execute(t, fresh, "session_start", args); result.IsError {
		t.Fatalf("start after reclaiming the unpublished name: %+v", result)
	}
}

func TestTmuxPublicationPreservesUnownedSessionAtFinalName(t *testing.T) {
	term, _ := wrappedTmuxTerminal(t, "match=0")
	ctx := t.Context()
	client := term.tmuxClient()
	const name = "rmcp-existing"
	if _, _, err := client.runTmux(ctx, "new-session", "-d", "-s", name, "/bin/sleep", "3600"); err != nil {
		t.Fatal(err)
	}
	if result := execute(t, term, "session_start", map[string]any{"name": "existing"}); !result.IsError {
		t.Fatalf("start over an unowned session succeeded: %+v", result)
	}
	seen, _, err := client.runTmux(ctx, "list-sessions", "-F", "#{session_name}/#{@remote_mcp_managed}/#{@remote_mcp_instance}")
	testutil.Requiref(t, err == nil && strings.TrimSpace(seen) == name+"//", "collision changed the unowned session or left staged state: %q, %v", seen, err)
}

func TestStripTerminalControls(t *testing.T) {
	for _, input := range []string{
		"\x1b[31mred\x1b[0m\t\x1b]title\a文\x1bPpayload\x1b\\\n",
		"\u009b31mred\u009b0m\t\u009dtitle\u009c文\u0090payload\a\n",
		"\x1b(Bred\t\x7f文\n\x1b]unterminated",
	} {
		if got := stripTerminalControls(input); got != "red\t文\n" {
			t.Errorf("stripped %q to %q", input, got)
		}
	}
}

func TestTmuxErrorKeepsValidUTF8AtLimit(t *testing.T) {
	bin := t.TempDir()
	script := "#!/bin/sh\nprintf '%s\\n' '" + strings.Repeat("x", 511) + "界' >&2\nexit 1\n"
	testutil.NoError(t, os.WriteFile(filepath.Join(bin, "tmux"), []byte(script), 0700))
	term := newTestTerminal(t, Config{ExtraEnv: map[string]string{"PATH": bin}})
	result := execute(t, term, "session_list", map[string]any{})
	testutil.Requiref(t, result.IsError, "tmux failure succeeded: %+v", result)
	want := "tmux: " + strings.Repeat("x", 511)
	if got := result.Value.(map[string]string)["error"]; got != want {
		t.Fatalf("tmux error = %q, want %q", got, want)
	}
}

func TestTmuxReaperRechecksActivityAndIdentity(t *testing.T) {
	term, _ := wrappedTmuxTerminal(t, "match=0")
	term.startTestSessions(t, "active")
	current, err := term.tmuxClient().managedSession(context.Background(), "active")
	testutil.NoError(t, err)
	old := current
	old.Activity = time.Now().Add(-idleLimit - time.Minute)
	term.tmuxClient().reapSession(context.Background(), old, time.Now())
	if _, err := term.tmuxClient().managedSession(context.Background(), "active"); err != nil {
		t.Fatalf("reaper killed a session with renewed activity: %v", err)
	}
	old.instance = strings.Repeat("0", 32)
	term.tmuxClient().reapSession(context.Background(), old, time.Now().Add(idleLimit+time.Minute))
	if _, err := term.tmuxClient().managedSession(context.Background(), "active"); err != nil {
		t.Fatalf("reaper killed a replacement session: %v", err)
	}
	term.tmuxClient().reapSession(context.Background(), current, time.Now().Add(idleLimit+time.Minute))
	if _, err := term.tmuxClient().managedSession(context.Background(), "active"); err == nil {
		t.Fatal("reaper did not kill the still-idle session")
	}
}

func TestTmuxInvalidSocketNeverUsesDefaultServer(t *testing.T) {
	for _, socket := range []string{"relative", "/" + strings.Repeat("a", 107)} {
		term := newTestTerminalOnSocket(t, Config{}, socket)
		if term.session != nil || len(term.DisabledTools()) != len(device.SessionToolNames()) {
			t.Fatal("session tools enabled despite invalid control socket")
		}
	}
}

func TestTmuxSessionsStayOnInstallationSocket(t *testing.T) {
	a, _ := wrappedTmuxTerminal(t, "match=0")
	env := tmuxFixtureEnvironment(a)
	b := newTestTerminal(t, Config{Shell: "/bin/bash", ExtraEnv: env})
	t.Cleanup(func() { _, _, _ = b.tmuxClient().runTmux(context.Background(), "kill-server") })
	ctx := t.Context()
	args := map[string]any{"name": "work"}
	if result := execute(t, a, "session_start", args); result.IsError {
		t.Fatalf("start on A: %+v", result)
	}
	original, err := a.tmuxClient().managedSession(ctx, "work")
	testutil.NoError(t, err)
	if sessions, err := b.tmuxClient().listManaged(ctx); err != nil || len(sessions) != 0 {
		t.Fatalf("B saw A's sessions: %+v, %v", sessions, err)
	}
	for _, tool := range []string{"session_read", "session_send", "session_kill"} {
		input := args
		if tool == "session_send" {
			input = map[string]any{"name": "work", "text": "isolated"}
		}
		if result := execute(t, b, tool, input); !result.IsError {
			t.Fatalf("B could %s on A", tool)
		}
	}
	if result := execute(t, b, "session_start", args); result.IsError {
		t.Fatalf("same name on B: %+v", result)
	}
	other, err := b.tmuxClient().managedSession(ctx, "work")
	testutil.Requiref(t, err == nil && other.instance != original.instance, "B did not create its own session: %+v, %v", other, err)

	env["TMUX_TMPDIR"] = tmuxTestSocketDir(t)
	installTmuxTestEnvironment(t, a, env)
	if result := execute(t, a, "session_read", args); result.IsError {
		t.Fatalf("session lost on hot reload: %+v", result)
	}
	fresh := a.restartOnSameSocket(t, env)
	if current, err := fresh.tmuxClient().managedSession(ctx, "work"); err != nil || current.instance != original.instance {
		t.Fatalf("A did not recover its own session: %+v, %v", current, err)
	}
	if result := execute(t, fresh, "session_kill", args); result.IsError {
		t.Fatalf("kill on restarted A: %+v", result)
	}
	if current, err := b.tmuxClient().managedSession(ctx, "work"); err != nil || current.instance != other.instance {
		t.Fatalf("killing A affected B: %+v, %v", current, err)
	}
}

func TestTmuxReaperTracksPreexistingSessionAfterInstall(t *testing.T) {
	original, _ := wrappedTmuxTerminal(t, "match=0")
	original.startTestSessions(t, "existing")
	testutil.NoError(t, original.Close())
	env := tmuxFixtureEnvironment(original)
	term := newTestTerminalOnSocket(t, Config{Workspace: original.Workspace(), Shell: "/bin/bash", ExtraEnv: env}, original.tmuxDriver().socket)
	env["TMUX_TMPDIR"] = tmuxTestSocketDir(t)
	installTmuxTestEnvironment(t, term, env)
	term.startTestSessions(t, "new")
	ctx := t.Context()
	if sessions, err := term.tmuxClient().listManaged(ctx); err != nil || len(sessions) != 2 {
		t.Fatalf("expected old and new sessions: %+v, %v", sessions, err)
	}
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if sessions, err := term.tmuxClient().listManaged(ctx); err != nil || len(sessions) != 0 {
		t.Fatalf("idle sessions not reaped: %+v, %v", sessions, err)
	}
}

func TestTmuxReaperRetainsRouteWhileStartCrossesInstall(t *testing.T) {
	newSocketDir := tmuxTestSocketDir(t)
	term, gate := wrappedTmuxTerminal(t, `match=0
case " $* " in *" list-sessions "*) match=1 ;; esac`)
	oldClient := term.tmuxClient()
	t.Cleanup(func() { _, _, _ = oldClient.runTmux(context.Background(), "kill-server") })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := gate.pauseStart(ctx, "crossing")
	env := tmuxFixtureEnvironment(term)
	env["TMUX_TMPDIR"] = newSocketDir
	installTmuxTestEnvironment(t, term, env)
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	gate.signal("release")
	if result := <-done; result.IsError {
		t.Fatalf("start across install: %+v", result)
	}
	if _, err := oldClient.managedSession(ctx, "crossing"); err != nil {
		t.Fatalf("old session was not created: %v", err)
	}
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if _, err := oldClient.managedSession(ctx, "crossing"); err == nil {
		t.Fatal("idle session from in-flight start was not reaped")
	}
}

func TestTmuxReaperPinsStartSocketAcrossSymlinkChange(t *testing.T) {
	aliasDir := t.TempDir()
	otherSocketDir, newSocketDir := tmuxTestSocketDir(t), tmuxTestSocketDir(t)
	term, gate := wrappedTmuxTerminal(t, `match=0
case " $* " in *" new-session "*) match=1 ;; esac`)
	oldClient := term.tmuxClient()
	t.Cleanup(func() { _, _, _ = oldClient.runTmux(context.Background(), "kill-server") })
	env := tmuxFixtureEnvironment(term)
	alias := filepath.Join(aliasDir, "socket-dir")
	testutil.NoError(t, os.Symlink(env["TMUX_TMPDIR"], alias))
	env["TMUX_TMPDIR"] = alias
	installTmuxTestEnvironment(t, term, env)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := gate.pauseStart(ctx, "linked")
	replacement := filepath.Join(aliasDir, "replacement")
	testutil.NoError(t, os.Symlink(otherSocketDir, replacement))
	testutil.NoError(t, os.Rename(replacement, alias))
	gate.signal("release")
	if result := <-done; result.IsError {
		t.Fatalf("start across symlink change: %+v", result)
	}
	if _, err := oldClient.managedSession(ctx, "linked"); err != nil {
		t.Fatalf("session was not created on the original socket: %v", err)
	}
	if entries, err := os.ReadDir(otherSocketDir); err != nil || len(entries) != 0 {
		t.Fatalf("tmux used the replacement directory: %v, %v", entries, err)
	}
	outputPath := filepath.Join(gate.dir, "tmux-tmpdir")
	command := "printf '%s' \"$TMUX_TMPDIR\" > " + quoteShell(outputPath+"-tmp") + "; /bin/mv " + quoteShell(outputPath+"-tmp") + " " + quoteShell(outputPath)
	raw, err := json.Marshal(map[string]any{"name": "linked", "text": command, "enter": true})
	testutil.NoError(t, err)
	if result := oldClient.sendSession(ctx, raw); result.IsError {
		t.Fatalf("query shell environment: %+v", result)
	}
	waitForTmuxTestFile(t, outputPath)
	if got, err := os.ReadFile(outputPath); err != nil || string(got) != alias {
		t.Fatalf("shell TMUX_TMPDIR = %q, %v; want %q", got, err, alias)
	}
	env["TMUX_TMPDIR"] = newSocketDir
	installTmuxTestEnvironment(t, term, env)
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if _, err := oldClient.managedSession(ctx, "linked"); err == nil {
		t.Fatal("idle session was not reaped from its pinned socket")
	}
}

func TestTmuxReaperTracksStartUsingEarlierSnapshot(t *testing.T) {
	newSocketDir := tmuxTestSocketDir(t)
	term, _ := wrappedTmuxTerminal(t, "match=0")
	oldClient := term.tmuxClient()
	t.Cleanup(func() { _, _, _ = oldClient.runTmux(context.Background(), "kill-server") })
	env := tmuxFixtureEnvironment(term)
	env["TMUX_TMPDIR"] = newSocketDir
	installTmuxTestEnvironment(t, term, env)
	ctx := context.Background()
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now())
	if result := oldClient.startSession(ctx, json.RawMessage(`{"name":"late"}`)); result.IsError {
		t.Fatalf("start with old snapshot: %+v", result)
	}
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if _, err := oldClient.managedSession(ctx, "late"); err == nil {
		t.Fatal("idle session from late old snapshot was not reaped")
	}
}

func TestTmuxReaperUsesLatestExecutable(t *testing.T) {
	newSocketDir := tmuxTestSocketDir(t)
	term, _ := wrappedTmuxTerminal(t, "match=0")
	oldClient := term.tmuxClient()
	term.startTestSessions(t, "old")
	oldExecutable, err := oldClient.resolveTmux()
	testutil.NoError(t, err)
	contents, err := os.ReadFile(oldExecutable)
	testutil.NoError(t, err)
	newBin := t.TempDir()
	newExecutable := filepath.Join(newBin, "tmux")
	testutil.NoError(t, os.WriteFile(newExecutable, contents, 0700))
	oldRouteClient := &tmuxClient{tmuxSessionDriver: term.tmuxDriver(), snap: oldClient.snap, selected: newExecutable}
	t.Cleanup(func() { _, _, _ = oldRouteClient.runTmux(context.Background(), "kill-server") })
	env := tmuxFixtureEnvironment(term)
	env["PATH"] = newBin + ":" + os.Getenv("PATH")
	installTmuxTestEnvironment(t, term, env)
	env["TMUX_TMPDIR"] = newSocketDir
	env["PATH"] = t.TempDir()
	installTmuxTestEnvironment(t, term, env)
	testutil.NoError(t, os.Remove(oldExecutable))
	ctx := context.Background()
	term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
	if _, err := oldRouteClient.managedSession(ctx, "old"); err == nil {
		t.Fatal("idle session was not reaped with the later executable")
	}
}

func TestTmuxReaperUsesOldExecutableOnCurrentSocket(t *testing.T) {
	for _, test := range []struct {
		name   string
		broken bool
	}{
		{name: "missing"},
		{name: "broken", broken: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			term, _ := wrappedTmuxTerminal(t, "match=0")
			oldClient := term.tmuxClient()
			t.Cleanup(func() { _, _, _ = oldClient.runTmux(context.Background(), "kill-server") })
			term.startTestSessions(t, "old")
			bin := t.TempDir()
			if test.broken {
				testutil.NoError(t, os.WriteFile(filepath.Join(bin, "tmux"), []byte("#!/bin/sh\nexit 1\n"), 0700))
			}
			env := tmuxFixtureEnvironment(term)
			env["PATH"] = bin
			installTmuxTestEnvironment(t, term, env)
			env["TMUX_TMPDIR"] = tmuxTestSocketDir(t)
			installTmuxTestEnvironment(t, term, env)
			ctx := context.Background()
			term.tmuxDriver().reapIdleSessionsOnce(ctx, time.Now().Add(idleLimit+time.Minute))
			if _, err := oldClient.managedSession(ctx, "old"); err == nil {
				t.Fatal("idle session on the current socket was not reaped")
			}
		})
	}
}

func pauseReaper(t *testing.T, ctx context.Context) (*tmuxGate, sessionInfo, <-chan struct{}) {
	t.Helper()
	term, gate := wrappedTmuxTerminal(t, `match=0
case " $* " in *" kill-session -t =rmcp-old "*) match=1 ;; esac`)
	term.startTestSessions(t, "old")
	client := term.tmuxClient()
	candidate, err := client.managedSession(ctx, "old")
	testutil.NoError(t, err)
	gate.signal("arm")
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.reapSession(ctx, candidate, time.Now().Add(idleLimit+time.Minute))
	}()
	t.Cleanup(func() {
		_ = os.WriteFile(filepath.Join(gate.dir, "release"), nil, 0600)
		<-done
	})
	waitForTmuxTestFile(t, filepath.Join(gate.dir, "entered"))
	return gate, candidate, done
}

func waitForExternalClient(t *testing.T, ctx context.Context, client *tmuxClient, ready func(sessionInfo) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		current, err := client.managedSession(ctx, "old")
		if err == nil && ready(current) {
			return
		}
		testutil.Requiref(t, !time.Now().After(deadline), "external client did not update session: %+v, %v", current, err)
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTmuxReaperGuardRechecksAttached(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	gate, _, done := pauseReaper(t, ctx)
	client := gate.term.tmuxClient()
	realTmux := environmentMap(client.snap.env)["TMUX_REAL_PATH"]
	attach := exec.CommandContext(ctx, realTmux, "-S", client.socket, "-f", "/dev/null", "-C", "attach-session", "-t", "=rmcp-old")
	attach.Env = client.snap.env
	stdin, err := attach.StdinPipe()
	testutil.NoError(t, err)
	testutil.NoError(t, attach.Start())
	defer func() { _ = stdin.Close(); _ = attach.Wait() }()
	waitForExternalClient(t, ctx, client, func(s sessionInfo) bool { return s.Attached })
	gate.signal("release")
	<-done
	current, err := client.managedSession(ctx, "old")
	testutil.Requiref(t, err == nil && current.Attached, "reaper killed a session attached before its final guard: %+v, %v", current, err)
}

func TestTmuxReaperGuardRechecksActivity(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	gate, _, done := pauseReaper(t, ctx)
	client := gate.term.tmuxClient()
	checked, err := client.managedSession(ctx, "old")
	testutil.NoError(t, err)

	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	testutil.NoError(t, err)
	master := os.NewFile(uintptr(fd), "/dev/ptmx")
	defer master.Close()
	testutil.NoError(t, unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0))
	ptyNumber, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	testutil.NoError(t, err)
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptyNumber), os.O_RDWR|unix.O_NOCTTY, 0)
	testutil.NoError(t, err)
	defer slave.Close()
	realTmux := environmentMap(client.snap.env)["TMUX_REAL_PATH"]
	attach := exec.CommandContext(ctx, realTmux, "-S", client.socket, "-f", "/dev/null", "attach-session", "-t", "=rmcp-old")
	env := environmentMap(client.snap.env)
	env["TERM"] = "xterm"
	attach.Env = environmentList(env)
	attach.Stdin, attach.Stdout, attach.Stderr = slave, slave, slave
	attach.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	testutil.NoError(t, attach.Start())
	_ = slave.Close()
	attachDone := make(chan struct{})
	go func() { defer close(attachDone); _ = attach.Wait() }()
	defer func() { _ = master.Close(); cancel(); <-attachDone }()

	waitForExternalClient(t, ctx, client, func(s sessionInfo) bool { return s.Attached })
	if delay := time.Until(checked.Activity.Add(time.Second)) + 20*time.Millisecond; delay > 0 {
		time.Sleep(delay)
	}
	if _, err := master.WriteString("echo renewed\r"); err != nil {
		t.Fatal(err)
	}
	waitForExternalClient(t, ctx, client, func(s sessionInfo) bool { return s.Activity.After(checked.Activity) })
	if _, err := master.Write([]byte{2, 'd'}); err != nil {
		t.Fatal(err)
	}
	<-attachDone
	current, err := client.managedSession(ctx, "old")
	if err != nil || current.Attached || !current.Activity.After(checked.Activity) {
		t.Fatalf("session did not detach after renewed activity: %+v, %v", current, err)
	}
	gate.signal("release")
	<-done
	if _, err := client.managedSession(ctx, "old"); err != nil {
		t.Fatalf("reaper killed a session with renewed activity: %v", err)
	}
}

// Exercise the same three guarded operations when a server restarts or a
// session loses its ownership marker between target discovery and execution.
func checkStaleOperations(t *testing.T, restartServer bool) {
	t.Helper()
	send := `{"name":"old","text":"hello"}`
	if restartServer {
		send = `{"name":"old","text":"echo wrong","enter":true}`
	}
	for _, test := range []struct{ name, match, tool, args string }{
		{"send", `*" send-keys -t =rmcp-old:"*`, "session_send", send},
		{"read", `*" capture-pane -p -t =rmcp-old:"*`, "session_read", `{"name":"old"}`},
		{"kill", `*" kill-session -t =rmcp-old "*`, "session_kill", `{"name":"old"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			term, gate := wrappedTmuxTerminal(t, "match=0\ncase \" $* \" in "+test.match+") match=1 ;; esac")
			term.startTestSessions(t, "old")
			old, err := term.tmuxClient().managedSession(t.Context(), "old")
			testutil.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			resultCh := gate.pause(ctx, "", test.tool, test.args)
			if restartServer {
				restartServerWithReplacement(t, ctx, term, old.id)
			} else if _, _, err := term.tmuxClient().runTmux(ctx, "set-option", "-t", sessionTarget(old), "@remote_mcp_managed", "external"); err != nil {
				t.Fatal(err)
			}
			gate.signal("release")
			if result := <-resultCh; !result.IsError {
				t.Fatalf("stale operation succeeded: %+v", result)
			}
			if restartServer {
				if _, err := term.tmuxClient().managedSession(ctx, "replacement"); err != nil {
					t.Fatalf("stale operation killed the replacement: %v", err)
				}
			} else if _, _, err := term.tmuxClient().runTmux(ctx, "has-session", "-t", "=rmcp-old"); err != nil {
				t.Fatalf("operation removed the no-longer-managed session: %v", err)
			}
		})
	}
}

func TestTmuxServerRestartDoesNotRetargetOperations(t *testing.T) {
	checkStaleOperations(t, true)
}

func TestTmuxServerRestartDoesNotRetargetStartCleanup(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, `match=0
case " $* " in *" @remote_mcp_managed "*) match=1 ;; esac`)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	resultCh := gate.pauseStart(ctx, "old")
	output, _, err := term.tmuxClient().runTmux(ctx, "list-sessions", "-F", "#{session_id}")
	oldID := strings.TrimSpace(output)
	testutil.Requiref(t, err == nil && validSessionID(oldID), "temporary session ID: %q, %v", output, err)
	restartServerWithReplacement(t, ctx, term, oldID)
	gate.signal("release")
	if result := <-resultCh; !result.IsError {
		t.Fatalf("stale start unexpectedly succeeded: %+v", result)
	}
	if _, err := term.tmuxClient().managedSession(ctx, "replacement"); err != nil {
		t.Fatalf("stale start cleanup killed the replacement: %v", err)
	}
}

func TestTmuxServerRestartDoesNotRetargetReaper(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	gate, old, done := pauseReaper(t, ctx)
	restartServerWithReplacement(t, ctx, gate.term, old.id)
	gate.signal("release")
	<-done
	if _, err := gate.term.tmuxClient().managedSession(ctx, "replacement"); err != nil {
		t.Fatalf("stale reaper killed the replacement: %v", err)
	}
}

func TestTmuxGuardRejectsReplacementInstance(t *testing.T) {
	term, _ := wrappedTmuxTerminal(t, "match=0")
	term.startTestSessions(t, "same-name")
	old, err := term.tmuxClient().managedSession(context.Background(), "same-name")
	testutil.NoError(t, err)
	if _, _, err := term.tmuxClient().runTmux(context.Background(), "set-option", "-t", sessionTarget(old), "@remote_mcp_instance", strings.Repeat("0", 32)); err != nil {
		t.Fatal(err)
	}
	_, _, err = term.tmuxClient().runForSession(context.Background(), old, sessionTarget(old), "kill-session", "-t", "="+sessionPrefix+old.Name)
	testutil.Require(t, err != nil, "identity guard accepted a different session instance")
	if _, err := term.tmuxClient().managedSession(context.Background(), "same-name"); err != nil {
		t.Fatalf("identity guard killed the replacement instance: %v", err)
	}
}

func TestTmuxGuardRejectsRemovedOwnershipMarker(t *testing.T) {
	checkStaleOperations(t, false)
}

func TestTmuxReadAndSendUseManagedSessionPane(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, `match=0
if [ -e "$TMUX_TEST_DIR/record" ]; then
    case " $* " in
        *" display-message -p -t "*) printf 'display\n' >> "$TMUX_TEST_DIR/calls" ;;
        *" capture-pane "*) printf 'capture\n' >> "$TMUX_TEST_DIR/calls" ;;
        *" send-keys "*) printf 'send\n' >> "$TMUX_TEST_DIR/calls" ;;
    esac
fi`)
	term.startTestSessions(t, "managed")
	if _, _, err := term.tmuxClient().runTmux(context.Background(), "new-session", "-d", "-s", "rmcp-external", "/bin/sleep", "30"); err != nil {
		t.Fatalf("start external session: %v", err)
	}
	gate.signal("record")
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"session_read", map[string]any{"name": "managed"}},
		{"session_send", map[string]any{"name": "managed", "text": "hello"}},
	} {
		if result := execute(t, term, call.tool, call.args); result.IsError {
			t.Fatalf("%s on managed session: %+v", call.tool, result)
		}
	}
	if calls, err := os.ReadFile(filepath.Join(gate.dir, "calls")); err != nil || string(calls) != "display\ncapture\ndisplay\nsend\n" {
		t.Fatalf("unexpected tmux calls: %q (%v)", calls, err)
	}
	for _, tool := range []string{"session_read", "session_send"} {
		args := map[string]any{"name": "external"}
		if tool == "session_send" {
			args["text"] = "hello"
		}
		if result := execute(t, term, tool, args); !result.IsError {
			t.Fatalf("%s accepted an external session: %+v", tool, result)
		}
	}
}

func TestTmuxStartsWithEmptyLocale(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux is unavailable")
	}
	term := newTestTerminal(t, Config{ExtraEnv: map[string]string{
		"TMUX_TMPDIR": tmuxTestSocketDir(t), "LANG": "", "LC_ALL": "", "LC_CTYPE": "",
	}})
	t.Cleanup(func() { _, _, _ = term.tmuxClient().runTmux(context.Background(), "kill-server") })
	term.startTestSessions(t, "no-locale")
}

func TestTmuxPreservesArgumentsEndingInSemicolon(t *testing.T) {
	t.Setenv("TERMINAL_TEST_SEMICOLON", `value\;`)
	term, _ := wrappedTmuxTerminal(t, "match=0")
	term.startTestSessions(t, "semicolon")
	command := `printf '%s' "$TERMINAL_TEST_SEMICOLON" > semicolon-result;`
	term.sendLine(t, "semicolon", command)
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, err := os.ReadFile(filepath.Join(term.Workspace(), "semicolon-result"))
		if err == nil {
			testutil.Requiref(t, string(data) == `value\;`, "semicolon environment was changed: %q", data)
			break
		}
		testutil.Requiref(t, !time.Now().After(deadline), "semicolon command did not execute: %v", err)
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTmuxPreservesLargeLiteralInput(t *testing.T) {
	for _, size := range []int{32000, 65536} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			term, _ := wrappedTmuxTerminal(t, "match=0")
			term.startTestSessions(t, "literal")

			// Read the pane's input directly, without shell editing, echo or
			// canonical TTY line limits. The final CR comes from the Enter key.
			capture := fmt.Sprintf("stty raw -echo; : > input-ready; dd bs=1 count=%d of=received-input 2>/dev/null; stty sane; : > input-done", size+1)
			term.sendLine(t, "literal", capture)
			waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "input-ready"))
			text := strings.Repeat("a", 8191) + "🧪;\n汉字\t…\n" + strings.Repeat("b", size-8191-len("🧪;\n汉字\t…\n")-1) + ";"
			term.sendLine(t, "literal", text)
			waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "input-done"))
			got, err := os.ReadFile(filepath.Join(term.Workspace(), "received-input"))
			testutil.NoError(t, err)
			want := text + "\r"
			if string(got) != want {
				prefix := 0
				for prefix < min(len(got), len(want)) && got[prefix] == want[prefix] {
					prefix++
				}
				t.Fatalf("input changed: captured %d bytes, common prefix %d bytes", len(got), prefix)
			}
		})
	}
}

func TestTmuxInputRenewsIdleSession(t *testing.T) {
	term, _ := wrappedTmuxTerminal(t, "match=0")
	term.startTestSessions(t, "idle", "input")
	before := execute(t, term, "session_list", struct{}{})
	testutil.Requiref(t, !before.IsError, "list: %+v", before)
	var prior time.Time
	for _, session := range before.Value.(map[string]any)["sessions"].([]sessionInfo) {
		if session.Activity.After(prior) {
			prior = session.Activity
		}
	}
	term.sendLine(t, "input", "printf renewed > input-received")
	waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "input-received"))
	fresh := term.restartOnSameSocket(t, tmuxFixtureEnvironment(term))
	fresh.tmuxDriver().reapIdleSessionsOnce(t.Context(), prior.Add(idleLimit))
	after := execute(t, fresh, "session_list", struct{}{})
	testutil.Requiref(t, !after.IsError, "list after sweep: %+v", after)
	sessions := after.Value.(map[string]any)["sessions"].([]sessionInfo)
	if len(sessions) != 1 || sessions[0].Name != "input" || !sessions[0].Activity.After(prior) {
		t.Fatalf("idle sweep did not preserve recent remote input: %+v", sessions)
	}
}

func TestTmuxBootstrapPreservesEnvironmentAndOmitsItFromArguments(t *testing.T) {
	const marker = "synthetic-session-credential-value"
	t.Setenv("REMOTE_MCP_SYNTHETIC_INHERITED_SECRET", "synthetic-inherited-secret")
	term, gate := wrappedTmuxTerminal(t, `match=0
case "$*" in *synthetic-session-credential-value*) : > "$TMUX_TEST_DIR/argument-leak" ;; esac
case " $* " in
    *" @remote_mcp_managed "*)
        i=0
        while [ ! -e "$TMUX_TEST_DIR/sleep-environment" ] && [ "$i" -lt 100 ]; do
            /bin/sleep 0.02
            i=$((i + 1))
        done ;;
esac`)
	bin := t.TempDir()
	sleepScript := `#!/bin/sh
if [ "$PREFIX" = /synthetic/termux ] && [ "$LD_LIBRARY_PATH" = /synthetic/termux/lib ] && [ "$ANDROID_DATA" = /synthetic/android ]; then
    printf correct > "$TMUX_TEST_DIR/sleep-environment-tmp"
else
    printf incorrect > "$TMUX_TEST_DIR/sleep-environment-tmp"
fi
/bin/mv "$TMUX_TEST_DIR/sleep-environment-tmp" "$TMUX_TEST_DIR/sleep-environment"
exec /bin/sleep "$@"
`
	testutil.NoError(t, os.WriteFile(filepath.Join(bin, "sleep"), []byte(sleepScript), 0700))
	values := tmuxFixtureEnvironment(term)
	values["PATH"] = bin + ":" + values["PATH"]
	values["PREFIX"] = "/synthetic/termux"
	values["LD_LIBRARY_PATH"] = "/synthetic/termux/lib"
	values["ANDROID_DATA"] = "/synthetic/android"
	values["SYNTHETIC_USER_VALUE"] = marker
	values["SYNTHETIC_BINARY_VALUE"] = "odd \xff bytes\n"
	// Large enough that duplicating the environment in tmux argv and envp
	// exceeds Linux's usual 2 MiB exec limit, while envp alone still fits.
	for i := range 150 {
		values[fmt.Sprintf("SYNTHETIC_LARGE_%03d", i)] = strings.Repeat("x", 8192)
	}
	installTmuxTestEnvironment(t, term, values)
	if result := execute(t, term, "session_start", map[string]any{"name": "seed", "env": map[string]string{
		"PREFIX": "/synthetic/override", "SYNTHETIC_USER_VALUE": marker + "-call",
	}}); result.IsError {
		t.Fatalf("start with env: %+v", result)
	}
	if data, err := os.ReadFile(filepath.Join(gate.dir, "sleep-environment")); err != nil || string(data) != "correct" {
		t.Fatalf("placeholder did not inherit its environment: %q (%v)", data, err)
	}
	if output, _, err := term.tmuxClient().runTmux(t.Context(), "show-environment", "-g"); err != nil || strings.Contains(output, marker+"-call") {
		t.Fatalf("session override reached the tmux server or lookup failed: %v", err)
	}
	term.sendLine(t, "seed", `printf '%s|%s' "$PREFIX" "$SYNTHETIC_USER_VALUE" > seed-tmp; /bin/mv seed-tmp seed`)
	waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "seed"))
	if data, err := os.ReadFile(filepath.Join(term.Workspace(), "seed")); err != nil || string(data) != "/synthetic/override|"+marker+"-call" {
		t.Fatalf("session shell overrides: %q (%v)", data, err)
	}
	for name, value := range map[string]string{
		"REMOTE_MCP_SYNTHETIC_SERVER_SECRET": "synthetic-service-secret",
		"TERMINAL_AGENT_TOKEN":               "synthetic-custom-token",
		"SYNTHETIC_SERVER_ONLY":              "synthetic-server-value",
	} {
		if _, _, err := term.tmuxClient().runTmux(context.Background(), "set-environment", "-g", name, value); err != nil {
			t.Fatal(err)
		}
	}
	term.startTestSessions(t, "isolated")
	command := `printf '%s\n' "$PREFIX" "$LD_LIBRARY_PATH" "$ANDROID_DATA" "$SYNTHETIC_USER_VALUE" "${REMOTE_MCP_SYNTHETIC_INHERITED_SECRET-unset}" "${REMOTE_MCP_SYNTHETIC_SERVER_SECRET-unset}" "${TERMINAL_AGENT_TOKEN-unset}" "${SYNTHETIC_SERVER_ONLY-unset}" > bootstrap-result-tmp; /bin/mv bootstrap-result-tmp bootstrap-result; printf '%s' "$SYNTHETIC_BINARY_VALUE" > bootstrap-binary-tmp; /bin/mv bootstrap-binary-tmp bootstrap-binary`
	term.sendLine(t, "isolated", command)
	waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "bootstrap-result"))
	data, err := os.ReadFile(filepath.Join(term.Workspace(), "bootstrap-result"))
	if err != nil || string(data) != "/synthetic/termux\n/synthetic/termux/lib\n/synthetic/android\n"+marker+"\nunset\nunset\nunset\nunset\n" {
		t.Fatalf("incorrect shell environment: %q (%v)", data, err)
	}
	waitForTmuxTestFile(t, filepath.Join(term.Workspace(), "bootstrap-binary"))
	binary, err := os.ReadFile(filepath.Join(term.Workspace(), "bootstrap-binary"))
	testutil.Requiref(t, err == nil && string(binary) == "odd \xff bytes\n", "binary environment value was changed: %q (%v)", binary, err)
	if _, err := os.Stat(filepath.Join(gate.dir, "argument-leak")); !os.IsNotExist(err) {
		t.Fatal("session environment was passed in tmux arguments")
	}
}

func TestSessionBootstrapClientProbe(t *testing.T) {
	address := os.Getenv("TERMINAL_TEST_BOOTSTRAP_ADDRESS")
	if address == "" {
		t.Skip("subprocess probe")
	}
	conn, err := net.DialTimeout("unix", address, 2*time.Second)
	testutil.NoError(t, err)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var data [1]byte
	if n, err := conn.Read(data[:]); n != 0 || err != io.EOF {
		t.Fatalf("unapproved peer received bootstrap data: n=%d err=%v", n, err)
	}
}

func TestSessionBootstrapAuthenticatesPanePID(t *testing.T) {
	listener, address, err := newSessionBootstrap(fmt.Sprintf("test-%d", time.Now().UnixNano()))
	testutil.NoError(t, err)
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- sendSessionBootstrap(ctx, listener, os.Getpid(), sessionBootstrapSpec{Program: "/bin/sh", Args: []string{"sh"}, Env: []string{"SYNTHETIC=value"}})
	}()
	probe := exec.Command(os.Args[0], "-test.run=^TestSessionBootstrapClientProbe$")
	probe.Env = append(os.Environ(), "TERMINAL_TEST_BOOTSTRAP_ADDRESS="+address)
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("unapproved peer probe: %s (%v)", output, err)
	}
	conn, err := net.DialTimeout("unix", address, time.Second)
	testutil.NoError(t, err)
	defer conn.Close()
	var spec sessionBootstrapWire
	testutil.NoError(t, json.NewDecoder(conn).Decode(&spec))
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if err := <-result; err != nil || len(spec.Env) != 1 || string(spec.Env[0]) != "SYNTHETIC=value" {
		t.Fatalf("approved peer did not receive the snapshot: %+v (%v)", spec, err)
	}
}

func TestSessionBootstrapAuthenticatesAgentPID(t *testing.T) {
	listener, address, err := newSessionBootstrap(fmt.Sprintf("server-test-%d", time.Now().UnixNano()))
	testutil.NoError(t, err)
	defer listener.Close()
	testutil.NoError(t, listener.SetDeadline(time.Now().Add(5*time.Second)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	cmd := exec.CommandContext(ctx, os.Args[0], sessionBootstrapArg, address, strconv.Itoa(os.Getpid()+1), strconv.FormatInt(deadline.UnixNano(), 10))
	testutil.NoError(t, cmd.Start())
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = cmd.Wait()
		}
	}()
	conn, err := listener.AcceptUnix()
	testutil.NoError(t, err)
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var data [1]byte
	if n, err := conn.Read(data[:]); n != 0 || err != io.EOF {
		t.Fatalf("helper did not reject an unapproved server: n=%d err=%v", n, err)
	}
	err = cmd.Wait()
	waited = true
	testutil.Require(t, err != nil, "helper accepted an unapproved server")
}

func TestSessionBootstrapPreservesExecBytes(t *testing.T) {
	root := t.TempDir()
	program := filepath.Join(root, "program-\xff")
	testutil.NoError(t, os.WriteFile(program, []byte("#!/bin/sh\nprintf '%s\\000%s\\000%s\\000%s\\000%s' \"$0\" \"$1\" \"$2\" \"$#\" \"$RAW_VALUE\"\n"), 0700))
	const argument = "argument-\xfe"
	const environment = "value-\xfd"
	for _, tc := range []struct {
		name string
		spec sessionBootstrapSpec
		want string
	}{
		{
			name: "raw path, argument and environment with empty argument",
			spec: sessionBootstrapSpec{Program: program, Args: []string{program, argument, ""}, Env: []string{"RAW_VALUE=" + environment}},
			want: strings.Join([]string{program, argument, "", "2", environment}, "\x00"),
		},
		{name: "empty argv", spec: sessionBootstrapSpec{Program: program}},
		{name: "exec returns an error", spec: sessionBootstrapSpec{Program: filepath.Join(root, "missing"), Args: []string{"missing"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, address, err := newSessionBootstrap(fmt.Sprintf("wire-test-%d", time.Now().UnixNano()))
			testutil.NoError(t, err)
			defer listener.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			cmd := exec.CommandContext(ctx, os.Args[0], sessionBootstrapArg, address, strconv.Itoa(os.Getpid()), strconv.FormatInt(deadline.UnixNano(), 10))
			var output bytes.Buffer
			cmd.Stdout = &output
			testutil.NoError(t, cmd.Start())
			sendErr := sendSessionBootstrap(ctx, listener, cmd.Process.Pid, tc.spec)
			waitErr := cmd.Wait()
			if tc.want == "" {
				exitCode := cmd.ProcessState.ExitCode()
				testutil.Requiref(t, sendErr != nil && waitErr != nil && exitCode == 127, "invalid bootstrap: send = %v, wait = %v, exit = %d", sendErr, waitErr, exitCode)
				return
			}
			if sendErr != nil || waitErr != nil || output.String() != tc.want {
				t.Fatalf("bootstrap: send = %v, wait = %v, output = %q, want %q", sendErr, waitErr, output.String(), tc.want)
			}
		})
	}
}

func TestSessionBootstrapExecutableDetectsReplacement(t *testing.T) {
	if os.Getenv("TERMINAL_TEST_REPLACED_EXECUTABLE") == "1" {
		path, err := sessionBootstrapExecutable()
		testutil.Requiref(t, err == nil, "original executable: %v", err)
		replacement := path + ".replacement"
		testutil.NoError(t, os.WriteFile(replacement, []byte("#!/bin/sh\nexit 1\n"), 0700))
		testutil.NoError(t, os.Rename(replacement, path))
		if _, err := sessionBootstrapExecutable(); err == nil || !strings.Contains(err.Error(), "restart the agent") {
			t.Fatalf("replacement was not detected: %v", err)
		}
		return
	}
	path, err := os.Executable()
	testutil.NoError(t, err)
	binary, err := os.ReadFile(path)
	testutil.NoError(t, err)
	copyPath := filepath.Join(t.TempDir(), "terminal-test")
	testutil.NoError(t, os.WriteFile(copyPath, binary, 0700))
	cmd := exec.Command(copyPath, "-test.run=^TestSessionBootstrapExecutableDetectsReplacement$")
	cmd.Env = append(os.Environ(), "TERMINAL_TEST_REPLACED_EXECUTABLE=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("replacement probe: %s (%v)", output, err)
	}
}

func TestTmuxBootstrapFromNondumpableAgent(t *testing.T) {
	if os.Getenv("TERMINAL_TEST_NONDUMPABLE") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTmuxBootstrapFromNondumpableAgent$")
		cmd.Env = append(os.Environ(), "TERMINAL_TEST_NONDUMPABLE=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nondumpable agent probe: %s (%v)", output, err)
		}
		return
	}
	testutil.NoError(t, unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0))
	term, _ := wrappedTmuxTerminal(t, "match=0")
	term.startTestSessions(t, "nondumpable")
}

func TestTmuxBootstrapRejectsInvalidInterpreter(t *testing.T) {
	term, _ := wrappedTmuxTerminal(t, "match=0")
	bin := t.TempDir()
	testutil.NoError(t, os.WriteFile(filepath.Join(bin, "sleep"), []byte("#!/not-a-real-interpreter\n"), 0700))
	values := tmuxFixtureEnvironment(term)
	values["PATH"] = bin + ":" + values["PATH"]
	installTmuxTestEnvironment(t, term, values)
	if result := execute(t, term, "session_start", map[string]any{"name": "bad-interpreter"}); !result.IsError {
		t.Fatalf("session with an invalid executable interpreter succeeded: %+v", result)
	}
	if sessions, err := term.tmuxClient().listManaged(context.Background()); err != nil || len(sessions) != 0 {
		t.Fatalf("failed start left a managed session: %+v (%v)", sessions, err)
	}
}

func TestTmuxStartResolvesSleepFromCurrentAbsolutePATH(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, "match=0")
	first, second := t.TempDir(), t.TempDir()
	cwd := filepath.Join(term.Workspace(), "session-cwd")
	testutil.NoError(t, os.Mkdir(cwd, 0700))
	writeSleep := func(path, marker string) {
		t.Helper()
		script := "#!/bin/sh\nprintf " + marker + ` > "$TMUX_TEST_DIR/` + marker + `"
exec /bin/sleep "$@"
`
		testutil.NoError(t, os.WriteFile(filepath.Join(path, "sleep"), []byte(script), 0700))
	}
	writeSleep(cwd, "relative")
	writeSleep(second, "second")
	values := tmuxFixtureEnvironment(term)
	values["PATH"] = ".:" + first + ":" + second + ":" + values["PATH"]
	installTmuxTestEnvironment(t, term, values)
	if result := execute(t, term, "session_start", map[string]any{"name": "first", "cwd": cwd}); result.IsError {
		t.Fatalf("first start: %+v", result)
	}
	waitForTmuxTestFile(t, filepath.Join(gate.dir, "second"))
	writeSleep(first, "first")
	if result := execute(t, term, "session_start", map[string]any{"name": "second", "cwd": cwd}); result.IsError {
		t.Fatalf("second start: %+v", result)
	}
	waitForTmuxTestFile(t, filepath.Join(gate.dir, "first"))
	if _, err := os.Stat(filepath.Join(gate.dir, "relative")); !os.IsNotExist(err) {
		t.Fatalf("relative PATH entry was used: %v", err)
	}
}

func TestTmuxUsesPathAndEnvironmentFromSettingsSnapshot(t *testing.T) {
	oldBin, newBin := t.TempDir(), t.TempDir()
	for _, fixture := range []struct{ dir, label string }{{oldBin, "old"}, {newBin, "new"}} {
		script := "#!/bin/sh\nprintf '" + fixture.label + "|%s' \"$SNAPSHOT_MARK\"\n"
		testutil.NoError(t, os.WriteFile(filepath.Join(fixture.dir, "tmux"), []byte(script), 0700))
	}
	workspace := t.TempDir()
	term := newTestTerminal(t, Config{Workspace: workspace, ExtraEnv: map[string]string{"PATH": oldBin, "SNAPSHOT_MARK": "old"}})
	oldClient := term.tmuxClient()
	check := func(client *tmuxClient, want string) {
		t.Helper()
		output, _, err := client.runTmux(context.Background(), "version")
		testutil.Requiref(t, err == nil && output == want, "tmux output = %q, %v; want %q", output, err, want)
	}
	check(oldClient, "old|old")
	prepared, err := term.Prepare(context.Background(), Config{Workspace: workspace, ExtraEnv: map[string]string{"PATH": newBin, "SNAPSHOT_MARK": "new"}})
	testutil.NoError(t, err)
	prepared.Install()
	newClient := term.tmuxClient()
	check(newClient, "new|new")
	// An older call cannot affect the executable selected by a new snapshot.
	check(oldClient, "old|old")
	check(newClient, "new|new")
}

func TestTmuxStartKeepsSettingsAcrossInstall(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, `match=0
case " $* " in *" list-sessions "*) match=1 ;; esac`)
	oldEnv := tmuxFixtureEnvironment(term)
	oldEnv["SNAPSHOT_MARK"] = "old"
	installTmuxTestEnvironment(t, term, oldEnv)
	oldClient := term.tmuxClient()
	oldCounter := term.ActiveSessionsCounter()
	t.Cleanup(func() { _, _, _ = oldClient.runTmux(context.Background(), "kill-server") })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := gate.pauseStart(ctx, "snapshot")

	newBin := t.TempDir()
	realTmux := oldEnv["TMUX_REAL_PATH"]
	testutil.NoError(t, os.WriteFile(filepath.Join(newBin, "tmux"), []byte("#!/bin/sh\nexec "+quoteShell(realTmux)+" \"$@\"\n"), 0700))
	newSocketDir := tmuxTestSocketDir(t)
	newWorkspace := t.TempDir()
	prepared, err := term.Prepare(ctx, Config{Workspace: newWorkspace, Shell: "/bin/bash", ExtraEnv: map[string]string{
		"PATH": newBin + ":" + os.Getenv("PATH"), "TMUX_TMPDIR": newSocketDir, "SNAPSHOT_MARK": "new",
	}})
	testutil.NoError(t, err)
	prepared.Install()
	newClient := term.tmuxClient()
	path, err := newClient.resolveTmux()
	testutil.Requiref(t, err == nil && path == filepath.Join(newBin, "tmux"), "new settings resolved tmux as %q: %v", path, err)
	gate.signal("release")
	if result := <-done; result.IsError {
		t.Fatalf("start across install failed: %+v", result)
	}
	if _, err := oldClient.managedSession(ctx, "snapshot"); err != nil {
		t.Fatalf("session not found on original server: %v", err)
	}
	if sessions, err := newClient.listManaged(ctx); err != nil || len(sessions) != 1 || sessions[0].Name != "snapshot" {
		t.Fatalf("session lost after install: %+v (%v)", sessions, err)
	}
	if got := oldCounter(ctx); got != 1 {
		t.Fatalf("original server's session count after install = %d, want 1", got)
	}
	if got := term.ActiveSessionsCounter()(ctx); got != 1 {
		t.Fatalf("new snapshot's session count = %d, want 1", got)
	}
	outputPath := filepath.Join(gate.dir, "snapshot-output")
	command := "printf '%s|%s' \"$PWD\" \"$SNAPSHOT_MARK\" > " + quoteShell(outputPath+"-tmp") + "; /bin/mv " + quoteShell(outputPath+"-tmp") + " " + quoteShell(outputPath)
	raw, err := json.Marshal(map[string]any{"name": "snapshot", "text": command, "enter": true})
	testutil.NoError(t, err)
	if result := newClient.sendSession(ctx, raw); result.IsError {
		t.Fatalf("send to original session: %+v", result)
	}
	waitForTmuxTestFile(t, outputPath)
	output, err := os.ReadFile(outputPath)
	want := oldClient.snap.workspace + "|old"
	testutil.Requiref(t, err == nil && string(output) == want, "session mixed settings: %q (%v), want %q", output, err, want)
}

func TestTmuxStartCleanupUsesOriginalServerAfterInstall(t *testing.T) {
	term, gate := wrappedTmuxTerminal(t, `match=0
case " $* " in *" new-window "*) match=1 ;; esac`)
	oldClient := term.tmuxClient()
	t.Cleanup(func() { _, _, _ = oldClient.runTmux(context.Background(), "kill-server") })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := gate.pauseStart(ctx, "cancelled")
	newSocketDir := tmuxTestSocketDir(t)
	env := tmuxFixtureEnvironment(term)
	env["TMUX_TMPDIR"] = newSocketDir
	installTmuxTestEnvironment(t, term, env)
	cancel()
	if result := <-done; !result.IsError {
		t.Fatalf("canceled start succeeded: %+v", result)
	}
	output, _, err := oldClient.runTmux(context.Background(), "list-sessions", "-F", "#{session_name}")
	if err != nil && !strings.Contains(strings.ToLower(err.Error()), "no server running") && !strings.Contains(strings.ToLower(err.Error()), "no such file or directory") {
		t.Fatalf("list old server after cleanup: %v", err)
	}
	testutil.Requiref(t, !strings.Contains(output, sessionPrefix+"tmp-"), "temporary session was left on the original server: %s", output)
}

func (t *Host) tmuxDriver() *tmuxSessionDriver { return t.session.(*tmuxSessionDriver) }

func (t *Host) tmuxClient() *tmuxClient { return t.tmuxDriver().tmuxClient(t.cfg.Load()) }
