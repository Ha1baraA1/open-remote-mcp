//go:build linux || darwin

package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/keyedlock"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"golang.org/x/sys/unix"
)

const (
	sessionPrefix       = "rmcp-"
	sessionMarker       = "ha1bara-remote-mcp-v1"
	stagedSessionMarker = "ha1bara-remote-mcp-v1-staging"
	maxSessions         = 5
	idleLimit           = 2 * time.Hour
	// Leave room for the guard and command arguments in tmux's IPC frame.
	tmuxInputChunk = 8 << 10
	sessionFields  = "#{session_name}\t#{@remote_mcp_managed}\t#{session_activity}\t#{session_attached}\t#{session_id}\t#{@remote_mcp_instance}\t#{@remote_mcp_last_input}"
)

var validSendKeys = map[string]bool{
	"C-c": true, "C-d": true, "C-z": true, "Enter": true, "Escape": true,
	"Tab": true, "BSpace": true, "Up": true, "Down": true, "Left": true,
	"Right": true, "PPage": true, "NPage": true, "Home": true, "End": true,
}

type tmuxSessionDriver struct {
	ctx      context.Context
	socket   string
	done     chan struct{}
	current  atomic.Pointer[shellSnapshot]
	previous atomic.Pointer[string]
	sessions sessionState
}

// StartSessions binds the installation's private socket once, after the Agent
// has loaded its identity and before it starts serving requests.
func (h *Host) StartSessions(socket string) {
	if h.session != nil || h.ctx.Err() != nil {
		return
	}
	if !filepath.IsAbs(socket) || len(socket) >= len(unix.RawSockaddrUnix{}.Path) {
		h.log.Warn("tmux session tools disabled: invalid or oversized socket path")
		return
	}
	t := &tmuxSessionDriver{ctx: h.ctx, socket: socket, done: make(chan struct{})}
	t.current.Store(h.cfg.Load())
	h.session = t
	go t.reapIdleSessions()
}

func (t *tmuxSessionDriver) OnSwap(prev, next *shellSnapshot) {
	// Retain only the previous executable for cleanup if the new PATH breaks.
	if path := prev.driver.tmux; path != "" && path != next.driver.tmux {
		t.previous.Store(&path)
	}
	t.current.Store(next)
}

func (t *tmuxSessionDriver) Close() error {
	<-t.done
	return nil
}

func (t *tmuxSessionDriver) ActiveSessions(ctx context.Context, snap *shellSnapshot) int {
	sessions, err := t.tmuxClient(snap).listPublished(ctx)
	if err != nil {
		return 0
	}
	return len(sessions)
}

func (t *tmuxSessionDriver) Execute(ctx context.Context, snap *shellSnapshot, req device.ExecRequest) device.Result {
	client := t.tmuxClient(snap)
	switch req.Name {
	case device.ToolSessionStart:
		return client.startSession(ctx, req.Args)
	case device.ToolSessionSend:
		return client.sendSession(ctx, req.Args)
	case device.ToolSessionRead:
		return client.readSession(ctx, req.Args)
	case device.ToolSessionList:
		return client.listSessions(ctx, req.Args)
	case device.ToolSessionKill:
		return client.killSession(ctx, req.Args)
	default:
		return device.Failure("unknown session tool")
	}
}

type sessionArgs struct {
	Name string `json:"name"`
}

type startArgs struct {
	Name string   `json:"name"`
	Cwd  string   `json:"cwd"`
	Env  envInput `json:"env,omitempty"`
}

type sendArgs struct {
	Name  string  `json:"name"`
	Text  *string `json:"text"`
	Enter bool    `json:"enter"`
	Key   string  `json:"key"`
}

type readArgs struct {
	Name  string `json:"name"`
	Lines *int   `json:"lines"`
}

type sessionInfo struct {
	Name           string    `json:"name"`
	Activity       time.Time `json:"last_activity"`
	Attached       bool      `json:"attached"`
	id             string
	instance       string
	marker         string
	nativeActivity int64
	lastInput      string
}

func (s sessionInfo) published() bool {
	// Older Agents tagged their temporary names with the published marker.
	return s.marker == sessionMarker && s.Name != "tmp-"+s.instance
}

type paneInfo struct {
	window string
	id     string
}

type sessionListing struct {
	completed map[string]bool
}

type sessionState struct {
	mu       sync.Mutex
	locks    keyedlock.Locker[string]
	pending  map[string]bool
	listings map[*sessionListing]struct{}
}

var (
	validSession  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`).MatchString
	validInstance = regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString
	tmuxNumber    = regexp.MustCompile(`^[0-9]+$`).MatchString
)

func (s *sessionState) lockSession(ctx context.Context, name string) (func(), error) {
	return s.locks.Lock(ctx, "session:"+name)
}

// Account for reservations that are released after an admission snapshot.
func (s *sessionState) beginListing() *sessionListing {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listings == nil {
		s.listings = make(map[*sessionListing]struct{})
		s.pending = make(map[string]bool)
	}
	listing := &sessionListing{completed: make(map[string]bool)}
	s.listings[listing] = struct{}{}
	return listing
}

func (s *sessionState) finishStart(instance string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pending, instance)
	for listing := range s.listings {
		listing.completed[instance] = true
	}
}

func (s *sessionState) starting(instance string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending[instance]
}

// tmuxClient holds one settings snapshot across all commands in an operation.
// This also keeps a session start and its cleanup on the same tmux server.
type tmuxClient struct {
	*tmuxSessionDriver
	snap     *shellSnapshot
	selected string
}

func (t *tmuxSessionDriver) tmuxClient(snap *shellSnapshot) *tmuxClient {
	return &tmuxClient{tmuxSessionDriver: t, snap: snap}
}

func (t *tmuxClient) resolveTmux() (string, error) {
	path := t.selected
	if path == "" {
		path = t.snap.driver.tmux
	}
	if executableFile(path) {
		return path, nil
	}
	if t.selected == "" {
		if resolved := lookupExecutable("tmux", t.snap.env); resolved != "" {
			return resolved, nil
		}
	}
	return "", errors.New("tmux is not installed or not in PATH")
}

func (t *tmuxClient) runTmux(ctx context.Context, args ...string) (string, bool, error) {
	path, err := t.resolveTmux()
	if err != nil {
		return "", false, err
	}
	ctx, cancel := withSessionTimeout(ctx, 0)
	defer cancel()
	// tmux replaces tabs in format output when the locale is not UTF-8.
	all := append([]string{"-S", t.socket, "-u", "-f", "/dev/null"}, args...)
	cmd := exec.Command(path, all...)
	cmd.Env = t.snap.env
	stdout := &limitedBuffer{limit: maxOutput, tail: true}
	stderr := &limitedBuffer{limit: maxOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := runPOSIX(ctx, cmd); err != nil {
		if ctx.Err() != nil {
			return "", false, ctx.Err()
		}
		message := limits.TruncateUTF8(strings.TrimSpace(stripTerminalControls(stderr.String())), 512)
		if message == "" {
			message = err.Error()
		}
		return "", false, fmt.Errorf("tmux: %s", message)
	}
	return stdout.String(), stdout.Truncated(), nil
}

func tmuxArgument(value string) string {
	if strings.HasSuffix(value, ";") {
		return value[:len(value)-1] + `\;`
	}
	return value
}

func sessionTarget(session sessionInfo) string {
	return "=" + sessionPrefix + session.Name + ":"
}

func paneTarget(session sessionInfo, pane paneInfo) string {
	return sessionTarget(session) + pane.window + "." + pane.id
}

// The format check and the following command execute in one tmux command
// queue. Failing the check aborts the sequence before it can act on a session
// whose ID was reused after a server restart or whose ownership marker changed.
func (t *tmuxClient) runForSession(ctx context.Context, session sessionInfo, target string, args ...string) (string, bool, error) {
	return t.runGuardedSession(ctx, session, target, "", args...)
}

func (t *tmuxClient) runGuardedSession(ctx context.Context, session sessionInfo, target, extraCondition string, args ...string) (string, bool, error) {
	const identityFailure = "remote-mcp-session-identity-changed"
	condition := fmt.Sprintf("#{==:#{session_id}/#{@remote_mcp_instance}/#{@remote_mcp_managed},%s/%s/%s}", session.id, session.instance, session.marker)
	if extraCondition != "" {
		condition = "#{&&:" + condition + "," + extraCondition + "}"
	}
	guarded := []string{"if-shell", "-F", "-t", target, condition, "", identityFailure, ";"}
	guarded = append(guarded, args...)
	output, truncated, err := t.runTmux(ctx, guarded...)
	if err != nil && strings.Contains(err.Error(), "unknown command: "+identityFailure) {
		return "", false, errors.New("managed session identity changed")
	}
	return output, truncated, err
}

func tmuxServerAbsent(message string) bool {
	return strings.Contains(message, "no server running") ||
		strings.Contains(message, "error connecting") && strings.Contains(message, "no such file or directory")
}

// listManaged includes unpublished sessions for cleanup. Tool operations and
// admission use listPublished.
func (t *tmuxClient) listManaged(ctx context.Context) ([]sessionInfo, error) {
	output, truncated, err := t.runTmux(ctx, "list-sessions", "-F", sessionFields)
	if err != nil {
		if tmuxServerAbsent(strings.ToLower(err.Error())) {
			return []sessionInfo{}, nil
		}
		return nil, err
	}
	if truncated {
		return nil, errors.New("tmux session list exceeded its size limit")
	}
	sessions := []sessionInfo{}
	for line := range strings.SplitSeq(output, "\n") {
		if session, ok := parseManagedSession(strings.Split(line, "\t")); ok {
			sessions = append(sessions, session)
		}
	}
	return sessions, nil
}

func parseManagedSession(fields []string) (sessionInfo, bool) {
	if len(fields) != 7 || !strings.HasPrefix(fields[0], sessionPrefix) ||
		(fields[1] != sessionMarker && fields[1] != stagedSessionMarker) {
		return sessionInfo{}, false
	}
	name := strings.TrimPrefix(fields[0], sessionPrefix)
	instance := fields[5]
	if !validSession(name) || !validSessionID(fields[4]) || !validInstance(instance) {
		return sessionInfo{}, false
	}
	nativeActivity, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || nativeActivity <= 0 {
		return sessionInfo{}, false
	}
	attached, err := strconv.Atoi(fields[3])
	if err != nil || attached < 0 {
		return sessionInfo{}, false
	}
	activity := time.Unix(nativeActivity, 0).UTC()
	if fields[6] != "" {
		lastInput, err := strconv.ParseInt(fields[6], 10, 64)
		if err != nil || lastInput <= 0 {
			return sessionInfo{}, false
		}
		if inputTime := time.Unix(0, lastInput).UTC(); inputTime.After(activity) {
			activity = inputTime
		}
	}
	return sessionInfo{
		Name: name, Activity: activity, Attached: attached > 0, id: fields[4], instance: instance,
		marker: fields[1], nativeActivity: nativeActivity, lastInput: fields[6],
	}, true
}

// admitSession reserves one of the shared session slots without holding a
// lock across tmux startup. Concurrent starts include each other's
// reservations even when the corresponding session is not yet in tmux's list.
func (t *tmuxClient) admitSession(ctx context.Context, name, instance string) error {
	for attempt := 0; ; attempt++ {
		retry, err := t.tryAdmitSession(ctx, name, instance)
		if !retry || attempt >= maxSessions {
			return err
		}
	}
}

func (t *tmuxClient) tryAdmitSession(ctx context.Context, name, instance string) (bool, error) {
	listing := t.sessions.beginListing()
	sessions, err := t.listPublished(ctx)
	t.sessions.mu.Lock()
	defer t.sessions.mu.Unlock()
	delete(t.sessions.listings, listing)
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	// The detached listing is ours now. Each published session counts,
	// but its reservation must not count a second time.
	reserved := listing.completed
	retry := len(reserved) > 0
	maps.Copy(reserved, t.sessions.pending)
	nameTaken, idTaken := false, reserved[instance]
	for _, session := range sessions {
		delete(reserved, session.instance)
		nameTaken = nameTaken || session.Name == name
		idTaken = idTaken || session.instance == instance
	}
	if len(sessions)+len(reserved) >= maxSessions {
		return retry, errors.New("managed session limit reached")
	}
	if nameTaken {
		return false, errors.New("managed session already exists")
	}
	if idTaken {
		return false, errors.New("could not create session identifier")
	}
	t.sessions.pending[instance] = true
	return false, nil
}

func (t *tmuxClient) listPublished(ctx context.Context) ([]sessionInfo, error) {
	sessions, err := t.listManaged(ctx)
	return slices.DeleteFunc(sessions, func(s sessionInfo) bool { return !s.published() }), err
}

func validSessionID(id string) bool {
	return validTmuxID(id, '$')
}

func validTmuxID(id string, prefix byte) bool {
	return len(id) > 1 && id[0] == prefix && tmuxNumber(id[1:])
}

func (t *tmuxClient) managedSession(ctx context.Context, name string) (sessionInfo, error) {
	session, err := t.findManagedSession(ctx, name)
	if err != nil {
		return sessionInfo{}, err
	}
	if !session.published() {
		return sessionInfo{}, errors.New("managed session not found")
	}
	return session, nil
}

func (t *tmuxClient) findManagedSession(ctx context.Context, name string) (sessionInfo, error) {
	sessions, err := t.listManaged(ctx)
	if err != nil {
		return sessionInfo{}, err
	}
	for _, session := range sessions {
		if session.Name == name {
			return session, nil
		}
	}
	return sessionInfo{}, errors.New("managed session not found")
}

// managedSessionPane resolves a published session and its active pane in one
// tmux round trip.
func (t *tmuxClient) managedSessionPane(ctx context.Context, name string) (sessionInfo, paneInfo, error) {
	target := "=" + sessionPrefix + name + ":"
	output, truncated, err := t.runTmux(ctx, "display-message", "-p", "-t", target, sessionFields+"\t#{window_id}\t#{pane_id}")
	if err != nil {
		if ctx.Err() != nil {
			return sessionInfo{}, paneInfo{}, ctx.Err()
		}
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "can't find session") || tmuxServerAbsent(message) {
			return sessionInfo{}, paneInfo{}, errors.New("managed session not found")
		}
		return sessionInfo{}, paneInfo{}, err
	}
	if truncated {
		return sessionInfo{}, paneInfo{}, errors.New("managed session identity changed or has an invalid pane identifier")
	}
	fields := strings.Split(strings.TrimSuffix(output, "\n"), "\t")
	if len(fields) != 9 {
		return sessionInfo{}, paneInfo{}, errors.New("managed session not found")
	}
	session, ok := parseManagedSession(fields[:7])
	if !ok || session.Name != name || !session.published() {
		return sessionInfo{}, paneInfo{}, errors.New("managed session not found")
	}
	if !validTmuxID(fields[7], '@') || !validTmuxID(fields[8], '%') {
		return sessionInfo{}, paneInfo{}, errors.New("managed session identity changed or has an invalid pane identifier")
	}
	return session, paneInfo{window: fields[7], id: fields[8]}, nil
}

func (t *tmuxClient) startSession(ctx context.Context, raw json.RawMessage) device.Result {
	var args startArgs
	if err := decodeArgs(raw, &args, "env"); err != nil {
		return device.Failure(err.Error())
	}
	if !validSession(args.Name) {
		return device.Failure("invalid session name")
	}
	snap := t.snap
	env, err := args.Env.decode(snap.tokenEnv)
	if err != nil {
		return device.Failure(err.Error())
	}
	ctx, cancel := withSessionTimeout(ctx, 0)
	defer cancel()
	deadline, _ := ctx.Deadline()
	cwd, err := commandDirectory(snap.workspace, args.Cwd)
	if err != nil {
		return device.Failure(err.Error())
	}
	tmuxExecutable, err := t.resolveTmux()
	if err != nil {
		return device.Failure(err.Error())
	}
	t.selected = tmuxExecutable
	bootstrapExecutable, err := sessionBootstrapExecutable()
	if err != nil {
		return device.Failure(err.Error())
	}
	sleep := lookupExecutable("sleep", snap.env)
	if sleep == "" {
		return device.Failure("sleep is not installed or not in PATH")
	}
	var instance [16]byte
	if _, err := rand.Read(instance[:]); err != nil {
		return device.Failure("could not create session identifier")
	}
	instanceID := hex.EncodeToString(instance[:])
	unlock, err := t.sessions.lockSession(ctx, args.Name)
	if err != nil {
		return device.Failure(err.Error())
	}
	defer unlock()
	if err := t.admitSession(ctx, args.Name, instanceID); err != nil {
		return device.Failure(err.Error())
	}
	defer t.sessions.finishStart(instanceID)
	listener, socket, err := newSessionBootstrapInDir(filepath.Dir(t.socket), instanceID)
	if err != nil {
		return device.Failure("could not create session bootstrap socket")
	}
	defer listener.Close()
	bootstrapArgs := []string{tmuxArgument(bootstrapExecutable), sessionBootstrapArg, socket, strconv.Itoa(os.Getpid()), strconv.FormatInt(deadline.UnixNano(), 10)}
	tmpName := sessionPrefix + "tmp-" + instanceID
	tmpTarget := "=" + tmpName + ":"
	newArgs := []string{"new-session", "-d", "-P", "-F", "#{session_id}\t#{window_id}\t#{pane_pid}\t#{socket_path}", "-s", tmpName, "-c", tmuxArgument(cwd), "-x", "120", "-y", "40"}
	newArgs = append(newArgs, bootstrapArgs...)
	created, truncated, err := t.runTmux(ctx, newArgs...)
	if err != nil && ctx.Err() == nil && !errors.Is(err, context.DeadlineExceeded) && !errors.Is(err, context.Canceled) {
		return device.Failure(err.Error())
	}
	// Cancellation may race either creation or publication. The temporary
	// name is random; only reclaim the final name after verifying its identity.
	var id string
	finalName := sessionPrefix + args.Name
	published := false
	defer func() {
		if published {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, _ = t.runTmux(cleanupCtx, "kill-session", "-t", "="+tmpName)
		if id == "" {
			return
		}
		if current, err := t.findManagedSession(cleanupCtx, args.Name); err == nil && current.id == id && current.instance == instanceID {
			_, _, _ = t.runForSession(cleanupCtx, current, sessionTarget(current), "kill-session", "-t", "="+finalName)
		}
	}()
	if err != nil {
		return device.Failure(err.Error())
	}
	ids := strings.SplitN(strings.TrimSuffix(created, "\n"), "\t", 4)
	if truncated || len(ids) != 4 || !validSessionID(ids[0]) || !validTmuxID(ids[1], '@') || !filepath.IsAbs(ids[3]) || strings.ContainsRune(ids[3], 0) {
		return device.Failure("tmux returned an invalid session identifier")
	}
	if ids[3] != t.socket {
		return device.Failure("tmux server socket changed during session start")
	}
	bootstrap := func(pid, program string, env []string, args ...string) bool {
		processID, err := strconv.Atoi(pid)
		spec := sessionBootstrapSpec{Program: program, Args: append([]string{program}, args...), Env: env}
		return err == nil && processID > 0 && sendSessionBootstrap(ctx, listener, processID, spec) == nil
	}
	if !bootstrap(ids[2], sleep, snap.env, "3600") {
		return device.Failure("could not initialize the session placeholder")
	}
	id = ids[0]
	placeholder := ids[1]
	temporary := sessionInfo{Name: "tmp-" + instanceID, id: id, instance: instanceID, marker: stagedSessionMarker}
	shellArgs := []string{
		"set-option", "-t", tmpTarget, "@remote_mcp_instance", instanceID, ";",
		"set-option", "-t", tmpTarget, "@remote_mcp_managed", stagedSessionMarker, ";",
		"set-option", "-t", tmpTarget, "history-limit", "5000", ";",
		"new-window", "-P", "-F", "#{window_id} #{pane_pid}", "-t", tmpTarget, "-c", tmuxArgument(cwd),
	}
	shellArgs = append(shellArgs, bootstrapArgs...)
	createdWindow, truncated, err := t.runTmux(ctx, shellArgs...)
	windowInfo := strings.Fields(createdWindow)
	if err != nil || truncated || len(windowInfo) != 2 || !validTmuxID(windowInfo[0], '@') {
		return device.Failure("could not create the session shell window")
	}
	window := windowInfo[0]
	// tmux gives the login shell a PTY; -i also makes the intent explicit.
	if !bootstrap(windowInfo[1], snap.shell, snap.shellEnvironment(env), "-l", "-i") {
		return device.Failure("could not initialize the session shell")
	}
	limit, truncated, err := t.runForSession(ctx, temporary, tmpTarget+placeholder,
		"kill-window", "-t", tmpTarget+placeholder, ";", "display-message", "-p", "-t", tmpTarget+window, "#{history_limit}")
	if err != nil || truncated || strings.TrimSpace(limit) != "5000" {
		return device.Failure("session pane history limit was not applied")
	}
	if _, _, err := t.runForSession(ctx, temporary, tmpTarget,
		"rename-session", "-t", tmpTarget, finalName, ";",
		"set-option", "-t", id, "@remote_mcp_managed", sessionMarker); err != nil {
		return device.Failure(err.Error())
	}
	if err := ctx.Err(); err != nil {
		return device.Failure(err.Error())
	}
	published = true
	return device.Result{Value: map[string]any{"name": args.Name, "tmux_session": finalName}}
}

func (t *tmuxClient) sendSession(ctx context.Context, raw json.RawMessage) device.Result {
	var args sendArgs
	if err := decodeArgs(raw, &args); err != nil {
		return device.Failure(err.Error())
	}
	if !validSession(args.Name) {
		return device.Failure("invalid session name")
	}
	if (args.Text == nil) == (args.Key == "") {
		return device.Failure("specify exactly one of text or key")
	}
	if args.Text != nil && (len(*args.Text) > maxInput || strings.ContainsRune(*args.Text, 0)) {
		return device.Failure("text is too large or contains NUL")
	}
	if args.Key != "" && (!validSendKeys[args.Key] || args.Enter) {
		return device.Failure("invalid key or enter option")
	}
	ctx, cancel := withSessionTimeout(ctx, 0)
	defer cancel()
	return t.withPane(ctx, args.Name, func(session sessionInfo, target string) device.Result {
		key := args.Key
		if args.Enter {
			key = "Enter"
		}
		var remaining string
		if args.Text != nil {
			remaining = *args.Text
		}
		for remaining != "" || key != "" {
			var commands []string
			if remaining != "" {
				chunk := limits.TruncateUTF8(remaining, tmuxInputChunk)
				remaining = remaining[len(chunk):]
				commands = []string{"send-keys", "-t", target, "-l", "--", tmuxArgument(chunk)}
			}
			// Queue Enter with the final chunk so they share an identity check.
			if remaining == "" && key != "" {
				if len(commands) != 0 {
					commands = append(commands, ";")
				}
				commands = append(commands, "send-keys", "-t", target, key)
				key = ""
			}
			if err := t.sendInput(ctx, session, target, commands...); err != nil {
				return device.Failure(err.Error())
			}
		}
		return device.Result{Value: map[string]any{"sent": true}}
	})
}

// Linked windows let distinct sessions share a pane. Always acquire the
// session lock before resolving and locking the pane for reads or writes.
func (t *tmuxClient) withPane(ctx context.Context, name string, action func(sessionInfo, string) device.Result) device.Result {
	unlock, err := t.sessions.lockSession(ctx, name)
	if err != nil {
		return device.Failure(err.Error())
	}
	defer unlock()
	session, pane, err := t.managedSessionPane(ctx, name)
	if err != nil {
		return device.Failure(err.Error())
	}
	unlockPane, err := t.sessions.locks.Lock(ctx, "pane:"+pane.id)
	if err != nil {
		return device.Failure(err.Error())
	}
	defer unlockPane()
	return action(session, paneTarget(session, pane))
}

func (t *tmuxClient) sendInput(ctx context.Context, session sessionInfo, target string, commands ...string) error {
	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	commands = append(commands, ";", "set-option", "-t", sessionTarget(session), "@remote_mcp_last_input", stamp)
	_, _, err := t.runForSession(ctx, session, target, commands...)
	return err
}

func (t *tmuxClient) readSession(ctx context.Context, raw json.RawMessage) device.Result {
	var args readArgs
	if err := decodeArgs(raw, &args); err != nil {
		return device.Failure(err.Error())
	}
	if !validSession(args.Name) {
		return device.Failure("invalid session name")
	}
	lines := 200
	if args.Lines != nil {
		lines = *args.Lines
	}
	if lines < 1 || lines > 1000 {
		return device.Failure("lines must be between 1 and 1000")
	}
	return t.withPane(ctx, args.Name, func(session sessionInfo, target string) device.Result {
		output, truncated, err := t.runForSession(ctx, session, target, "capture-pane", "-p", "-t", target, "-S", "-"+strconv.Itoa(lines))
		if err != nil {
			return device.Failure(err.Error())
		}
		output = stripTerminalControls(output)
		rows := strings.Split(strings.TrimRight(output, "\n"), "\n")
		if len(rows) > lines {
			rows = rows[len(rows)-lines:]
		}
		return device.Result{Value: map[string]any{"name": args.Name, "output": strings.Join(rows, "\n"), "truncated": truncated}}
	})
}

func (t *tmuxClient) listSessions(ctx context.Context, raw json.RawMessage) device.Result {
	var args struct{}
	if err := decodeArgs(raw, &args); err != nil {
		return device.Failure(err.Error())
	}
	sessions, err := t.listPublished(ctx)
	if err != nil {
		return device.Failure(err.Error())
	}
	return device.Result{Value: map[string]any{"sessions": sessions}}
}

func (t *tmuxClient) killSession(ctx context.Context, raw json.RawMessage) device.Result {
	var args sessionArgs
	if err := decodeArgs(raw, &args); err != nil {
		return device.Failure(err.Error())
	}
	if !validSession(args.Name) {
		return device.Failure("invalid session name")
	}
	unlock, err := t.sessions.lockSession(ctx, args.Name)
	if err != nil {
		return device.Failure(err.Error())
	}
	defer unlock()
	session, err := t.managedSession(ctx, args.Name)
	if err != nil {
		return device.Failure(err.Error())
	}
	if _, _, err := t.runForSession(ctx, session, sessionTarget(session), "kill-session", "-t", "="+sessionPrefix+session.Name); err != nil {
		return device.Failure(err.Error())
	}
	return device.Result{Value: map[string]any{"killed": true}}
}

func (t *tmuxSessionDriver) reapIdleSessions() {
	defer close(t.done)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-ticker.C:
			t.reapIdleSessionsOnce(t.ctx, time.Now())
		}
	}
}

func (t *tmuxSessionDriver) reapIdleSessionsOnce(ctx context.Context, now time.Time) {
	snap := t.current.Load()
	if snap == nil {
		return
	}
	client := t.tmuxClient(snap)
	sessions, err := client.listManaged(ctx)
	if prev := t.previous.Load(); err != nil && prev != nil && ctx.Err() == nil {
		client.selected = *prev
		sessions, err = client.listManaged(ctx)
	}
	if err != nil {
		return
	}
	for _, session := range sessions {
		if !session.Attached && now.Sub(session.Activity) >= idleLimit {
			client.reapSession(ctx, session, now)
		}
	}
}

func (t *tmuxClient) reapSession(ctx context.Context, candidate sessionInfo, now time.Time) {
	unlock, err := t.sessions.lockSession(ctx, candidate.Name)
	if err != nil {
		return
	}
	defer unlock()
	current, err := t.findManagedSession(ctx, candidate.Name)
	if err != nil || current.id != candidate.id || current.instance != candidate.instance ||
		current.marker != candidate.marker || current.Attached || now.Sub(current.Activity) < idleLimit {
		return
	}
	if !current.published() && t.sessions.starting(current.instance) {
		return
	}
	condition := fmt.Sprintf("#{&&:#{==:#{session_attached},0},#{==:#{session_activity}/#{@remote_mcp_last_input},%d/%s}}", current.nativeActivity, current.lastInput)
	_, _, _ = t.runGuardedSession(ctx, current, sessionTarget(current), condition, "kill-session", "-t", "="+sessionPrefix+current.Name)
}

// stripTerminalControls removes escape sequences and terminal control bytes,
// including OSC/DCS strings, while preserving newlines and tabs.
func stripTerminalControls(input string) string {
	var out strings.Builder
	out.Grow(len(input))
	for i := 0; i < len(input); {
		r, size := utf8.DecodeRuneInString(input[i:])
		i += size
		if r == 0x1b {
			if i == len(input) {
				break
			}
			r, size = utf8.DecodeRuneInString(input[i:])
			i += size
			// Translate 7-bit ESC @ through ESC _ to their C1 equivalents.
			if r < 0x40 || r > 0x5f {
				for r >= 0x20 && r <= 0x2f && i < len(input) {
					r, size = utf8.DecodeRuneInString(input[i:])
					i += size
				}
				continue
			}
			r += 0x40
		}
		switch r {
		case 0x9b: // CSI
			for i < len(input) {
				nr, ns := utf8.DecodeRuneInString(input[i:])
				i += ns
				if nr >= 0x40 && nr <= 0x7e {
					break
				}
			}
		case 0x90, 0x98, 0x9d, 0x9e, 0x9f: // DCS, SOS, OSC, PM, APC
			for i < len(input) {
				nr, ns := utf8.DecodeRuneInString(input[i:])
				i += ns
				if nr == 0x07 || nr == 0x9c {
					break
				}
				if nr == 0x1b && i < len(input) && input[i] == '\\' {
					i++
					break
				}
			}
		default:
			if r == '\n' || r == '\t' || !unicode.IsControl(r) {
				out.WriteRune(r)
			}
		}
	}
	return out.String()
}
