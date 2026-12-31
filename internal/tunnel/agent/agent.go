package agent

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentconfig"
	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/diagnostics"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

type agentConnection struct {
	*proto.Channel
	deviceID       string
	token          string
	windows        bool
	executor       device.Executor
	log            *slog.Logger
	slots          chan struct{}
	calls          sync.WaitGroup
	lastPing       atomic.Int64
	mu             sync.Mutex
	active         map[string]context.CancelFunc
	jobs           *agentJobs
	confirmation   *agentUpdateConfirmation
	runtimePending atomic.Int32
	configPending  atomic.Int32
}

// RunOptions controls how one Agent waits before retrying a connection.
// A nil ReconnectWait uses the standard exponential backoff and jitter.
type RunOptions struct {
	ReconnectWait func(context.Context, time.Duration) error
	httpClient    *http.Client
	now           func() time.Time
}

type agentRunner struct {
	RunOptions
	wsURL, deviceID, token string
	facts                  proto.HostFacts
	executor               device.Executor
	log                    *slog.Logger
	updates                AgentUpdateHooks
	jobs                   *agentJobs
	receipts               agentReceiptQueue
}

// Run maintains an outbound agent connection until ctx is cancelled. Dial and
// connection failures are retried with exponential backoff and jitter. Sync
// calls stop with their connection. Jobs survive ordinary network failures.
func Run(ctx context.Context, wsURL, deviceID, token string, facts proto.HostFacts, executor device.Executor, log *slog.Logger, updates AgentUpdateHooks) error {
	return RunWithOptions(ctx, wsURL, deviceID, token, facts, executor, log, updates, RunOptions{})
}

// RunWithOptions behaves like Run, with a per-Agent reconnect wait override.
// ReconnectWait receives the standard jittered delay and must return an error
// to stop retrying, or nil when the next connection may be attempted.
func RunWithOptions(ctx context.Context, wsURL, deviceID, token string, facts proto.HostFacts, executor device.Executor, log *slog.Logger, updates AgentUpdateHooks, options RunOptions) error {
	u, err := url.Parse(wsURL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Hostname() == "" || u.User != nil ||
		u.EscapedPath() != proto.ConnectPath || u.RawQuery != "" || u.ForceQuery || strings.Contains(wsURL, "#") {
		return errors.New("invalid agent WebSocket URL")
	}
	if !device.ValidDeviceID(deviceID) || !proto.ValidHeaderValue(token, 4096) {
		return errors.New("invalid device ID or token")
	}
	if !facts.Valid() || device.IsWindowsHostPath(facts.Workspace) != (updates.Info.OS == "windows") || executor == nil {
		return errors.New("invalid agent host facts or executor")
	}
	if !updates.Info.Valid() || updates.Info.CanUpdate && (updates.Prepare == nil || updates.Confirm == nil) {
		return errors.New("invalid agent update hooks")
	}
	if !updates.HostEnv.Valid() || updates.UpdateStatus == nil {
		return errors.New("invalid agent host environment or status hook")
	}
	if runtime := updates.Runtime; runtime == nil || runtime.Current == nil || runtime.Apply == nil {
		return errors.New("invalid agent runtime settings hooks")
	}
	if config := updates.Config; config == nil || config.Current == nil || config.Apply == nil {
		return errors.New("invalid agent configuration hooks")
	}
	facts.AllowedRoots = slices.Clone(facts.AllowedRoots)
	facts.DisabledTools = slices.Clone(facts.DisabledTools)
	facts.AskTools = slices.Clone(facts.AskTools)
	if log == nil {
		log = slog.Default()
	}
	if options.ReconnectWait == nil {
		options.ReconnectWait = waitReconnect
	}
	if options.httpClient == nil {
		options.httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	if options.now == nil {
		options.now = time.Now
	}
	jobsCtx, stopJobs := context.WithCancel(ctx)
	a := &agentRunner{
		wsURL: wsURL, deviceID: deviceID, token: token, facts: facts, executor: executor, log: log, updates: updates,
		RunOptions: options, jobs: newAgentJobs(jobsCtx, deviceID, executor, log),
		receipts: agentReceiptQueue{wake: make(chan struct{}, 1)},
	}
	statusCtx, stopStatus := context.WithCancel(ctx)
	statusDone := make(chan struct{})
	go func() {
		defer close(statusDone)
		a.writeReceipts(statusCtx)
	}()
	defer func() {
		stopJobs()
		stopStatus()
		close(a.receipts.wake)
		a.jobs.wait()
		<-statusDone
	}()
	backoff := time.Second
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		started := a.now()
		connected, minimumDelay, err := a.connect(ctx, backoff)
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil {
			return err
		}
		if connected && a.now().Sub(started) >= 30*time.Second {
			backoff = time.Second
		}
		delay := backoff + time.Duration(rand.Int64N(int64(backoff/4)+1))
		if err := a.ReconnectWait(ctx, max(delay, minimumDelay)); err != nil {
			return err
		}
		backoff = min(2*backoff, 30*time.Second)
	}
}

func waitReconnect(ctx context.Context, delay time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(delay):
		return nil
	}
}

func (a *agentRunner) connect(ctx context.Context, backoff time.Duration) (connected bool, minimumDelay time.Duration, fatal error) {
	header := make(http.Header)
	header.Set("Authorization", "Bearer "+a.token)
	header.Set(proto.DeviceIDHeader, a.deviceID)
	dialCtx, cancel := context.WithTimeout(ctx, proto.HandshakeTimeout)
	conn, response, err := websocket.Dial(dialCtx, a.wsURL, &websocket.DialOptions{
		HTTPHeader: header, HTTPClient: a.httpClient, Subprotocols: []string{proto.RuntimeStatusSubprotocol},
	})
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			state := agentconfig.StatusDialError
			if response != nil {
				state = agentconfig.StatusHandshakeError
				if response.StatusCode == http.StatusUnauthorized {
					a.jobs.cancelAll()
					state = agentconfig.StatusAuthRejected
				}
			}
			summary := cleanAgentError(err, a.token)
			a.recordStatus(state, 0, summary)
			a.log.WarnContext(ctx, "agent connection failed", "device_id", a.deviceID,
				"error", summary, "backoff_ms", backoff.Milliseconds())
		}
		return false, 0, nil
	}
	defer conn.CloseNow()

	// Snapshot jobs after dialing. A local encoding failure cannot be fixed
	// by retrying the WebSocket handshake.
	frame, err := a.registrationFrame()
	if err != nil {
		a.recordStatus(agentconfig.StatusHandshakeError, 0, cleanAgentError(err, a.token))
		return false, 0, err
	}
	ack, err := register(ctx, conn, frame)
	if err != nil {
		if ctx.Err() == nil {
			reason := policyCloseReason(err)
			state, delay := a.handleDisconnect(reason, agentconfig.StatusHandshakeError)
			summary := cleanAgentError(err, a.token)
			if delay > 0 {
				summary = reason
			}
			a.recordStatus(state, 0, summary)
			a.log.WarnContext(ctx, "agent registration failed", "device_id", a.deviceID, "error", summary)
			return false, delay, nil
		}
		return false, 0, nil
	}
	if ack.Error != nil {
		state, delay := a.handleDisconnect(ack.Error.Code, agentconfig.StatusHandshakeError)
		code := ack.Error.Code
		if delay == 0 {
			code = "registration_rejected"
		}
		a.recordStatus(state, 0, code)
		if state == agentconfig.StatusProtoMismatch {
			a.log.ErrorContext(ctx, "incompatible tunnel protocol; upgrade the Agent manually or with the installer",
				"device_id", a.deviceID, "error_code", code, "agent_proto", proto.Version, "hub_proto", ack.Proto)
		} else {
			a.log.WarnContext(ctx, "agent registration rejected", "device_id", a.deviceID, "error_code", code)
		}
		return false, delay, nil
	}
	conn.SetReadLimit(proto.MaxAgentMessage)
	c := &agentConnection{
		Channel: proto.NewChannel(ctx, conn), deviceID: a.deviceID, executor: a.executor, log: a.log, token: a.token,
		windows: a.updates.Info.OS == "windows", slots: make(chan struct{}, proto.MaxCalls),
		active: make(map[string]context.CancelFunc), jobs: a.jobs,
		confirmation: a.recordStatus(agentconfig.StatusConnected, ack.ConnID, ""),
	}
	c.lastPing.Store(time.Now().UnixNano())
	defer func() {
		a.jobs.detach(c.Channel)
		// A cancelled executor may still be stopping or committing an effect.
		// Wait for all old synchronous executions before reconnecting.
		c.calls.Wait()
	}()
	c.StartLoops(c.watchHeartbeat)
	a.jobs.attach(c.Channel)
	a.log.InfoContext(ctx, "agent connected", "event", "audit", "audit_type", "agent.connect",
		"device_id", a.deviceID, "conn_id", ack.ConnID, "auth_type", "device_token", "outcome", "connected")

	reason, err := c.serve(ctx, a.updates)
	state, delay := a.handleDisconnect(reason, agentconfig.StatusDisconnected)
	c.Close()
	// Join connected-receipt retries before recording a later disconnect.
	c.Wait()
	summary := c.cleanError(err)
	if summary == "" || delay > 0 {
		summary = reason
	}
	a.recordStatus(state, 0, summary)
	a.log.InfoContext(ctx, "agent disconnected", "event", "audit", "audit_type", "agent.connect",
		"device_id", a.deviceID, "conn_id", ack.ConnID, "auth_type", "device_token",
		"outcome", "disconnected", "reason", reason, "error", summary)
	return true, delay, nil
}

func (a *agentRunner) registrationFrame() ([]byte, error) {
	facts := a.facts
	if a.updates.Facts != nil {
		facts = a.updates.Facts()
	}
	boot, isolatedPaths := a.updates.Runtime.Current()
	active, pending := a.jobs.snapshot()
	registration := proto.Register{
		RegisterHead: proto.RegisterHead{Proto: proto.Version, DeviceID: a.deviceID, Agent: a.updates.Info},
		HostEnv:      a.updates.HostEnv, Facts: facts, Config: a.updates.Config.Current(),
		IsolatedPaths: isolatedPaths, Runtime: boot, Jobs: proto.JobInventory{Active: active, PendingResult: pending},
	}
	return proto.Encode(proto.KindRegister, "", registration)
}

func register(ctx context.Context, conn *websocket.Conn, frame []byte) (*proto.RegisterAck, error) {
	spec, _ := proto.Spec(proto.KindRegisterAck)
	conn.SetReadLimit(int64(spec.MaxSize))
	handshakeCtx, cancel := context.WithTimeout(ctx, proto.HandshakeTimeout)
	defer cancel()
	if err := conn.Write(handshakeCtx, websocket.MessageText, frame); err != nil {
		return nil, err
	}
	messageType, raw, err := conn.Read(handshakeCtx)
	if err != nil {
		return nil, err
	}
	if messageType != websocket.MessageText {
		return nil, proto.ErrInvalidEnvelope
	}
	env, payload, err := proto.Decode(raw, proto.SideHub)
	if err != nil {
		return nil, err
	}
	if env.Type != proto.KindRegisterAck {
		return nil, proto.ErrInvalidEnvelope
	}
	return payload.(*proto.RegisterAck), nil
}

func (c *agentConnection) serve(ctx context.Context, updates AgentUpdateHooks) (string, error) {
	var update *agentUpdateSession
	if updates.Info.CanUpdate {
		update = newAgentUpdateSession(c, updates)
	}
	runtimeSession := newAgentRuntimeSession(c, updates.Runtime)
	configSession := newAgentConfigSession(c, updates.Config)
	for {
		env, _, err := c.Read()
		if err != nil {
			reason, err := proto.ClassifyReadDisconnect(c.Channel, ctx, "context_canceled", err)
			if reason == proto.CloseProtocolError {
				c.CancelWithReason(reason, err)
			}
			return reason, err
		}
		payload, err := env.DecodePayload(proto.SideHub)
		if err != nil {
			c.CancelWithReason(proto.CloseProtocolError, err)
			return proto.CloseProtocolError, err
		}
		if !c.dispatch(env, payload, update, runtimeSession, configSession) {
			c.CancelWithReason(proto.CloseProtocolError, proto.ErrInvalidPayload)
			return proto.ClassifyReadDisconnect(c.Channel, ctx, "context_canceled", proto.ErrInvalidPayload)
		}
	}
}

func (c *agentConnection) dispatch(env proto.Envelope, payload any, update *agentUpdateSession,
	runtime *agentRuntimeSession, config *agentConfigSession) bool {
	switch env.Type {
	case proto.KindPing:
		c.lastPing.Store(time.Now().UnixNano())
		pong, err := proto.Encode(proto.KindPong, "", c.heartbeatStats())
		return err == nil && c.Send(c.Ctx, pong)
	case proto.KindToolCall:
		return !update.draining() && c.startCall(env.ID, payload.(*proto.ToolCall))
	case proto.KindToolCancel:
		c.mu.Lock()
		if cancel := c.active[env.ID]; cancel != nil {
			cancel()
		}
		c.mu.Unlock()
	case proto.KindJobStart:
		return !update.draining() && c.jobs.start(env.ID, payload.(*proto.JobStart))
	case proto.KindJobCancel:
		c.jobs.cancel(env.ID)
	case proto.KindJobResultAck:
		c.jobs.ack(env.ID)
	case proto.KindRuntimeSet:
		return runtime.enqueue(env.ID, payload.(*proto.RuntimeSet), update.draining())
	case proto.KindConfigSet:
		return config.enqueue(env.ID, payload.(*proto.ConfigPublish), update.draining())
	case proto.KindUpdateOffer:
		if update != nil {
			offer := payload.(*proto.UpdateOffer)
			update.setOffer(offer.Revision, offer.Offer)
		}
	case proto.KindUpdateDrain:
		if update != nil {
			update.observeDrain(payload.(*proto.UpdateStep))
		}
	case proto.KindUpdateCommit:
		if update != nil {
			update.observeCommit(payload.(*proto.UpdateStep))
		}
	case proto.KindUpdateReject:
		if update != nil {
			update.observeReject(payload.(*proto.UpdateReject))
		}
	default:
		return false
	}
	return true
}

func (c *agentConnection) watchHeartbeat() {
	ticker := time.NewTicker(proto.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.Ctx.Done():
			return
		case now := <-ticker.C:
			if c.HeartbeatExpired(now, c.lastPing.Load()) {
				c.CloseWithReason(proto.CloseHeartbeatTimeout, nil)
				return
			}
		}
	}
}

func (c *agentConnection) startCall(id string, call *proto.ToolCall) bool {
	c.mu.Lock()
	if _, exists := c.active[id]; exists {
		c.mu.Unlock()
		return false
	}
	select {
	case c.slots <- struct{}{}:
	default:
		c.mu.Unlock()
		_, frame, err := proto.EncodeToolResult(proto.KindToolResult, id, proto.CallLimitResult(), nil)
		return err == nil && c.SendFrame(frame, nil)
	}
	ctx, cancel := context.WithCancel(c.Ctx)
	ctx = device.WithCallInfo(ctx, device.CallInfo{RequestID: call.Trace.RequestID, GrantID: call.Trace.GrantID})
	c.active[id] = cancel
	c.mu.Unlock()
	c.calls.Go(func() { c.execute(ctx, cancel, id, call) })
	return true
}

func (c *agentConnection) execute(ctx context.Context, cancel context.CancelFunc, id string, call *proto.ToolCall) {
	slotHeld := true
	defer func() {
		cancel()
		c.mu.Lock()
		delete(c.active, id)
		c.mu.Unlock()
		if slotHeld {
			<-c.slots
		}
	}()
	started := time.Now()
	req := device.ExecRequest{Name: call.Name, Args: call.Args, ApprovalFingerprint: call.ApprovalFingerprint}
	ctx, result, executed := runTool(ctx, c.executor, req, c.log, c.deviceID, proto.KindToolCall, id)
	// Stop accepting cancellation for this ID once execution has returned.
	c.mu.Lock()
	cancelled := ctx.Err() != nil
	c.active[id] = nil
	c.mu.Unlock()
	cancel()
	executionDuration := time.Since(started)
	var stats *proto.ExecStats
	if executed {
		stats = executionStats(executionDuration, result.ProcessMs, 0)
		diagnostics.LogAgentResult(ctx, result)
	}
	payload, frame, err := encodeExecution(proto.KindToolResult, id, result, stats)
	if err != nil {
		c.CancelWithReason(proto.CloseProtocolError, err)
		return
	}
	// Release before publishing the terminal frame, so the Hub cannot reuse a
	// slot before the Agent has actually finished the execution.
	<-c.slots
	slotHeld = false
	delivery := c.sendResult(frame)
	c.auditCall(ctx, call, payload.Result, executed, cancelled, delivery, executionDuration, stats)
}

func runTool(ctx context.Context, executor device.Executor, req device.ExecRequest, log *slog.Logger,
	deviceID string, kind proto.Kind, id string) (execCtx context.Context, result device.Result, executed bool) {
	if err := ctx.Err(); err != nil {
		result, _ = proto.CallCancelled(err)
		return ctx, result, false
	}
	key, name, message := "call_id", req.Name, "agent tool execution panicked"
	if kind == proto.KindJobStart {
		key, name, message = "job_id", loggedToolName(req.Name), "agent job execution panicked"
	}
	execCtx, executed = ctx, true
	defer func() {
		if value := recover(); value != nil {
			log.ErrorContext(execCtx, message, "device_id", deviceID, "tool_name", loggedToolName(name))
			diagnostics.LogAgentPanic(execCtx, value)
			result = device.StatusFailure(device.StatusPanic, "tool execution failed")
		}
	}()
	execCtx = diagnostics.WithAgentExecution(ctx, log, slog.String(key, id), deviceID, name, req.Args)
	return execCtx, executor.Execute(execCtx, req), true
}

func encodeExecution(kind proto.Kind, id string, result device.Result, stats *proto.ExecStats) (proto.ToolResult, []byte, error) {
	payload, frame, err := proto.EncodeToolResult(kind, id, result, stats)
	if err != nil {
		return proto.EncodeToolResult(kind, id, device.Failure("tool result could not be encoded"), stats)
	}
	return payload, frame, nil
}

func executionStats(elapsed time.Duration, processMs *int64, dropped int64) *proto.ExecStats {
	// An invalid optional measurement must not make the terminal result unsendable.
	ms := elapsed.Milliseconds()
	if processMs != nil && (*processMs < 0 || *processMs > ms) {
		processMs = nil
	}
	return &proto.ExecStats{ExecMs: ms, ProcessMs: processMs, DroppedProgress: dropped}
}

func (c *agentConnection) sendResult(frame []byte) string {
	written := make(chan error, 1)
	if !c.SendFrame(frame, written) {
		return "not_queued"
	}
	var writeErr error
	select {
	case writeErr = <-written:
	case <-c.Ctx.Done():
		select {
		case writeErr = <-written:
		default:
			return "unknown"
		}
	}
	if writeErr != nil {
		return "failed"
	}
	return "written"
}

func (c *agentConnection) auditCall(ctx context.Context, call *proto.ToolCall, result device.Result,
	executed, cancelled bool, delivery string, executionDuration time.Duration, stats *proto.ExecStats) {
	outcome := resultOutcome(result)
	if !executed {
		outcome = "cancelled"
	}
	attrs := []any{
		"event", "audit", "audit_type", "mcp.tool_call",
		"request_id", call.Trace.RequestID, "grant_id", call.Trace.GrantID,
		"device_id", c.deviceID, "tool_name", loggedToolName(call.Name),
		"outcome", outcome, "cancelled", cancelled,
		"delivery_status", delivery, "duration_ms", executionDuration.Milliseconds(),
	}
	if result.IsError {
		if summary := cleanAgentText(resultErrorText(result.Value), c.token); summary != "" {
			attrs = append(attrs, "error", summary)
		}
	}
	c.log.InfoContext(ctx, "agent tool execution", appendResultAttrs(attrs, result, stats)...)
}

func appendResultAttrs(attrs []any, result device.Result, stats *proto.ExecStats) []any {
	if stats != nil && stats.ProcessMs != nil {
		attrs = append(attrs, "process_ms", *stats.ProcessMs)
	}
	if meta := result.Meta; meta != nil {
		if result.IsError && meta.Status != "" {
			attrs = append(attrs, "error_code", meta.Status)
		}
		if meta.ExitCode != nil {
			attrs = append(attrs, "exit_code", *meta.ExitCode)
		}
	}
	return attrs
}

func resultOutcome(result device.Result) string {
	switch {
	case result.Meta != nil && result.Meta.Status == device.StatusResultTooLarge:
		return device.StatusResultTooLarge
	case result.IsError:
		return "error"
	case result.Meta != nil && result.Meta.ExitCode != nil && *result.Meta.ExitCode != 0:
		return device.StatusNonzeroExit
	default:
		return device.StatusOK
	}
}

func loggedToolName(name string) string {
	if device.ValidDeviceOperation(name) {
		return name
	}
	return "unknown"
}

func resultErrorText(value any) string {
	switch v := value.(type) {
	case map[string]string:
		return v["error"]
	case map[string]any:
		text, _ := v["error"].(string)
		return text
	case string:
		return v
	}
	return ""
}

func (c *agentConnection) cleanError(err error) string {
	return cleanAgentError(err, c.token)
}

func cleanAgentError(err error, token string) string {
	if err == nil {
		return ""
	}
	var file *os.PathError
	var rename *os.LinkError
	var origin *url.Error
	var closeErr websocket.CloseError
	switch {
	case errors.As(err, &file):
		return cleanAgentText(file.Op+": "+file.Err.Error(), token)
	case errors.As(err, &rename):
		return cleanAgentText(rename.Op+": "+rename.Err.Error(), token)
	case errors.As(err, &origin):
		return cleanAgentText(origin.Op+": "+origin.Err.Error(), token)
	case errors.As(err, &closeErr):
		// Even a bounded peer close reason is free text.
		return websocket.CloseError{Code: closeErr.Code}.Error()
	default:
		return cleanAgentText(err.Error(), token)
	}
}

func cleanAgentText(text, token string) string {
	text = config.BuiltinRedactor().Scrub(text)
	if token != "" {
		text = strings.ReplaceAll(text, token, "[REDACTED]")
	}
	// Untyped summaries can include absolute paths and URLs.
	if strings.ContainsAny(text, "/\\") {
		return "details redacted"
	}
	return limits.TruncateValidUTF8(text, 256)
}
