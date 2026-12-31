package hub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

// Server authenticates and registers Agent connections, then dispatches
// validated frames to the owning collaborator.
type Server struct {
	*planeServices
	ctx           context.Context
	onDeviceEvent func(owner, id, kind string)
	metrics       MetricsHooks
}

func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.handleConnect) }

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != proto.ConnectPath || r.URL.EscapedPath() != proto.ConnectPath || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id, token, valid := readCredentials(r)
	if !valid {
		s.auditHandshake(r.Context(), "", "", "auth_rejected", "headers", nil)
		unauthorized(w)
		return
	}
	fence, ok := s.registry.beginHandler()
	if !ok {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	defer s.registry.handlers.Done()
	auth, cancelAuth := context.WithTimeout(r.Context(), authTimeout)
	stopAuth := context.AfterFunc(s.ctx, cancelAuth)
	tokenHash := hashToken(token)
	row, authErr := s.authenticateDevice(auth, id, "", tokenHash)
	stopAuth()
	cancelAuth()
	if authErr != nil {
		if !errors.Is(authErr, errDeviceRevoked) {
			s.auditHandshake(r.Context(), "", "", "rejected", "auth_unavailable", authErr)
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		s.auditHandshake(r.Context(), "", "", "auth_rejected", "credential", authErr)
		unauthorized(w)
		return
	}

	pendingCtx, cancelPending := context.WithCancel(r.Context())
	pending := &pendingConnection{id: id, owner: row.OwnerUserID, ctx: pendingCtx, cancel: cancelPending}
	defer cancelPending()
	if !s.registry.registerPending(pending, fence) {
		if s.registry.isClosed() {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		s.auditHandshake(r.Context(), id, row.OwnerUserID, "auth_rejected", "revoked", nil)
		unauthorized(w)
		return
	}
	defer s.registry.releasePending(pending)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{proto.RuntimeStatusSubprotocol}})
	if err != nil {
		s.auditHandshake(r.Context(), id, row.OwnerUserID, "rejected", "upgrade", err)
		return
	}
	defer conn.CloseNow()
	channel := proto.NewChannel(pendingCtx, conn)
	defer channel.Close()
	handshake, cancelHandshake := context.WithTimeout(pendingCtx, proto.HandshakeTimeout)
	defer cancelHandshake()
	spec, _ := proto.Spec(proto.KindRegister)
	conn.SetReadLimit(int64(spec.MaxSize))
	frameType, frame, err := conn.Read(handshake)
	if err != nil || frameType != websocket.MessageText {
		s.auditHandshake(handshake, id, row.OwnerUserID, "rejected", "registration_read_failed", err)
		return
	}
	head, err := proto.DecodeRegisterHead(frame)
	if err != nil || head.DeviceID != id {
		s.auditHandshake(handshake, id, row.OwnerUserID, "rejected", "invalid_registration", err)
		channel.CloseWithReason(proto.CloseProtocolError, err)
		return
	}
	if head.Proto != proto.Version {
		s.respondMismatch(handshake, channel, pending, tokenHash)
		return
	}
	_, decoded, err := proto.Decode(frame, proto.SideAgent)
	if err != nil {
		s.auditHandshake(handshake, id, row.OwnerUserID, "rejected", "invalid_registration", err)
		channel.CloseWithReason(proto.CloseProtocolError, err)
		return
	}
	registration := decoded.(*proto.Register)
	conn.SetReadLimit(proto.MaxHubMessage)
	c := &Session{Channel: channel, Device: DeviceRef{
		ID: id, Owner: row.OwnerUserID, TokenHash: tokenHash, Agent: head.Agent, HostEnv: registration.HostEnv,
	}}
	now := time.Now()
	c.lastPong.Store(now.UnixNano())
	c.lastTouch.Store(now.UnixNano())
	events := make(chan connectionEvent, proto.MaxCalls*4)
	var eventBytes atomic.Int64
	replaced, err := s.initialize(handshake, pending, c, *registration, events, &eventBytes)
	cancelHandshake()
	if err != nil {
		s.rejectRegistration(pendingCtx, c.Channel, pending, err)
		c.Wait()
		return
	}
	s.config.notify(c.Ctx, c.Device.Owner, id)
	if s.metrics.OnConnect != nil {
		s.metrics.OnConnect("connected")
	}
	s.log.InfoContext(c.Ctx, "agent connected", "event", "audit", "audit_type", "agent.connect",
		"auth_type", "device_token", "owner_user_id", c.Device.Owner, "device_id", id,
		"conn_id", c.Epoch, "outcome", "connected", "replaced_by_different_instance", replaced)
	reason, err := s.readSession(c, events, &eventBytes)
	s.disconnect(c, reason, err)
}

func readCredentials(r *http.Request) (id, token string, ok bool) {
	ids, credentials := r.Header.Values(proto.DeviceIDHeader), r.Header.Values("Authorization")
	if len(ids) != 1 || len(credentials) != 1 || !device.ValidDeviceID(ids[0]) {
		return "", "", false
	}
	scheme, token, found := strings.Cut(credentials[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !proto.ValidHeaderValue(token, 4096) {
		return "", "", false
	}
	return ids[0], token, true
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func hashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func deviceMatches(row store.Device, tokenHash string) bool {
	return row.OwnerUserID != "" && row.Enabled && sameTokenHash(row.TokenHash, tokenHash)
}

// Agents stop active jobs on revocation. Only a definitive credential check
// can produce this signal, never an unrelated registration or database error.
var errDeviceRevoked = errors.New("device credential rejected")

func (s *Server) authenticateDevice(ctx context.Context, id, owner, tokenHash string) (store.Device, error) {
	row, err := s.db.DeviceWithActiveOwner(ctx, id)
	if errors.Is(err, store.ErrInvalid) || errors.Is(err, store.ErrNotFound) ||
		err == nil && (!deviceMatches(row, tokenHash) || owner != "" && row.OwnerUserID != owner) {
		return store.Device{}, errDeviceRevoked
	}
	return row, err
}

func (s *Server) currentDevice(ctx context.Context, pending *pendingConnection, tokenHash string) (store.Device, error) {
	if !s.registry.pendingActive(pending) {
		return store.Device{}, context.Canceled
	}
	return s.authenticateDevice(ctx, pending.id, pending.owner, tokenHash)
}

func (s *Server) rejectRegistration(ctx context.Context, c *proto.Channel, pending *pendingConnection, err error) {
	outcome, reason := "rejected", proto.CloseRegistrationUnavailable
	if errors.Is(err, errDeviceRevoked) {
		outcome, reason = "auth_rejected", proto.CloseDeviceRevoked
	}
	s.auditHandshake(ctx, pending.id, pending.owner, outcome, reason, err)
	c.CloseWithReason(reason, nil)
}

func (s *Server) respondMismatch(ctx context.Context, c *proto.Channel, pending *pendingConnection, tokenHash string) {
	unlock, err := s.gates.Lock(ctx, pending.id)
	if err == nil {
		_, err = s.currentDevice(ctx, pending, tokenHash)
		unlock()
	}
	if err != nil || !s.registry.pendingActive(pending) {
		s.rejectRegistration(ctx, c, pending, err)
		return
	}
	ack := proto.RegisterAck{Proto: proto.Version, Error: &proto.WireError{Code: proto.CloseProtoMismatch}}
	frame, err := proto.Encode(proto.KindRegisterAck, "", ack)
	if err == nil {
		err = writeRegisterAck(ctx, c, frame)
	}
	s.auditHandshake(ctx, pending.id, pending.owner, proto.CloseProtoMismatch, "registration", err)
	if s.metrics.OnDisconnect != nil {
		s.metrics.OnDisconnect(proto.CloseProtoMismatch)
	}
	c.CloseWithReason(proto.CloseProtoMismatch, err)
}

func writeRegisterAck(ctx context.Context, c *proto.Channel, frame []byte) error {
	ctx, cancel := context.WithTimeout(ctx, proto.WriteTimeout)
	defer cancel()
	return c.Conn.Write(ctx, websocket.MessageText, frame)
}

func (s *Server) initialize(ctx context.Context, pending *pendingConnection, c *Session, registration proto.Register,
	events <-chan connectionEvent, eventBytes *atomic.Int64) (replaced bool, err error) {
	unlock, err := s.gates.Lock(ctx, pending.id)
	if err != nil {
		return false, err
	}
	defer unlock()
	row, err := s.currentDevice(ctx, pending, c.Device.TokenHash)
	if err != nil {
		return false, err
	}
	c.info.Store(&device.Info{
		ID: c.Device.ID, OwnerUserID: c.Device.Owner, Online: true, Description: row.Description, MCPHidden: row.MCPHidden,
		Platform: registration.Agent.OS, Arch: registration.Agent.Arch, Variant: deviceVariant(registration.Agent.Variant),
		Deny:                deniedTools(registration.Agent.OS, registration.Facts.DisabledTools),
		Ask:                 slices.Clone(registration.Facts.AskTools),
		CapabilityManifests: device.CloneCapabilityManifests(registration.Facts.Capabilities),
		Workspace:           registration.Facts.Workspace, Shell: registration.Facts.Shell, AllowedRoots: slices.Clone(registration.Facts.AllowedRoots),
	})
	c.config.init(&registration.Config)
	c.runtime.init(registration.Runtime, registration.IsolatedPaths)

	if !s.registry.reserveEpoch(pending, c) {
		return false, store.ErrInvalid
	}
	ack := proto.RegisterAck{Proto: proto.Version, ConnID: c.Epoch}
	frame, err := proto.Encode(proto.KindRegisterAck, "", ack)
	if err != nil {
		return false, err
	}
	if err := s.db.RecordReport(ctx, c.Device.Owner, c.Device.TokenHash, registration); err != nil {
		return false, err
	}

	// Inventory reconciliation can change the state of jobs in the old
	// generation, so the old route must be retired before reconciliation.
	old, ok := s.registry.beginTakeover(pending)
	if !ok {
		return false, store.ErrInvalid
	}
	if old != nil {
		reason := proto.CloseReplaced
		if old.replacedByDifferentInstance(c) {
			reason = proto.CloseInstanceReplaced
		}
		old.CancelWithReason(reason, nil)
		s.reconciler.Forget(old.Device.ID, old.Epoch)
		s.jobDisconnected(ctx, old)
	}
	defer func() {
		if err != nil {
			s.jobDisconnected(ctx, c)
			if old != nil {
				s.notifyDevice(old.Device.Owner, old.Device.ID, "offline")
			}
		}
	}()
	if err := s.jobs.onConnectedLocked(ctx, c, registration.Jobs); err != nil {
		return false, err
	}
	if err = writeRegisterAck(ctx, c.Channel, frame); err != nil {
		return false, err
	}
	replaced, ok = s.registry.publish(pending, c, old)
	if !ok {
		return false, store.ErrInvalid
	}
	c.StartLoops(func() { s.heartbeat(c) })
	c.Go(func() { s.processEvents(c, events, eventBytes) })
	s.config.auditRegistration(ctx, c)
	s.reconciler.Enqueue(c.Device.ID)
	s.notifyDevice(c.Device.Owner, c.Device.ID, "online")
	return replaced, nil
}

type connectionEvent struct {
	env     proto.Envelope
	payload any
	size    int64
}

func (s *Server) readSession(c *Session, events chan<- connectionEvent, eventBytes *atomic.Int64) (string, error) {
	for {
		env, size, err := c.Read()
		if err != nil {
			return proto.ClassifyReadDisconnect(c.Channel, s.ctx, proto.CloseManagerClosed, err)
		}
		payload, err := env.DecodePayload(proto.SideAgent)
		if err != nil {
			return proto.CloseProtocolError, err
		}
		spec, _ := proto.Spec(env.Type)
		switch spec.Lane {
		case proto.LaneInline:
			s.handleInline(c, env, payload)
		case proto.LaneGate:
			// The typed payload owns its data. Drop the raw bytes before
			// crossing to the bounded event queue.
			env.Payload = nil
			event := connectionEvent{env: env, payload: payload, size: int64(size)}
			if eventBytes.Add(event.size) <= limits.JobPendingResultBytes {
				select {
				case events <- event:
					continue
				default:
				}
			}
			eventBytes.Add(-event.size)
			return proto.CloseEventQueueFull, nil
		default:
			return proto.CloseProtocolError, proto.ErrInvalidEnvelope
		}
	}
}

// A retiring route owns its close reason. Ignore stale heartbeats and job
// progress while its writer finishes sending cancellation frames.
func (s *Server) handleInline(c *Session, env proto.Envelope, payload any) {
	switch env.Type {
	case proto.KindPong:
		if s.registry.session(c.Device.ID) != c {
			return
		}
		now := time.Now()
		c.lastPong.Store(now.UnixNano())
		stats, _ := payload.(*proto.HeartbeatStats)
		if rtt, matched := c.recordHeartbeat(now, stats); matched && s.metrics.OnHeartbeatRTT != nil {
			s.metrics.OnHeartbeatRTT(rtt)
		}
		if now.Sub(time.Unix(0, c.lastTouch.Load())) >= time.Minute && c.touching.CompareAndSwap(false, true) {
			c.Go(func() { s.touch(c, now) })
		}
	case proto.KindToolResult:
		c.calls.complete(env.ID, *payload.(*proto.ToolResult))
	case proto.KindJobProgress:
		s.jobs.onProgress(c, env.ID, *payload.(*proto.JobProgress))
	}
}

func (s *Server) touch(c *Session, now time.Time) {
	defer c.touching.Store(false)
	ctx, cancel := context.WithTimeout(c.Ctx, 2*time.Second)
	defer cancel()
	if err := s.db.TouchDeviceOwned(ctx, c.Device.ID, c.Device.TokenHash, c.Device.Owner); err != nil {
		if errors.Is(err, store.ErrInvalid) {
			c.route.Close()
			c.CancelWithReason(proto.CloseDeviceRevoked, nil)
		} else if c.Ctx.Err() == nil {
			s.log.WarnContext(ctx, "device heartbeat update failed", "device_id", c.Device.ID,
				"conn_id", c.Epoch, "error", SafeErrorSummary(err))
		}
		return
	}
	c.lastTouch.Store(now.UnixNano())
}

func (s *Server) processEvents(c *Session, events <-chan connectionEvent, eventBytes *atomic.Int64) {
	for {
		select {
		case <-c.Ctx.Done():
			return
		case event := <-events:
			ok := s.handleEvent(c, event.env, event.payload)
			eventBytes.Add(-event.size)
			if !ok {
				c.CancelWithReason(proto.CloseProtocolError, nil)
				return
			}
		}
	}
}

func (s *Server) handleEvent(c *Session, env proto.Envelope, payload any) bool {
	id := c.Device.ID
	unlock, err := s.gates.Lock(c.Ctx, id)
	if err != nil {
		return false
	}
	if s.registry.session(id) != c {
		unlock()
		return false
	}
	var ok, changed bool
	switch env.Type {
	case proto.KindConfigAck:
		ok = s.config.onAckLocked(c, env.ID, *payload.(*proto.ConfigAck))
	case proto.KindRuntimeAck:
		ok, changed = s.runtime.onAckLocked(c, env.ID, *payload.(*proto.RuntimeAck))
	case proto.KindLogFallback:
		ok, changed = s.runtime.onLogFallbackLocked(c)
	case proto.KindJobResult:
		ok = s.jobs.onResultLocked(c, env.ID, *payload.(*proto.ToolResult))
	case proto.KindUpdatePrepared:
		ok, changed = s.updates.onPreparedLocked(c, *payload.(*proto.UpdateStep))
	case proto.KindUpdateReady:
		ok, changed = s.updates.onReadyLocked(c, *payload.(*proto.UpdateStep))
	case proto.KindUpdateAborted:
		ok, changed = s.updates.onAbortedLocked(c, *payload.(*proto.UpdateAborted))
	}
	unlock()
	if ok && env.Type == proto.KindConfigAck {
		s.config.notify(c.Ctx, c.Device.Owner, id)
	} else if ok && changed {
		s.updates.notify(c.Device.Owner, id)
	}
	return ok
}

func (s *Server) heartbeat(c *Session) {
	ping, err := proto.Encode(proto.KindPing, "", nil)
	if err != nil {
		c.CancelWithReason(proto.CloseProtocolError, err)
		return
	}
	ticker := time.NewTicker(proto.HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.Ctx.Done():
			return
		case now := <-ticker.C:
			switch {
			case c.config.exchange.Expired(now) || c.runtime.exchange.Expired(now):
				c.CancelWithReason(proto.CloseAgentSyncTimeout, nil)
				return
			case c.update.expired(now):
				c.CancelWithReason(proto.CloseUpdateTimeout, nil)
				return
			case c.HeartbeatExpired(now, c.lastPong.Load()):
				c.CancelWithReason(proto.CloseHeartbeatTimeout, nil)
				return
			case !c.queueHeartbeat(ping):
				c.CancelWithReason(proto.CloseQueueFull, nil)
				return
			}
		}
	}
}

func (s *Server) jobDisconnected(ctx context.Context, c *Session) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), proto.WriteTimeout)
	defer cancel()
	s.jobs.onDisconnectedLocked(ctx, c)
}

func (s *Server) disconnect(c *Session, reason string, cause error) {
	c.route.Close()
	c.CancelWithReason(reason, cause)
	ctx := context.WithoutCancel(c.Ctx)
	id := c.Device.ID
	s.reconciler.Forget(id, c.Epoch)
	unlock, err := s.gates.Lock(ctx, id)
	current := err == nil && s.registry.detach(c)
	if current {
		s.jobDisconnected(ctx, c)
		s.notifyDevice(c.Device.Owner, id, "offline")
	}
	if err == nil {
		unlock()
	}
	c.Close()
	c.Wait()
	if current {
		touch, cancel := context.WithTimeout(ctx, 2*time.Second)
		_ = s.db.TouchDeviceOwned(touch, id, c.Device.TokenHash, c.Device.Owner)
		cancel()
	}
	if s.metrics.OnDisconnect != nil {
		s.metrics.OnDisconnect(disconnectLabel(reason))
	}
	s.log.InfoContext(ctx, "agent disconnected", "event", "audit", "audit_type", "agent.connect",
		"auth_type", "device_token", "owner_user_id", c.Device.Owner, "device_id", id,
		"conn_id", c.Epoch, "outcome", "disconnected", "reason", disconnectLabel(reason), "error", SafeErrorSummary(cause))
}

func disconnectLabel(reason string) string {
	switch reason {
	case proto.CloseInstanceReplaced:
		return proto.CloseReplaced
	case proto.CloseReplaced, proto.CloseDeviceRevoked, proto.CloseUserDisabled, proto.CloseProtoMismatch,
		proto.CloseHeartbeatTimeout, proto.CloseProtocolError, proto.CloseQueueFull, proto.CloseEventQueueFull,
		proto.CloseAgentSyncTimeout, proto.CloseUpdateTimeout, proto.CloseManagerClosed:
		return reason
	default:
		return "closed"
	}
}

func (s *Server) auditHandshake(ctx context.Context, id, owner, outcome, stage string, cause error) {
	if s.metrics.OnConnect != nil {
		s.metrics.OnConnect(outcome)
	}
	var code string
	switch outcome {
	case "auth_rejected":
		outcome = "unauthorized"
	case proto.CloseProtoMismatch:
		outcome, code = "rejected", proto.CloseProtoMismatch
	}
	attrs := []any{"event", "audit", "audit_type", "agent.connect", "auth_type", "device_token",
		"outcome", outcome, "stage", stage}
	if owner != "" {
		attrs = append(attrs, "owner_user_id", owner)
	}
	if id != "" {
		attrs = append(attrs, "device_id", id)
	}
	if code != "" {
		attrs = append(attrs, "error_code", code)
	}
	if cause != nil {
		attrs = append(attrs, "error", SafeErrorSummary(cause))
	}
	s.log.WarnContext(ctx, "agent registration rejected", attrs...)
}

func (s *Server) notifyDevice(owner, id, kind string) {
	if s.onDeviceEvent != nil {
		s.onDeviceEvent(owner, id, kind)
	}
}
