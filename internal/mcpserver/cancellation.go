package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	segmentjson "github.com/segmentio/encoding/json"
)

type requestStateKey struct{}

type requestState struct {
	identity    oauth.Identity
	authTime    time.Duration
	httpContext context.Context
	cancelID    jsonrpc.ID
	entries     map[jsonrpc.ID]map[*callEntry]struct{}
}

type callKey struct {
	grantID string
	id      jsonrpc.ID
}

type callEntry struct {
	cancel    context.CancelFunc
	cancelled bool
	attached  bool
}

type callRegistry struct {
	mu      sync.Mutex
	entries map[callKey]map[*callEntry]struct{}
}

type bodyBudget struct {
	mu    sync.Mutex
	used  int64
	limit int64
}

func (b *bodyBudget) tryReserve(n int64) bool {
	if n <= 0 || b == nil || b.limit <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

func (b *bodyBudget) release(n int64) {
	if n <= 0 || b == nil || b.limit <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	if b.used < 0 {
		b.used = 0
	}
	b.mu.Unlock()
}

const (
	cancellationBodyBytes    = 64 << 10
	cancellationReserveBytes = 1 << 20
	bodyReadChunkBytes       = 32 << 10
	maxInitialBodyPrealloc   = 256 << 10
	initialBodyReadTimeout   = 30 * time.Second
	bodyReadIdleTimeout      = 15 * time.Second
	maxBodyReadTimeout       = 120 * time.Second
	responseWriteTimeout     = 15 * time.Second
)

var bodyReadChunkPool = sync.Pool{New: func() any { return new([bodyReadChunkBytes]byte) }}

type clearOnCloseReader struct {
	mu     sync.Mutex
	reader *bytes.Reader
}

func (r *clearOnCloseReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.reader == nil {
		return 0, io.EOF
	}
	n, err := r.reader.Read(p)
	if errors.Is(err, io.EOF) {
		r.reader = nil
	}
	return n, err
}

func (r *clearOnCloseReader) Close() error {
	r.mu.Lock()
	r.reader = nil
	r.mu.Unlock()
	return nil
}

// prepareBody buffers only up to the SDK's own body limit while enforcing a
// global in-flight byte budget, and checks call and cancellation identities
// before the SDK decodes the HTTP and JSON-RPC messages.
func (s *server) prepareBody(w http.ResponseWriter, r *http.Request, state *requestState) (func(), bool) {
	noop := func() {}
	if r.Method != http.MethodPost || r.Body == nil {
		return noop, true
	}
	if r.ContentLength > limits.MCPRequestBytes {
		s.rejectRequest(w, r, "request body too large", http.StatusRequestEntityTooLarge, "request_body_too_large")
		return noop, false
	}
	rc := http.NewResponseController(w)
	started := time.Now()
	hardDeadline := started.Add(maxBodyReadTimeout)
	_ = rc.SetReadDeadline(started.Add(initialBodyReadTimeout))
	reading := true
	clearReadDeadline := func() {
		if reading {
			_ = rc.SetReadDeadline(time.Time{})
			reading = false
		}
	}
	defer clearReadDeadline()

	var reserved int64
	control := false
	release := sync.OnceFunc(func() {
		if control {
			s.cancelBudget.release(cancellationBodyBytes)
		} else {
			s.bodyBudget.release(reserved)
		}
	})
	busy := func() (func(), bool) {
		clearReadDeadline()
		release()
		w.Header().Set("Retry-After", "1")
		s.rejectRequest(w, r, "server busy", http.StatusServiceUnavailable, "request_body_budget_exceeded")
		return noop, false
	}
	useControl := func(size int64) bool {
		if size > cancellationBodyBytes || r.ContentLength > cancellationBodyBytes || s.cancelBudget == nil || !s.cancelBudget.tryReserve(cancellationBodyBytes) {
			return false
		}
		s.bodyBudget.release(reserved)
		reserved = 0
		control = true
		return true
	}
	var buf bytes.Buffer
	if r.ContentLength > 0 {
		buf.Grow(int(min(r.ContentLength, maxInitialBodyPrealloc)))
	}
	limited := http.MaxBytesReader(w, r.Body, limits.MCPRequestBytes)
	chunk := bodyReadChunkPool.Get().(*[bodyReadChunkBytes]byte)
	chunkUsed := 0
	defer func() {
		// MaxBytesReader can consume one byte past the limit without returning it.
		clear(chunk[:min(chunkUsed+1, len(chunk))])
		bodyReadChunkPool.Put(chunk)
	}()
	for {
		n, err := limited.Read(chunk[:])
		chunkUsed = max(chunkUsed, n)
		if n > 0 {
			deadline := time.Now().Add(bodyReadIdleTimeout)
			if deadline.After(hardDeadline) {
				deadline = hardDeadline
			}
			_ = rc.SetReadDeadline(deadline)
			nextTotal := int64(buf.Len() + n)
			if control && nextTotal > cancellationBodyBytes {
				return busy()
			}
			if !control {
				if !s.bodyBudget.tryReserve(int64(n)) {
					if !useControl(nextTotal) {
						return busy()
					}
				} else {
					reserved += int64(n)
				}
			}
			buf.Write(chunk[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			clearReadDeadline()
			release()
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				s.rejectRequest(w, r, "request body too large", http.StatusRequestEntityTooLarge, "request_body_too_large")
			} else {
				s.rejectRequest(w, r, "invalid request body", http.StatusBadRequest, "request_body_unreadable")
			}
			return noop, false
		}
	}
	clearReadDeadline()
	body := buf.Bytes()
	state.cancelID = cancellationID(body)
	_ = r.Body.Close()
	if !state.cancelID.IsValid() {
		r.Body = http.NoBody
		if control {
			return busy()
		}
		if err := s.observeCalls(state, body); err != nil {
			release()
			s.rejectRequest(w, r, err.Error(), http.StatusBadRequest, "invalid_call_envelope")
			return noop, false
		}
	}
	r.Body = &clearOnCloseReader{reader: bytes.NewReader(body)}
	return release, true
}

// observeCalls reports duplicate dispatch fields before the SDK can discard
// their earlier values. Only inspect the envelope, never decode tool payloads.
func (s *server) observeCalls(state *requestState, body []byte) error {
	body = trimArgumentSpace(body)
	if len(body) == 0 || body[0] != '{' && body[0] != '[' {
		return nil
	}
	const (
		method = 1 << iota
		id
		params
		version
		name
		arguments
		meta
		protocolVersion
	)
	messageDepth := 0
	if body[0] == '[' {
		messageDepth = 1
	}
	t := segmentjson.NewTokenizer(body)
	defer t.Reset(nil)
	var field, param, seen int
	var tool, repeated bool
	var rawID []byte
	var ids []jsonrpc.ID
	for t.Next() {
		if t.Depth > maxArgumentNestedDepth && (t.Delim == '{' || t.Delim == '[') {
			return errors.New("request exceeds the JSON nesting depth limit")
		}
		switch {
		case t.Depth == messageDepth && t.Delim == '}':
			if tool && repeated {
				return errors.New("duplicate tool call field")
			}
			// The SDK can round or truncate a numeric ID that fails Int64.
			// Single string IDs are registered directly by its summary callback.
			if tool && seen&id != 0 && (messageDepth == 1 || len(rawID) == 0 || rawID[0] != '"') {
				requestID := parseRequestID(rawID)
				if !requestID.IsValid() {
					return errors.New("tool request ID must be a string or an int64 integer literal")
				}
				if messageDepth == 1 {
					ids = append(ids, requestID)
				}
			}
			if messageDepth == 0 {
				if tool && len(trimArgumentSpace(body[len(body)-t.Remaining():])) != 0 {
					return errors.New("expected a single JSON request")
				}
				return nil
			}
			field, param, seen = 0, 0, 0
			tool, repeated = false, false
			rawID = nil
		case t.Depth == 0 && t.Delim == ']':
			// The SDK has no summary callback for batches. Publish the complete
			// set atomically so cancellation never sees a temporarily unique ID.
			if len(ids) != 0 {
				if !json.Valid(body) {
					return errors.New("expected a single JSON batch")
				}
				s.calls.mu.Lock()
				for _, requestID := range ids {
					state.registerLocked(&s.calls, requestID)
				}
				s.calls.mu.Unlock()
			}
			return nil
		case t.Depth == messageDepth && t.Delim != '{' && t.Delim != ',' && !t.Value.Null():
			return nil // The SDK cannot dispatch a non-object batch entry.
		case t.IsKey:
			var bit int
			switch {
			case t.Depth == messageDepth+1:
				switch string(callEnvelopeText(t)) {
				case "method":
					bit = method
				case "id":
					bit = id
				case "params":
					bit = params
				case "jsonrpc":
					bit = version
				}
				field = bit
			case t.Depth == messageDepth+2 && field == params:
				switch string(callEnvelopeText(t)) {
				case "name":
					bit = name
				case "arguments":
					bit = arguments
				case "_meta":
					bit = meta
				}
				param = bit
			case t.Depth == messageDepth+3 && field == params && param == meta:
				if string(callEnvelopeText(t)) == mcp.MetaKeyProtocolVersion {
					bit = protocolVersion
				}
			}
			repeated = repeated || seen&bit != 0
			seen |= bit
		case t.Depth == messageDepth+1 && t.Delim == 0:
			switch field {
			case method:
				tool = tool || string(callEnvelopeText(t)) == "tools/call"
			case id:
				rawID = t.Value
			}
		}
	}
	return nil
}

func callEnvelopeText(t *segmentjson.Tokenizer) []byte {
	// Each ASCII character can occupy at most six bytes in an escaped key
	// or method. Never unquote an arbitrarily large unrelated string.
	if !t.Value.String() || len(t.Value) > 2+6*len(mcp.MetaKeyProtocolVersion) {
		return nil
	}
	return t.String()
}

func cancellationID(body []byte) jsonrpc.ID {
	const method = "notifications/cancelled"
	var none jsonrpc.ID
	if len(body) > cancellationBodyBytes {
		return none
	}
	trimmed := bytes.TrimSpace(body)
	// Escaped method names must reach the JSON decoder too.
	if len(trimmed) == 0 || trimmed[0] != '{' ||
		(!bytes.Contains(trimmed, []byte(method)) &&
			!bytes.Contains(trimmed, []byte(`\/`)) &&
			!bytes.Contains(trimmed, []byte(`\u`))) {
		return none
	}
	var notice struct {
		Version string           `json:"jsonrpc"`
		Method  string           `json:"method"`
		ID      *json.RawMessage `json:"id"`
		Result  json.RawMessage  `json:"result"`
		Error   *jsonrpc.Error   `json:"error"`
		Params  struct {
			RequestID json.RawMessage            `json:"requestId"`
			Reason    string                     `json:"reason"`
			Meta      map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	opts := strictjson.Options{AllowUnknownFields: true, RequireExactFieldNames: true}
	if err := strictjson.DecodeBytes(body, &notice, opts); err != nil ||
		notice.Version != "2.0" || notice.Method != method || notice.ID != nil {
		return none
	}
	return parseRequestID(notice.Params.RequestID)
}

func parseRequestID(raw json.RawMessage) jsonrpc.ID {
	var none jsonrpc.ID
	if len(raw) == 0 {
		return none
	}
	if raw[0] == '"' {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return none
		}
		id, _ := jsonrpc.MakeID(value)
		return id
	}
	// JSON-RPC IDs are strings or integers. Do not coerce fractional numbers.
	if len(raw) > len("-9223372036854775808") {
		return none
	}
	value := json.Number(raw)
	if _, err := value.Int64(); err != nil {
		return none
	}
	id, _ := jsonrpc.MakeID(value)
	return id
}

// The SDK observes a single request before dispatch. That
// lets cancellation catch a call which has not reached its handler yet.
func (s *server) observeRequest(ctx context.Context, summary mcp.StreamableHTTPRequestSummary) {
	state, _ := ctx.Value(requestStateKey{}).(*requestState)
	if state == nil {
		return
	}
	if summary.Method == "tools/call" && summary.RequestID.IsValid() {
		state.register(&s.calls, summary.RequestID)
	}
	method := "other"
	switch summary.Method {
	case "initialize", "server/discover", "notifications/initialized", "notifications/cancelled", "ping", "tools/list", "tools/call":
		method = summary.Method
	}
	s.log.DebugContext(ctx, "MCP request decoded", "rpc_method", method,
		"notification", summary.IsNotification, "response", summary.IsResponse)
}

type deadlineResponseWriter struct {
	http.ResponseWriter
	status    int
	bodyBytes int64
}

func (w *deadlineResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *deadlineResponseWriter) beginWrite(status int) *http.ResponseController {
	// Write and Flush implicitly commit 200. Only the first final status counts.
	if w.status == 0 && (status >= 200 || status == http.StatusSwitchingProtocols) {
		w.status = status
	}
	rc := http.NewResponseController(w.ResponseWriter)
	_ = rc.SetWriteDeadline(time.Now().Add(responseWriteTimeout))
	return rc
}

func (w *deadlineResponseWriter) Write(p []byte) (int, error) {
	rc := w.beginWrite(http.StatusOK)
	defer rc.SetWriteDeadline(time.Time{})
	n, err := w.ResponseWriter.Write(p)
	w.bodyBytes += int64(n)
	return n, err
}

func (w *deadlineResponseWriter) WriteHeader(status int) {
	rc := w.beginWrite(status)
	defer rc.SetWriteDeadline(time.Time{})
	w.ResponseWriter.WriteHeader(status)
}

func (w *deadlineResponseWriter) Flush() { _ = w.FlushError() }

func (w *deadlineResponseWriter) FlushError() error {
	rc := w.beginWrite(http.StatusOK)
	defer rc.SetWriteDeadline(time.Time{})
	return rc.Flush()
}

// In a stateless session the SDK may close before the cancellation notification
// reaches receiving middleware. Act only after its HTTP validation accepts it.
func (s *server) serveProtocol(stream http.Handler, w http.ResponseWriter, r *http.Request, state *requestState) {
	tracked, ok := w.(*deadlineResponseWriter)
	if !ok {
		tracked = &deadlineResponseWriter{ResponseWriter: w}
	}
	stream.ServeHTTP(tracked, r)
	if state.cancelID.IsValid() && tracked.status == http.StatusAccepted && s.calls.cancel(state.identity.GrantID, state.cancelID) {
		if s.metrics != nil {
			s.metrics.cancelAmbiguous.Inc()
		}
		s.log.WarnContext(r.Context(), "MCP cancellation ignored", "event", "cancel_ambiguous")
	}
}

func (s *requestState) register(reg *callRegistry, id jsonrpc.ID) *callEntry {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return s.registerLocked(reg, id)
}

func (s *requestState) registerLocked(reg *callRegistry, id jsonrpc.ID) *callEntry {
	if s.entries == nil {
		s.entries = make(map[jsonrpc.ID]map[*callEntry]struct{})
	}
	entry := &callEntry{}
	key := callKey{grantID: s.identity.GrantID, id: id}
	if reg.entries == nil {
		reg.entries = make(map[callKey]map[*callEntry]struct{})
	}
	if reg.entries[key] == nil {
		reg.entries[key] = make(map[*callEntry]struct{})
	}
	reg.entries[key][entry] = struct{}{}
	if s.entries[id] == nil {
		s.entries[id] = make(map[*callEntry]struct{})
	}
	s.entries[id][entry] = struct{}{}
	return entry
}

func (s *requestState) attach(reg *callRegistry, id jsonrpc.ID, cancel context.CancelFunc) *callEntry {
	if !id.IsValid() {
		return nil
	}
	reg.mu.Lock()
	var entry *callEntry
	for candidate := range s.entries[id] {
		if !candidate.attached {
			entry = candidate
			break
		}
	}
	if entry == nil {
		entry = s.registerLocked(reg, id)
	}
	entry.attached = true
	entry.cancel = cancel
	alreadyCancelled := entry.cancelled
	reg.mu.Unlock()
	if alreadyCancelled {
		cancel()
	}
	return entry
}

func (s *requestState) detach(reg *callRegistry, id jsonrpc.ID, entry *callEntry) {
	if entry == nil {
		return
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	s.removeLocked(reg, id, entry)
}

func (s *requestState) removeLocked(reg *callRegistry, id jsonrpc.ID, entry *callEntry) {
	key := callKey{grantID: s.identity.GrantID, id: id}
	delete(reg.entries[key], entry)
	if len(reg.entries[key]) == 0 {
		delete(reg.entries, key)
	}
	delete(s.entries[id], entry)
	if len(s.entries[id]) == 0 {
		delete(s.entries, id)
	}
}

func (s *requestState) close(reg *callRegistry) {
	reg.mu.Lock()
	defer reg.mu.Unlock()
	for id, entries := range s.entries {
		for entry := range entries {
			s.removeLocked(reg, id, entry)
		}
	}
}

func (reg *callRegistry) cancel(grantID string, id jsonrpc.ID) bool {
	if grantID == "" {
		return false
	}
	reg.mu.Lock()
	defer reg.mu.Unlock()
	entries := reg.entries[callKey{grantID: grantID, id: id}]
	// Request IDs are not globally unique: never guess when one grant has
	// multiple simultaneous calls with the same ID.
	if len(entries) != 1 {
		return len(entries) > 1
	}
	for entry := range entries {
		entry.cancelled = true
		if entry.cancel != nil {
			entry.cancel()
		}
	}
	return false
}
