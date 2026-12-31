package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPreparePreservesLargeEscapedToolArguments(t *testing.T) {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "write_file", "arguments": map[string]any{
			"path": "large.txt", "content": strings.Repeat("<", 1<<20), "if_absent": true,
		}},
	})
	testutil.NoError(t, err)
	if len(body) <= 4<<20 {
		t.Fatal("fixture must exceed the SDK's previous default request limit")
	}
	r := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	w := httptest.NewRecorder()
	state := &requestState{}
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPInFlightBodyBytes}}
	release, ok := s.prepareBody(w, r, state)
	if !ok {
		t.Fatalf("large request rejected with HTTP %d", w.Code)
	}
	defer release()
	forwarded, err := io.ReadAll(r.Body)
	testutil.Requiref(t, err == nil && bytes.Equal(forwarded, body), "request body changed during preparation: %v", err)
}

func BenchmarkPrepareBodySmall(b *testing.B) {
	benchmarkPrepareBody(b, []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
}

func BenchmarkPrepareBodyLarge(b *testing.B) {
	benchmarkPrepareBody(b, bytes.Repeat([]byte("x"), 1<<20))
}

func BenchmarkPrepareToolCall(b *testing.B) {
	for _, tc := range []struct{ name, content string }{
		{"small", "ok"},
		{"large", strings.Repeat("a", 1<<20)},
		{"escaped", strings.Repeat(`\u003c`, 1<<17)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			benchmarkPrepareBody(b, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"a","if_absent":true,"content":"`+tc.content+`"}}}`))
		})
	}
}

func benchmarkPrepareBody(b *testing.B, body []byte) {
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPInFlightBodyBytes}}
	w := httptest.NewRecorder()
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for b.Loop() {
		r := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		release, ok := s.prepareBody(w, r, &requestState{})
		if !ok {
			b.Fatal("request rejected")
		}
		_, _ = io.Copy(io.Discard, r.Body)
		release()
	}
}

func TestHTTPToolCallEnvelope(t *testing.T) {
	router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	identity := oauth.Identity{UserID: "test-user", UserEpoch: 1, ClientID: "test", GrantID: "grant", DeviceScope: device.SelectedDevicesScope("pc")}
	tools := []device.Tool{{Name: "read_file", InputSchema: device.ObjectSchema(map[string]any{
		"start_line": map[string]any{"type": "integer"},
	}, "start_line")}}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{identity}, storetest.Open(t), router, router, tools, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	srv := httptest.NewServer(handler)
	defer srv.Close()
	post := func(body string, status int, want string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
		testutil.NoError(t, err)
		req.Header.Set("Authorization", "Bearer test")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		version := "2025-11-25"
		if strings.HasPrefix(body, "[") {
			version = "2025-03-26"
		}
		req.Header.Set("MCP-Protocol-Version", version)
		resp, err := srv.Client().Do(req)
		testutil.NoError(t, err)
		defer resp.Body.Close()
		got, err := io.ReadAll(resp.Body)
		testutil.NoError(t, err)
		if resp.StatusCode != status || !bytes.Contains(got, []byte(want)) {
			t.Errorf("%s returned HTTP %d %s, want %d containing %q", body, resp.StatusCode, got, status, want)
		}
	}

	const (
		prefix = `{"jsonrpc":"2.0","id":1,"method":"tools/call",`
		args   = `"arguments":{"start_line":2.0}`
		params = `"params":{"name":"read_file",` + args + `}`
		call   = prefix + params + `}`
		twice  = prefix + `"params":{"name":"read_file","arguments":{"start_line":1.5},` + args + `}}`
	)
	for _, body := range []string{
		twice,
		prefix + `"params":{"name":"read_file","arg\u0075ments":{"device":"other"},` + args + `}}`,
		prefix + `"params":{"n\u0061me":"ping","name":"read_file",` + args + `}}`,
		prefix + `"par\u0061ms":null,` + params + `}`,
		prefix + `"i\u0064":2,` + params + `}`,
		prefix + `"meth\u006fd":"ping",` + params + `}`,
		`{"jsonrpc":"1.0",` + call[1:],
		prefix + `"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"_meta":{},"name":"read_file",` + args + `}}`,
		prefix + `"params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol\/protocolVersion":""},"name":"read_file",` + args + `}}`,
		`{"jsonrpc":"2.0","method":123,"id":1,` + params + `,"method":"tools\/call"}`,
		`{"jsonrpc":"2.0","params":{"name":"ping","name":"read_file",` + args + `},"id":1,"method":"tools\u002fcall"}`,
		`[` + call + `,` + strings.Replace(twice, `"id":1`, `"id":2`, 1) + `]`,
		twice + ` {}`,
	} {
		post(body, http.StatusBadRequest, "duplicate")
	}
	for _, body := range []string{call + " {}", call + "garbage", "[" + call + "] {}", "[" + call + "]garbage"} {
		post(body, http.StatusBadRequest, "single JSON")
	}
	for _, id := range []string{"7.9", "9007199254740993.0", "9223372036854775808", "-9223372036854775809"} {
		body := strings.Replace(call, `"id":1`, `"id":`+id, 1)
		post(body, http.StatusBadRequest, "request ID")
		post("["+body+"]", http.StatusBadRequest, "request ID")
	}
	// A scalar at the maximum JSON depth must not stop the envelope scan.
	deep := strings.Repeat("[", maxArgumentNestedDepth) + "0" + strings.Repeat("]", maxArgumentNestedDepth)
	post(prefix+`"extra":`+deep+`,"id":2,`+params+`}`, http.StatusBadRequest, "duplicate")
	post(prefix+`"extra":[`+deep+`],`+params+`}`, http.StatusBadRequest, "depth")
	router.mu.Lock()
	if router.getCalls+router.listCalls != 0 || router.target != "" {
		t.Errorf("ambiguous call reached routing: lookups=%d target=%q", router.getCalls+router.listCalls, router.target)
	}
	router.mu.Unlock()

	// Only exact keys in the call envelope affect dispatch. Leave notifications,
	// unrelated RPC methods and malformed input to the SDK.
	post(strings.Replace(call, `"id":1`, `"id":9007199254740993`, 1)+" \n", http.StatusOK, `"id":9007199254740993`)
	post(strings.Replace(call, `"id":1`, `"id":"9007199254740993.0"`, 1), http.StatusOK, `"id":"9007199254740993.0"`)
	post(prefix+`"Method":"ping","ID":2,"params":{"name":"read_file","Name":"ping","_meta":{"arguments":{},"name":"ping"},`+args+`}}`, http.StatusOK, `"content":"ok"`)
	post(`{"jsonrpc":"2.0","method":"notifications/initialized","params":{"name":1,"name":2}}`, http.StatusAccepted, "")
	post(`{"jsonrpc":"2.0","method":"ping","id":1,"params":{"arguments":{},"arguments":{}}}`, http.StatusOK, `"result"`)
	post(prefix, http.StatusBadRequest, "malformed payload")
}

func TestRejectedBatchReleasesBodyAndRegistersNoCalls(t *testing.T) {
	const batch = `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping"}},{"jsonrpc":"2.0","id":2,"method":"ping","method":"tools/call","params":{"name":"ping"}}]`
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: int64(len(batch))}, cancelBudget: &bodyBudget{limit: cancellationBodyBytes}}
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(batch))
	r.ContentLength = -1
	w := httptest.NewRecorder()
	if _, ok := s.prepareBody(w, r, &requestState{}); ok || w.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous batch returned ok=%v HTTP %d", ok, w.Code)
	}
	if s.bodyBudget.used != 0 || s.cancelBudget.used != 0 || len(s.calls.entries) != 0 {
		t.Fatalf("rejected batch retained body=%d control=%d registrations=%d", s.bodyBudget.used, s.cancelBudget.used, len(s.calls.entries))
	}
}

func TestBatchBudgetAndCancellationLifecycle(t *testing.T) {
	db := storetest.Open(t)
	batch := `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hold","arguments":{"text":"one"}}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hold","arguments":{"text":"two"}}}]`
	s := &server{
		db: db, router: &testRouter{}, log: slog.New(slog.DiscardHandler),
		bodyBudget: &bodyBudget{limit: int64(len(batch))}, cancelBudget: &bodyBudget{limit: cancellationBodyBytes},
	}
	started := make(chan string, 2)
	cancelled := make(chan string, 2)
	finish := make(chan struct{})
	var finishOnce sync.Once
	defer finishOnce.Do(func() { close(finish) })
	p := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	p.AddReceivingMiddleware(s.toolMiddleware)
	tool := device.Tool{Name: "hold", InputSchema: device.ObjectSchema(map[string]any{"text": map[string]any{"type": "string"}}, "text")}
	testutil.NoError(t, s.addTool(p, tool, false, func(ctx context.Context, _ device.ResolvedTarget, args validatedArguments) device.Result {
		text := args.values["text"].(string)
		started <- text
		select {
		case <-ctx.Done():
			cancelled <- text
			return device.StatusFailure("cancelled", "tool call was cancelled")
		case <-finish:
			return device.Result{Value: map[string]any{"status": "ok"}}
		}
	}))
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return p }, &mcp.StreamableHTTPOptions{
		Stateless: true, PropagateRequestCancellation: true, OnRequestSummary: s.observeRequest,
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state := &requestState{identity: oauth.Identity{GrantID: "grant"}, httpContext: r.Context()}
		release, ok := s.prepareBody(w, r, state)
		if !ok {
			return
		}
		defer release()
		defer state.close(&s.calls)
		s.serveProtocol(stream, w, r.WithContext(context.WithValue(r.Context(), requestStateKey{}, state)), state)
	})
	request := func(body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		return r
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(httptest.NewRecorder(), request(batch))
	}()
	for range 2 {
		testutil.Receive(t, started, 5*time.Second, "batch handler did not start")
	}
	cancel := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`
	invalid := request(cancel)
	invalid.Header.Set("Mcp-Protocol-Version", "2026-07-28")
	invalid.Header.Set("Mcp-Method", "ping")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, invalid)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid cancellation header returned HTTP %d", w.Code)
	}
	select {
	case name := <-cancelled:
		t.Fatalf("rejected cancellation affected %s", name)
	default:
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, request(cancel))
	if w.Code != http.StatusAccepted {
		t.Fatalf("valid cancellation returned HTTP %d: %s", w.Code, w.Body.String())
	}
	select {
	case name := <-cancelled:
		testutil.Requiref(t, name == "one", "cancelled %q instead of request 1", name)
	case <-time.After(5 * time.Second):
		t.Fatal("valid cancellation did not reach the batch call")
	}
	s.bodyBudget.mu.Lock()
	used := s.bodyBudget.used
	s.bodyBudget.mu.Unlock()
	testutil.Requiref(t, used == int64(len(batch)), "batch budget released while second call active: %d", used)
	finishOnce.Do(func() { close(finish) })
	testutil.Receive(t, done, 5*time.Second, "batch HTTP handler did not finish")
	if s.bodyBudget.used != 0 || s.cancelBudget.used != 0 {
		t.Fatalf("batch budget leaked: body=%d control=%d", s.bodyBudget.used, s.cancelBudget.used)
	}
}

type forbiddenReadBody struct{ testing *testing.T }

func (b forbiddenReadBody) Read([]byte) (int, error) {
	b.testing.Fatal("oversized declared body should be rejected before reading")
	return 0, io.EOF
}

func (forbiddenReadBody) Close() error { return nil }

func TestPrepareRejectsDeclaredOversizedBodyBeforeReading(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.Body = forbiddenReadBody{testing: t}
	r.ContentLength = limits.MCPRequestBytes + 1
	w := httptest.NewRecorder()
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPInFlightBodyBytes}}
	if _, ok := s.prepareBody(w, r, &requestState{}); ok || w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body returned HTTP %d", w.Code)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestPrepareRejectsUnknownLengthOversizedBody(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.Body = io.NopCloser(io.LimitReader(zeroReader{}, limits.MCPRequestBytes+1))
	r.ContentLength = -1
	w := httptest.NewRecorder()
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPRequestBytes}}
	if _, ok := s.prepareBody(w, r, &requestState{}); ok || w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunked body returned ok=%v HTTP %d", ok, w.Code)
	}
	if s.bodyBudget.used != 0 {
		t.Fatalf("body budget leaked %d bytes", s.bodyBudget.used)
	}
}

type interruptedBody struct{ remaining []byte }

func (b *interruptedBody) Read(p []byte) (int, error) {
	n := copy(p, b.remaining)
	b.remaining = b.remaining[n:]
	if len(b.remaining) == 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

func (*interruptedBody) Close() error { return nil }

func TestPrepareBodyCapsPreallocationForLargeDeclaredLength(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.ContentLength = limits.MCPRequestBytes
	r.Body = &interruptedBody{remaining: []byte{'x'}}
	w := httptest.NewRecorder()
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPInFlightBodyBytes}}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, ok := s.prepareBody(w, r, &requestState{})
	runtime.ReadMemStats(&after)
	if ok || w.Code != http.StatusBadRequest {
		t.Fatalf("truncated body returned ok=%v HTTP %d", ok, w.Code)
	}
	// TotalAlloc also includes background runtime allocations under -race.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated >= 1<<20 {
		t.Fatalf("truncated body allocated %d bytes despite the 256 KiB preallocation cap", allocated)
	}
	if s.bodyBudget.used != 0 {
		t.Fatalf("truncated body leaked %d bytes of budget", s.bodyBudget.used)
	}
}

func TestPrepareBodyReadErrorReleasesBudget(t *testing.T) {
	for _, tc := range []struct {
		name          string
		contentLength int64
		budget        int64
	}{
		{name: "declared", contentLength: 8192, budget: 8192},
		{name: "chunked control reserve", contentLength: -1, budget: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			r.Body = &interruptedBody{remaining: bytes.Repeat([]byte("x"), 4096)}
			r.ContentLength = tc.contentLength
			w := httptest.NewRecorder()
			s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: tc.budget}, cancelBudget: &bodyBudget{limit: cancellationBodyBytes}}
			if _, ok := s.prepareBody(w, r, &requestState{}); ok || w.Code != http.StatusBadRequest {
				t.Fatalf("interrupted body returned ok=%v HTTP %d", ok, w.Code)
			}
			if s.bodyBudget.used != 0 || s.cancelBudget.used != 0 {
				t.Fatalf("budget leaked: body=%d control=%d", s.bodyBudget.used, s.cancelBudget.used)
			}
		})
	}
}

func TestPrepareBodyReplaySurvivesAnotherRequest(t *testing.T) {
	bodies := [][]byte{bytes.Repeat([]byte("first"), 20000), bytes.Repeat([]byte("second"), 20000)}
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPInFlightBodyBytes}}
	requests := make([]*http.Request, len(bodies))
	for i, body := range bodies {
		r := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		if i == 1 {
			r.ContentLength = -1
		}
		release, ok := s.prepareBody(httptest.NewRecorder(), r, &requestState{})
		testutil.Requiref(t, ok, "request %d rejected", i)
		defer release()
		requests[i] = r
	}
	for i, r := range requests {
		got, err := io.ReadAll(r.Body)
		testutil.Requiref(t, err == nil && bytes.Equal(got, bodies[i]), "request %d replay changed: %v", i, err)
	}
}

func TestPrepareBodyConcurrentReplay(t *testing.T) {
	const workers = 16
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: limits.MCPInFlightBodyBytes}}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Go(func() {
			body := bytes.Repeat([]byte{byte('a' + i)}, 80<<10)
			<-start
			for range 4 {
				r := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
				r.ContentLength = -1
				release, ok := s.prepareBody(httptest.NewRecorder(), r, &requestState{})
				if !ok {
					t.Errorf("request %d rejected", i)
					return
				}
				got, err := io.ReadAll(r.Body)
				release()
				if err != nil || !bytes.Equal(got, body) {
					t.Errorf("request %d replay changed: %v", i, err)
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
	if s.bodyBudget.used != 0 {
		t.Fatalf("body budget leaked %d bytes", s.bodyBudget.used)
	}
}

func TestPrepareChunkedCancellationReserveLimit(t *testing.T) {
	const prefix = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"`
	const suffix = `"}}`
	for _, tc := range []struct {
		name string
		size int
		ok   bool
	}{
		{name: "at limit", size: cancellationBodyBytes, ok: true},
		{name: "over limit", size: cancellationBodyBytes + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := prefix + strings.Repeat("a", tc.size-len(prefix)-len(suffix)) + suffix
			r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
			r.ContentLength = -1
			w := httptest.NewRecorder()
			state := &requestState{}
			s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: 1}, cancelBudget: &bodyBudget{limit: cancellationBodyBytes}}
			release, ok := s.prepareBody(w, r, state)
			if ok != tc.ok {
				t.Fatalf("prepare returned ok=%v HTTP %d", ok, w.Code)
			}
			if ok {
				testutil.Require(t, state.cancelID.IsValid() && s.cancelBudget.used == cancellationBodyBytes, "valid cancellation did not retain the control reserve")
			} else if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("over-limit cancellation returned HTTP %d", w.Code)
			}
			release()
			if s.bodyBudget.used != 0 || s.cancelBudget.used != 0 {
				t.Fatalf("budget leaked: body=%d control=%d", s.bodyBudget.used, s.cancelBudget.used)
			}
		})
	}
}

func TestPrepareEnforcesInFlightBodyBudget(t *testing.T) {
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: 128}}
	payload := bytes.Repeat([]byte("a"), 100)

	r1 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	w1 := httptest.NewRecorder()
	release1, ok := s.prepareBody(w1, r1, &requestState{})
	if !ok {
		t.Fatalf("first request rejected with HTTP %d", w1.Code)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	w2 := httptest.NewRecorder()
	if _, ok := s.prepareBody(w2, r2, &requestState{}); ok || w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("second concurrent request over budget returned ok=%v HTTP %d", ok, w2.Code)
	}

	release1()

	r3 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	w3 := httptest.NewRecorder()
	release3, ok := s.prepareBody(w3, r3, &requestState{})
	if !ok {
		t.Fatalf("request after budget release rejected with HTTP %d", w3.Code)
	}
	release3()
	if s.bodyBudget.used != 0 {
		t.Fatalf("body budget leaked %d bytes", s.bodyBudget.used)
	}
}

func TestPrepareRetainsBudgetAndReservesCancellation(t *testing.T) {
	s := &server{log: slog.New(slog.DiscardHandler), bodyBudget: &bodyBudget{limit: 128}, cancelBudget: &bodyBudget{limit: cancellationBodyBytes}}
	payload := bytes.Repeat([]byte("a"), 100)

	r1 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	w1 := httptest.NewRecorder()
	release1, ok := s.prepareBody(w1, r1, &requestState{})
	if !ok {
		t.Fatalf("first request rejected with HTTP %d", w1.Code)
	}
	defer release1()

	if _, err := io.ReadAll(r1.Body); err != nil {
		t.Fatal(err)
	}
	if s.bodyBudget.used != 100 {
		t.Fatalf("budget released before the handler completed: %d", s.bodyBudget.used)
	}

	// Ordinary calls cannot use the control reserve.
	r2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	w2 := httptest.NewRecorder()
	if _, ok := s.prepareBody(w2, r2, &requestState{}); ok || w2.Code != http.StatusServiceUnavailable {
		t.Fatalf("ordinary request used cancellation reserve: HTTP %d", w2.Code)
	}

	control := `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`
	r3 := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(control))
	r3.ContentLength = -1 // Chunked requests must have the same bounded fallback.
	w3 := httptest.NewRecorder()
	state := &requestState{}
	release3, ok := s.prepareBody(w3, r3, state)
	if !ok || !state.cancelID.IsValid() {
		t.Fatalf("cancellation rejected while body budget full: HTTP %d", w3.Code)
	}
	_ = r3.Body.Close()
	testutil.Require(t, s.cancelBudget.used == cancellationBodyBytes, "control reservation was released before its handler completed")
	release3()
	release1()
	if s.bodyBudget.used != 0 || s.cancelBudget.used != 0 {
		t.Fatalf("budget leaked: body=%d control=%d", s.bodyBudget.used, s.cancelBudget.used)
	}
}

func TestToolResultIncludesImageContent(t *testing.T) {
	imgBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	out, summary := toolResultWithSummary(device.Result{
		Value: map[string]any{"path": "sample.png", "mime_type": "image/png"},
		Image: &device.Image{Data: imgBytes, MIMEType: "image/png"},
	}, "")
	if len(out.Content) != 2 {
		t.Fatalf("expected text + image content blocks, got %d", len(out.Content))
	}
	img, ok := out.Content[1].(*mcp.ImageContent)
	if !ok {
		t.Fatalf("second content block is %T, want *mcp.ImageContent", out.Content[1])
	}
	if img.MIMEType != "image/png" || !bytes.Equal(img.Data, imgBytes) {
		t.Fatalf("unexpected image content: mime=%q data=%x", img.MIMEType, img.Data)
	}
	if summary.bytes <= len(imgBytes) {
		t.Fatalf("expected summary.bytes to include metadata + image bytes, got %d", summary.bytes)
	}
}
