package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	readDeadlines  []time.Time
	writeDeadlines []time.Time
	writes         []deadlineWrite
	flushErr       error
}

type deadlineWrite struct {
	operation string
	deadline  time.Time
}

func (w *deadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.readDeadlines = append(w.readDeadlines, deadline)
	return nil
}

func (w *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	w.writeDeadlines = append(w.writeDeadlines, deadline)
	return nil
}

func (w *deadlineRecorder) recordWrite(operation string) {
	var deadline time.Time
	if len(w.writeDeadlines) != 0 {
		deadline = w.writeDeadlines[len(w.writeDeadlines)-1]
	}
	w.writes = append(w.writes, deadlineWrite{operation: operation, deadline: deadline})
}

func (w *deadlineRecorder) WriteHeader(status int) {
	w.recordWrite("WriteHeader")
	w.ResponseRecorder.WriteHeader(status)
}

func (w *deadlineRecorder) Write(p []byte) (int, error) {
	w.recordWrite("Write")
	return w.ResponseRecorder.Write(p)
}

func (w *deadlineRecorder) FlushError() error {
	w.recordWrite("Flush")
	w.ResponseRecorder.Flush()
	return w.flushErr
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }

func TestPrepareBodyReadDeadlineAndIncrementalReservation(t *testing.T) {
	for _, finish := range []struct {
		name string
		err  error
	}{
		{name: "success", err: io.EOF},
		{name: "timeout", err: os.ErrDeadlineExceeded},
	} {
		t.Run(finish.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const chunks = 8
				s := &server{
					log:        slog.New(slog.DiscardHandler),
					bodyBudget: &bodyBudget{limit: chunks},
				}
				w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
				r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
				r.ContentLength = limits.MCPRequestBytes
				start := time.Now()
				var read int
				r.Body = io.NopCloser(readFunc(func(p []byte) (int, error) {
					if s.bodyBudget.used != int64(read) {
						t.Fatalf("reserved %d bytes for %d bytes read", s.bodyBudget.used, read)
					}
					if read == chunks {
						if finish.err == os.ErrDeadlineExceeded {
							time.Sleep(time.Until(start.Add(120 * time.Second)))
						}
						return 0, finish.err
					}
					time.Sleep(14 * time.Second)
					read++
					p[0] = 'x'
					return 1, nil
				}))
				release, ok := s.prepareBody(w, r, &requestState{})
				defer release()
				if ok != (finish.err == io.EOF) {
					t.Fatalf("prepareBody returned ok=%v HTTP %d for final read %v", ok, w.Code, finish.err)
				}
				want := []time.Time{start.Add(30 * time.Second)}
				for i := 1; i <= chunks; i++ {
					want = append(want, start.Add(min(time.Duration(14*i+15)*time.Second, 120*time.Second)))
				}
				want = append(want, time.Time{})
				if !ok {
					want = append(want, time.Now())
				}
				if !slices.Equal(w.readDeadlines, want) {
					t.Fatalf("read deadlines = %v, want %v", w.readDeadlines, want)
				}
				if ok {
					body, err := io.ReadAll(r.Body)
					testutil.Requiref(t, err == nil && string(body) == strings.Repeat("x", chunks), "replayed body = %q, error = %v", body, err)
					if s.bodyBudget.used != chunks {
						t.Fatalf("replay released budget early: %d bytes", s.bodyBudget.used)
					}
					release()
				} else if w.Code != http.StatusBadRequest {
					t.Fatalf("read error returned HTTP %d", w.Code)
				}
				if s.bodyBudget.used != 0 {
					t.Fatalf("request leaked %d bytes of budget", s.bodyBudget.used)
				}
			})
		})
	}
}

func TestRejectedHTTPRequestDoesNotDrainUnreadBody(t *testing.T) {
	db := storetest.Open(t)
	router := &testRouter{}
	handler, err := New("https://mcp.example.test", nil, testAuthenticator{}, db, router, router, nil,
		slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	ts := httptest.NewServer(handler)
	defer ts.Close()
	conn, err := net.DialTimeout("tcp", ts.Listener.Addr().String(), 2*time.Second)
	testutil.NoError(t, err)
	defer conn.Close()
	testutil.NoError(t, conn.SetDeadline(time.Now().Add(2*time.Second)))
	if _, err := io.WriteString(conn, "POST /mcp HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 16\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	testutil.NoError(t, err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !resp.Close {
		t.Fatalf("rejection returned HTTP %d, close=%v", resp.StatusCode, resp.Close)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("connection did not close: %v", err)
	}
}

type toolCallerFunc func(context.Context, device.ResolvedTarget, device.ExecRequest) device.Result

func (f toolCallerFunc) Call(ctx context.Context, target device.ResolvedTarget, req device.ExecRequest) device.CallResult {
	return device.CallResult{Result: f(ctx, target, req)}
}

func TestMCPStreamableHTTPProtocolVersions(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db := storetest.Open(t)
	for _, version := range []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			router := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
			auth := testAuthenticator{identity: oauth.Identity{UserID: "test-user", ClientID: "client", GrantID: "grant", UserEpoch: 1}}
			handler, err := New("https://mcp.example.test", nil, auth, db, router, router,
				[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}}, slog.New(slog.DiscardHandler), nil)
			testutil.NoError(t, err)
			var sawDiscover, sawToolsCall bool
			var mu sync.Mutex
			session := newHTTPTestMCP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				if r.Header.Get("MCP-Method") == "server/discover" {
					sawDiscover = r.Header.Get("MCP-Protocol-Version") == version
				}
				if r.Header.Get("MCP-Method") == "tools/call" {
					sawToolsCall = r.Header.Get("MCP-Protocol-Version") == version && r.Header.Get("MCP-Name") == "read_file"
				}
				mu.Unlock()
				handler.ServeHTTP(w, r)
			}), "test-bearer", version)
			if negotiated := session.InitializeResult().ProtocolVersion; negotiated != version {
				t.Fatalf("negotiated protocol %q, want %q", negotiated, version)
			}
			info := session.InitializeResult().ServerInfo
			if version == "2025-11-25" || version == "2026-07-28" {
				testutil.Require(t, info.Title == "Remote MCP" && len(info.Icons) == 1, "missing server icon")
				icon := info.Icons[0]
				body, inline := strings.CutPrefix(icon.Source, "data:image/png;base64,")
				testutil.Require(t, inline && icon.MIMEType == "image/png" && slices.Equal(icon.Sizes, []string{"64x64"}), "incorrect icon metadata")
				img, err := png.Decode(base64.NewDecoder(base64.StdEncoding, strings.NewReader(body)))
				testutil.NoError(t, err)
				_, _, _, alpha := img.At(0, 0).RGBA()
				testutil.Require(t, img.Bounds().Dx() == 64 && img.Bounds().Dy() == 64 && alpha == 0, "expected a transparent 64x64 icon")
			} else if len(info.Icons) != 0 {
				t.Fatal("advertised icons before protocol support")
			}
			list, err := session.ListTools(ctx, nil)
			if err != nil || !slices.ContainsFunc(list.Tools, func(tool *mcp.Tool) bool { return tool.Name == "read_file" }) {
				t.Fatalf("list tools = %+v, error = %v", list, err)
			}
			result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_file", Arguments: map[string]string{"device": "pc"}})
			if err != nil || result.IsError || !bytes.Contains(structuredJobJSON(t, result), []byte(`"device":"pc"`)) {
				t.Fatalf("call result = %+v, error = %v", result, err)
			}
			if version == "2026-07-28" {
				meta, err := json.Marshal(result.Meta)
				testutil.NoError(t, err)
				testutil.Require(t, !bytes.Contains(meta, []byte("data:image/")), "tool result repeated the discovery image")
				mu.Lock()
				defer mu.Unlock()
				if !sawDiscover || !sawToolsCall {
					t.Fatalf("expected versioned discover and tool call headers, got discover=%t, tools/call=%t", sawDiscover, sawToolsCall)
				}
			}
		})
	}
}

func TestHTTPDisconnectCancelsRoutedTool(t *testing.T) {
	for _, version := range []string{"2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) { testHTTPDisconnectCancelsRoutedTool(t, version) })
	}
}

func testHTTPDisconnectCancelsRoutedTool(t *testing.T, version string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db := storetest.Open(t)
	catalog := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	auth := testAuthenticator{identity: oauth.Identity{UserID: "test-user", ClientID: "client", GrantID: "grant", UserEpoch: 1}}
	started, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	caller := toolCallerFunc(func(ctx context.Context, _ device.ResolvedTarget, _ device.ExecRequest) device.Result {
		close(started)
		select {
		case <-ctx.Done():
			close(cancelled)
		case <-release:
		}
		return device.StatusFailure("cancelled", "tool call was cancelled")
	})
	handler, err := New("https://mcp.example.test", nil, auth, db, catalog, caller,
		[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}}, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)
	ts := httptest.NewServer(handler)
	defer ts.Close()
	defer close(release)
	requestCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()
	params := map[string]any{"name": "read_file", "arguments": map[string]string{"device": "pc"}}
	if version == "2026-07-28" {
		params["_meta"] = map[string]any{
			mcp.MetaKeyProtocolVersion:    version,
			mcp.MetaKeyClientCapabilities: map[string]any{},
		}
	}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": "disconnect", "method": "tools/call", "params": params})
	testutil.NoError(t, err)
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, ts.URL+"/mcp", bytes.NewReader(body))
	testutil.NoError(t, err)
	req.Header.Set("Authorization", "Bearer token")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", version)
	if version == "2026-07-28" {
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", "read_file")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := ts.Client().Do(req); err == nil {
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
		}
	}()
	select {
	case <-started:
	case <-done:
		t.Fatal("HTTP request completed before dispatch")
	case <-ctx.Done():
		t.Fatal("HTTP request did not reach the router")
	}
	disconnect()
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("HTTP disconnect did not reach the routed tool")
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("HTTP client did not finish after disconnect")
	}
}

func TestDeadlineResponseWriterScopesEachWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		underlying := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder(), flushErr: io.ErrClosedPipe}
		writer := &deadlineResponseWriter{ResponseWriter: underlying}
		testutil.Require(t, writer.Unwrap() == underlying, "Unwrap did not return the underlying writer")
		start := time.Now()
		writer.WriteHeader(http.StatusCreated)
		time.Sleep(time.Minute)
		if n, err := writer.Write([]byte("body")); n != 4 || err != nil {
			t.Fatalf("Write returned %d, %v", n, err)
		}
		time.Sleep(time.Minute)
		writer.Flush()
		time.Sleep(time.Minute)
		if err := http.NewResponseController(writer).Flush(); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("ResponseController.Flush returned %v", err)
		}
		want := []deadlineWrite{
			{"WriteHeader", start.Add(15 * time.Second)},
			{"Write", start.Add(75 * time.Second)},
			{"Flush", start.Add(135 * time.Second)},
			{"Flush", start.Add(195 * time.Second)},
		}
		if !slices.Equal(underlying.writes, want) {
			t.Fatalf("response operations = %v, want %v", underlying.writes, want)
		}
		var wantDeadlines []time.Time
		for _, op := range want {
			wantDeadlines = append(wantDeadlines, op.deadline, time.Time{})
		}
		if !slices.Equal(underlying.writeDeadlines, wantDeadlines) {
			t.Fatalf("write deadlines = %v, want %v", underlying.writeDeadlines, wantDeadlines)
		}
	})
}

func TestMCPBrowserOriginMatrix(t *testing.T) {
	const origin = "https://allowed.example"
	db := storetest.Open(t)
	router := &testRouter{}
	auth := testAuthenticator{identity: oauth.Identity{UserID: "alice", UserEpoch: 1, ClientID: "client", GrantID: "grant"}}
	var logs bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	handler, err := New("https://mcp.example.test", []string{origin}, auth, db, router, router, nil, log, nil)
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name      string
		fetchSite []string
		origins   []string
		reason    string
	}{
		{name: "non-browser"},
		{name: "non-browser with allowed origin", origins: []string{origin}},
		{name: "non-browser with unlisted origin", origins: []string{"https://unlisted.example"}, reason: "origin_not_allowed"},
		{name: "none", fetchSite: []string{"none"}},
		{name: "same-origin", fetchSite: []string{"same-origin"}},
		{name: "same-origin with unlisted origin", fetchSite: []string{"same-origin"}, origins: []string{"https://unlisted.example"}, reason: "origin_not_allowed"},
		{name: "same-site without origin", fetchSite: []string{"same-site"}, reason: "cross_site_missing_origin"},
		{name: "cross-site without origin", fetchSite: []string{"cross-site"}, reason: "cross_site_missing_origin"},
		{name: "same-site with allowed origin", fetchSite: []string{"same-site"}, origins: []string{origin}},
		{name: "cross-site with allowed origin", fetchSite: []string{"cross-site"}, origins: []string{origin}},
		{name: "cross-site with unlisted origin", fetchSite: []string{"cross-site"}, origins: []string{"https://unlisted.example"}, reason: "origin_not_allowed"},
		{name: "duplicated origin", fetchSite: []string{"same-origin"}, origins: []string{origin, origin}, reason: "invalid_origin_header"},
		{name: "duplicated fetch site", fetchSite: []string{"same-origin", "same-origin"}, origins: []string{origin}, reason: "invalid_fetch_metadata"},
		{name: "combined fetch site", fetchSite: []string{"same-origin, cross-site"}, origins: []string{origin}, reason: "invalid_fetch_metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
			r.Header.Set("Authorization", "Bearer token")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
			for _, value := range tc.fetchSite {
				r.Header.Add("Sec-Fetch-Site", value)
			}
			for _, value := range tc.origins {
				r.Header.Add("Origin", value)
			}
			w := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			handler.ServeHTTP(w, r)
			headers := w.Result().Header
			testutil.Requiref(t, slices.Contains(headers.Values("Vary"), "Origin"), "missing Vary: Origin in %v", headers)
			if len(w.writeDeadlines) == 0 || !w.writeDeadlines[len(w.writeDeadlines)-1].IsZero() {
				t.Fatalf("response did not scope the write deadlines: %v", w.writeDeadlines)
			}
			if tc.reason == "" {
				if w.Code != http.StatusOK {
					t.Fatalf("status = %d, want %d: %s", w.Code, http.StatusOK, w.Body)
				}
				return
			}
			if w.Code != http.StatusForbidden || !strings.Contains(logs.String(), `"reason":"`+tc.reason+`"`) {
				t.Fatalf("status = %d, want 403 %s: %s", w.Code, tc.reason, logs.String())
			}
			if headers.Get("Cache-Control") != "no-store" || headers.Get("X-Content-Type-Options") != "nosniff" {
				t.Fatalf("missing rejection headers in %v", headers)
			}
		})
	}
	if _, err := New("https://mcp.example.test", []string{origin + "/"}, auth, db, router, router, nil, log, nil); err == nil {
		t.Fatal("accepted an allowed origin with a trailing slash")
	}
}
