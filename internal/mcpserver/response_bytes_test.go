package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	messageEventPrefix = "event: message\ndata: "
	partialWriteBytes  = 32
)

type interruptResponseWriter struct {
	http.ResponseWriter
	cancel context.CancelFunc
}

func (w interruptResponseWriter) Write(p []byte) (int, error) {
	if !bytes.HasPrefix(p, []byte(messageEventPrefix)) || len(p) <= partialWriteBytes {
		return w.ResponseWriter.Write(p)
	}
	n, err := w.ResponseWriter.Write(p[:partialWriteBytes])
	w.cancel()
	if err != nil {
		return n, err
	}
	return n, io.ErrClosedPipe
}

func (w interruptResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestMCPHTTPResponseBodyBytes(t *testing.T) {
	db := storetest.Open(t)
	catalog := &testRouter{devices: []device.Info{{ID: "pc", Online: true}}}
	auth := testAuthenticator{identity: oauth.Identity{UserID: "test-user", ClientID: "client", GrantID: "grant", UserEpoch: 1}}
	text := strings.Repeat("x", 5<<20) + "<tag>\n\"quoted\"\\雪"
	image := []byte{0, 127, 128, 255}
	caller := toolCallerFunc(func(context.Context, device.ResolvedTarget, device.ExecRequest) device.Result {
		return device.Result{Value: map[string]any{"text": text}, Image: &device.Image{Data: image, MIMEType: "image/png"}}
	})
	const toolCall = `{"jsonrpc":"2.0","id":"response-size","method":"tools/call","params":{"name":"read_file","arguments":{"device":"pc"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	for _, tt := range []struct {
		name, method, rpcMethod, mediaType string
		status                             int
		interrupt                          bool
	}{
		{name: "SSE tool result", method: http.MethodPost, rpcMethod: "tools/call", mediaType: "text/event-stream", status: http.StatusOK},
		{name: "JSON-RPC error", method: http.MethodPost, rpcMethod: "tools/list", mediaType: "application/json", status: http.StatusBadRequest},
		{name: "partial SSE write", method: http.MethodPost, rpcMethod: "tools/call", mediaType: "text/event-stream", status: http.StatusOK, interrupt: true},
		{name: "HEAD rejection", method: http.MethodHead, mediaType: "text/plain; charset=utf-8", status: http.StatusMethodNotAllowed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			registry := prometheus.NewRegistry()
			handler, err := New("https://mcp.example.test", nil, auth, db, catalog, caller,
				[]device.Tool{{Name: "read_file", InputSchema: emptySchema()}}, slog.New(slog.DiscardHandler), NewToolMetrics(registry))
			testutil.NoError(t, err)
			if tt.interrupt {
				serve := handler
				handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					ctx, cancel := context.WithCancel(r.Context())
					defer cancel()
					serve.ServeHTTP(interruptResponseWriter{ResponseWriter: w, cancel: cancel}, r.WithContext(ctx))
				})
			}
			srv := httptest.NewServer(handler)
			defer srv.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var requestBody io.Reader
			if tt.method == http.MethodPost {
				requestBody = strings.NewReader(toolCall)
			}
			req, err := http.NewRequestWithContext(ctx, tt.method, srv.URL+"/mcp", requestBody)
			testutil.NoError(t, err)
			req.Header.Set("Authorization", "Bearer token")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Mcp-Protocol-Version", "2026-07-28")
			req.Header.Set("Mcp-Method", tt.rpcMethod)
			req.Header.Set("Mcp-Name", "read_file")
			resp, err := srv.Client().Do(req)
			testutil.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			testutil.NoError(t, err)
			if resp.StatusCode != tt.status || resp.Header.Get("Content-Type") != tt.mediaType {
				t.Fatalf("response was HTTP %d (%s), want %d (%s)", resp.StatusCode, resp.Header.Get("Content-Type"), tt.status, tt.mediaType)
			}
			switch {
			case tt.interrupt:
				i := bytes.LastIndex(body, []byte(messageEventPrefix))
				if i < 0 || len(body)-i != partialWriteBytes {
					t.Fatalf("interrupted SSE event starts at %d in a %d-byte body, want a %d-byte prefix", i, len(body), partialWriteBytes)
				}
			case tt.status == http.StatusOK:
				checkToolResultBody(t, body, text, image)
			case tt.method == http.MethodHead:
				if len(body) != 0 {
					t.Fatalf("HEAD unexpectedly had a %d-byte body", len(body))
				}
			default:
				testutil.Requiref(t, json.Valid(body), "invalid JSON-RPC error body: %q", body)
			}
			families, err := registry.Gather()
			testutil.NoError(t, err)
			for _, family := range families {
				if family.GetName() != "remote_mcp_mcp_http_response_body_bytes" {
					continue
				}
				metrics := family.GetMetric()
				testutil.Requiref(t, len(metrics) == 1 && len(metrics[0].GetLabel()) == 0, "unexpected HTTP response size series: %v", metrics)
				hist := metrics[0].GetHistogram()
				if hist.GetSampleCount() != 1 || hist.GetSampleSum() != float64(len(body)) {
					t.Fatalf("HTTP response histogram count=%d, sum=%g, want count=1, sum=%d", hist.GetSampleCount(), hist.GetSampleSum(), len(body))
				}
				t.Logf("HTTP response body: %d bytes", len(body))
				return
			}
			t.Fatalf("HTTP response body metric missing for %d-byte response", len(body))
		})
	}
}

func checkToolResultBody(t *testing.T, body []byte, text string, image []byte) {
	t.Helper()
	_, payload, ok := bytes.Cut(body, []byte(messageEventPrefix))
	if !ok || !bytes.HasSuffix(payload, []byte("\n\n")) || len(body) <= 10<<20 {
		t.Fatalf("missing complete SSE tool result in %d-byte response", len(body))
	}
	var rpc struct {
		Result struct {
			Structured json.RawMessage `json:"structuredContent"`
			Content    []struct {
				Type string `json:"type"`
				Text string `json:"text"`
				Data []byte `json:"data"`
			} `json:"content"`
		} `json:"result"`
	}
	testutil.NoError(t, json.Unmarshal(payload, &rpc))
	var structured map[string]string
	testutil.NoError(t, json.Unmarshal(rpc.Result.Structured, &structured))
	content := rpc.Result.Content
	if structured["text"] != text || len(content) != 2 || content[0].Type != "text" || content[0].Text != string(rpc.Result.Structured) ||
		content[1].Type != "image" || !bytes.Equal(content[1].Data, image) {
		t.Fatal("SSE result lost structured, text, or image content")
	}
	t.Logf("logical result: %d bytes", len(rpc.Result.Structured)+len(image))
}
