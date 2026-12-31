package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"go.opentelemetry.io/otel/baggage"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestTraceShapeLinksAndPrivacy(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	tracer := NewWithProvider(provider)
	secret := "private-command-and-/home/secret"
	requestID, jobID := rand.Text(), "job_"+rand.Text()
	grantID := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	var parent string
	handler := tracer.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testutil.Require(t, baggage.FromContext(r.Context()).Len() == 0, "preexisting baggage crossed the HTTP trust boundary")
		ctx, span := Start(r.Context(), "mcp.tools/call")
		span.Set(Attributes{ToolName: "run_command", DeviceID: "pc", GrantID: grantID, RequestID: requestID, JobID: jobID, ArgsBytes: 100})
		span.Set(Attributes{ToolName: secret, DeviceID: secret, GrantID: secret, RequestID: secret, JobID: secret, PolicyMode: secret, ApprovalSource: secret, Outcome: Outcome(secret), AgentPlatform: secret})
		parent = TraceParent(ctx)
		span.End()
		w.WriteHeader(http.StatusNoContent)
	}))
	req := httptest.NewRequest(http.MethodPost, "http://example.test/mcp?secret="+secret, strings.NewReader(secret))
	req.RemoteAddr = "203.0.113.1:12345"
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
	req.Header.Set("tracestate", "attacker="+secret)
	req.Header.Set("baggage", "secret="+secret)
	member, err := baggage.NewMember("secret", "sensitive")
	testutil.NoError(t, err)
	bag, err := baggage.New(member)
	testutil.NoError(t, err)
	req = req.WithContext(baggage.ContextWithBaggage(req.Context(), bag))
	handler.ServeHTTP(httptest.NewRecorder(), req)
	testutil.Require(t, parent != "", "missing submission traceparent")
	ctx := tracer.Context(context.Background())
	_, approval := Start(ctx, "approval.resolve", WithNewRoot(), WithLink(parent))
	approval.End()
	started := time.Now().Add(-time.Hour).Round(time.Nanosecond)
	finished := started.Add(8 * time.Second)
	_, execution := Start(ctx, "job.execute", WithNewRoot(), WithLink(parent), WithStartTime(started))
	execution.Set(Attributes{JobID: jobID, Outcome: OutcomeSucceeded})
	execution.End(WithEndTime(finished))

	spans := map[string]sdktrace.ReadOnlySpan{}
	for _, span := range recorder.Ended() {
		spans[span.Name()] = span
		if span.SpanContext().TraceState().String() != "" || span.Parent().TraceState().String() != "" {
			t.Fatalf("client tracestate leaked to span %s", span.Name())
		}
		for _, attr := range span.Attributes() {
			if strings.Contains(fmt.Sprint(attr), secret) {
				t.Fatalf("sensitive attribute in %s: %v", span.Name(), attr)
			}
			if _, ok := allowedKeys[string(attr.Key)]; !ok {
				t.Fatalf("attribute %q is outside the allowlist", attr.Key)
			}
		}
	}
	testutil.Requiref(t, len(spans) == 4, "ended spans: %v", spans)
	httpSpan, submit := spans["http.post /mcp"], spans["mcp.tools/call"]
	if submit.Parent().SpanID() != httpSpan.SpanContext().SpanID() || submit.SpanContext().TraceID() != httpSpan.SpanContext().TraceID() {
		t.Fatal("MCP span is not a child of the HTTP span")
	}
	testutil.Require(t, !submit.StartTime().Before(httpSpan.StartTime()) && !submit.EndTime().After(httpSpan.EndTime()), "MCP span lies outside HTTP span")
	for _, name := range []string{"approval.resolve", "job.execute"} {
		span := spans[name]
		if span.SpanContext().TraceID() == submit.SpanContext().TraceID() || span.Parent().IsValid() || len(span.Links()) != 1 || span.Links()[0].SpanContext.SpanID() != submit.SpanContext().SpanID() {
			t.Fatalf("%s does not link a separate trace to submission", name)
		}
	}
	if got := spans["job.execute"]; !got.StartTime().Equal(started) || !got.EndTime().Equal(finished) {
		t.Fatalf("backfilled execution times = %v .. %v", got.StartTime(), got.EndTime())
	}
	attrs := make(map[string]bool)
	for _, a := range submit.Attributes() {
		attrs[string(a.Key)] = true
	}
	for _, key := range []string{"mcp.tool.name", "mcp.device.id", "mcp.grant.id", "mcp.request.id", "mcp.job.id", "mcp.args.bytes"} {
		if !attrs[key] {
			t.Errorf("missing valid attribute %s", key)
		}
	}
}

var allowedKeys = map[string]struct{}{
	"mcp.tool.name": {}, "mcp.device.id": {}, "mcp.grant.id": {}, "mcp.request.id": {}, "mcp.job.id": {},
	"mcp.policy.mode": {}, "mcp.approval.source": {}, "mcp.outcome": {}, "mcp.args.bytes": {}, "mcp.result.bytes": {}, "mcp.truncated": {}, "mcp.exit_code": {},
	"agent.platform": {}, "agent.exec_ms": {}, "tunnel.conn_epoch": {},
}

func TestGrantApprovalAndOutcomeAttributes(t *testing.T) {
	oauthGrant := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	patGrant := "pat:" + rand.Text()
	for _, tc := range []struct {
		name  string
		attrs Attributes
		want  map[string]string
	}{
		{
			name:  "OAuth with human approval",
			attrs: Attributes{GrantID: oauthGrant, ApprovalSource: "human", Outcome: OutcomeNonzeroExit, Result: Result{Source: "command", Reason: "nonzero_exit"}},
			want: map[string]string{"mcp.grant.id": oauthGrant, "mcp.approval.source": "human", "mcp.outcome": "nonzero_exit",
				"mcp.result.source": "command", "mcp.result.reason": "nonzero_exit"},
		},
		{
			name:  "PAT with automatic approval",
			attrs: Attributes{GrantID: patGrant, ApprovalSource: "auto", Outcome: OutcomeResultTooLarge},
			want:  map[string]string{"mcp.grant.id": patGrant, "mcp.approval.source": "auto", "mcp.outcome": "result_too_large"},
		},
		{
			name:  "invalid values",
			attrs: Attributes{GrantID: "pat:" + oauthGrant, ApprovalSource: "manual", Outcome: "success", Result: Result{Source: "command", Reason: "panic"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
			_, span := Start(NewWithProvider(provider).Context(t.Context()), "mcp.tools/call")
			span.Set(tc.attrs)
			span.End()
			spans := recorder.Ended()
			if len(spans) != 1 {
				t.Fatalf("ended spans = %d", len(spans))
			}
			got := make(map[string]string)
			for _, attr := range spans[0].Attributes() {
				got[string(attr.Key)] = attr.Value.AsString()
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("span attributes = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDisabledTracerDoesNotCreateTraceParent(t *testing.T) {
	tracer, err := New(context.Background(), "", "")
	testutil.NoError(t, err)
	if got := TraceParent(tracer.Context(context.Background())); got != "" {
		t.Fatalf("noop tracer unexpectedly created a traceparent: %q", got)
	}
	testutil.NoError(t, tracer.Shutdown(context.Background()))
}

func TestHTTPSpanMethodOutcomeAndStreaming(t *testing.T) {
	for _, tc := range []struct {
		method, name string
		outcome      Outcome
		status       int
		flush        bool
	}{
		{http.MethodGet, "http.get /mcp", OutcomeError, http.StatusUnauthorized, false},
		{http.MethodPost, "http.post /mcp", OutcomeOK, http.StatusOK, true},
		{http.MethodDelete, "http.delete /mcp", OutcomeError, http.StatusMethodNotAllowed, false},
		{"PRIVATE-METHOD", "http.other /mcp", OutcomeOK, http.StatusNoContent, false},
	} {
		t.Run(tc.method, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
			handler := NewWithProvider(provider).Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.flush {
					flusher, ok := w.(http.Flusher)
					testutil.Require(t, ok, "telemetry writer does not provide http.Flusher")
					flusher.Flush()
					_, _ = w.Write([]byte("data: ready\n\n"))
				} else {
					w.WriteHeader(tc.status)
				}
			}))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(tc.method, "/mcp?private=secret", nil))
			spans := recorder.Ended()
			testutil.Requiref(t, len(spans) == 1 && spans[0].Name() == tc.name, "unexpected HTTP spans: %v", spans)
			testutil.Require(t, !tc.flush || response.Flushed, "streaming flush did not reach the underlying writer")
			if len(spans[0].Attributes()) != 1 || string(spans[0].Attributes()[0].Key) != "mcp.outcome" || spans[0].Attributes()[0].Value.AsString() != string(tc.outcome) {
				t.Fatalf("unsafe or incorrect HTTP attributes: %v", spans[0].Attributes())
			}
		})
	}
}

func TestHTTPSpanRecordsClientDisconnect(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		outcome Outcome
	}{
		{"streaming response", http.StatusOK, OutcomeCancelled},
		{"failed response", http.StatusServiceUnavailable, OutcomeError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
			handler := NewWithProvider(provider).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error(err)
					return
				}
				<-r.Context().Done()
			}))
			served := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(served)
				handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			deadline, stop := context.WithTimeout(t.Context(), 3*time.Second)
			defer stop()
			ctx, disconnect := context.WithCancel(deadline)
			defer disconnect()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/mcp", nil)
			testutil.NoError(t, err)
			response, err := server.Client().Do(req)
			testutil.NoError(t, err)
			disconnect()
			_ = response.Body.Close()
			if response.StatusCode != tc.status {
				t.Fatalf("stream status = %d, want %d", response.StatusCode, tc.status)
			}
			select {
			case <-served:
			case <-deadline.Done():
				t.Fatal("server did not observe client disconnect")
			}
			spans := recorder.Ended()
			if len(spans) != 1 {
				t.Fatalf("ended spans = %d", len(spans))
			}
			attrs := spans[0].Attributes()
			if len(attrs) != 1 || attrs[0].Key != "mcp.outcome" || attrs[0].Value.AsString() != string(tc.outcome) {
				t.Fatalf("span attributes = %v, want mcp.outcome=%s", attrs, tc.outcome)
			}
		})
	}
}

func TestStatusWriterTracksStatusWhileWriting(t *testing.T) {
	response := httptest.NewRecorder()
	writer := &statusWriter{ResponseWriter: response}
	start := make(chan struct{})
	var observed int32
	var wg sync.WaitGroup
	wg.Go(func() {
		<-start
		for range 100 {
			observed = writer.status.Load()
		}
	})
	close(start)
	writer.WriteHeader(http.StatusAccepted)
	for range 100 {
		writer.WriteHeader(http.StatusBadRequest)
		_, _ = writer.Write(nil)
		writer.Flush()
	}
	wg.Wait()
	testutil.Requiref(t, observed == 0 || observed == http.StatusAccepted, "observed status = %d", observed)
	if got := writer.status.Load(); got != http.StatusAccepted || response.Code != http.StatusAccepted {
		t.Fatalf("first response status lost: observed %d, sent %d", got, response.Code)
	}
}

type failingFlushWriter struct {
	*httptest.ResponseRecorder
	err   error
	calls int
}

func (w *failingFlushWriter) FlushError() error {
	w.calls++
	return w.err
}

func TestStatusWriterPropagatesFlushErrors(t *testing.T) {
	flushErr := errors.New("flush failed")
	response := &failingFlushWriter{ResponseRecorder: httptest.NewRecorder(), err: flushErr}
	writer := &statusWriter{ResponseWriter: response}
	if err := http.NewResponseController(writer).Flush(); !errors.Is(err, flushErr) {
		t.Fatalf("flush error = %v, want %v", err, flushErr)
	}
	var flusher http.Flusher = writer
	flusher.Flush()
	if response.calls != 2 || response.Flushed || writer.status.Load() != 0 {
		t.Fatalf("failed flush changed response state: calls=%d flushed=%v status=%d", response.calls, response.Flushed, writer.status.Load())
	}
}

func TestRejectInvalidOTLPConfiguration(t *testing.T) {
	for _, endpoint := range []string{
		"https://collector/?secret=x", "http://user:password@collector", "collector:4318", "file:///tmp/private",
		"http://collector:0", "http://collector:65536", "http://collector:http", "http://collector/path with space",
	} {
		if tracer, err := New(t.Context(), "hub", endpoint); tracer != nil || err == nil || strings.Contains(err.Error(), endpoint) {
			t.Fatalf("invalid endpoint %q: tracer=%v error=%v", endpoint, tracer, err)
		}
	}
	serviceName := "unsafe service name"
	if tracer, err := New(t.Context(), serviceName, "http://collector:4318"); tracer != nil || err == nil || strings.Contains(err.Error(), serviceName) {
		t.Fatalf("invalid service name: tracer=%v error=%v", tracer, err)
	}
}

func TestConfiguredSampler(t *testing.T) {
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	for _, tc := range []struct {
		name, sampler, arg string
		remote             bool
		remoteSampled      bool
		wantSampled        bool
	}{
		{"default root", "", "", false, false, true},
		{"default unsampled parent", "", "", true, false, true},
		{"always off", "always_off", "", true, true, false},
		{"ratio zero", "traceidratio", "0", false, false, false},
		{"ratio one", "traceidratio", "1", false, false, true},
		{"parent based sampled", "parentbased_traceidratio", "0", true, true, true},
		{"parent based root", "parentbased_traceidratio", "0", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTEL_TRACES_SAMPLER", tc.sampler)
			t.Setenv("OTEL_TRACES_SAMPLER_ARG", tc.arg)
			if tc.sampler == "" {
				testutil.NoError(t, os.Unsetenv("OTEL_TRACES_SAMPLER"))
			}
			tracer, err := New(context.Background(), "hub", collector.URL)
			testutil.NoError(t, err)
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				if err := tracer.Shutdown(ctx); err != nil {
					t.Errorf("shutdown: %v", err)
				}
			})

			ctx := context.Background()
			if tc.remote {
				flags := trace.TraceFlags(0)
				if tc.remoteSampled {
					flags = trace.FlagsSampled
				}
				parent := trace.NewSpanContext(trace.SpanContextConfig{
					TraceID: trace.TraceID{1}, SpanID: trace.SpanID{1}, TraceFlags: flags, Remote: true,
				})
				ctx = trace.ContextWithRemoteSpanContext(ctx, parent)
			}
			ctx, span := Start(tracer.Context(ctx), "mcp.tools/call")
			defer span.End()
			if sampled := trace.SpanContextFromContext(ctx).IsSampled(); sampled != tc.wantSampled {
				t.Fatalf("sampled = %v, want %v", sampled, tc.wantSampled)
			}
		})
	}
}
