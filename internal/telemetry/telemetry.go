// Package telemetry provides the Hub's tracing and result classification.
package telemetry

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

const instrumentationName = "github.com/Ha1baraA1/open-remote-mcp/hub"

// Tracer is a Hub-scoped provider. It does not install a process-global provider.
type Tracer struct {
	provider trace.TracerProvider
	shutdown func(context.Context) error
}

// New returns a no-op tracer when endpoint is empty, or an OTLP HTTP tracer
// when it is configured. By default it samples every span; OTEL_TRACES_SAMPLER
// and OTEL_TRACES_SAMPLER_ARG can override this using SDK-supported samplers.
// Endpoint must be an absolute HTTP(S) URL.
func New(ctx context.Context, serviceName, endpoint string) (*Tracer, error) {
	if endpoint == "" {
		return NewWithProvider(noop.NewTracerProvider()), nil
	}
	if err := limits.ValidateOTLPEndpoint(endpoint); err != nil {
		return nil, err
	}
	if serviceName == "" {
		serviceName = "ha1bara-remote-mcp-hub"
	}
	if err := limits.ValidateTelemetryServiceName(serviceName); err != nil {
		return nil, err
	}
	exporter, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(endpoint),
		otlptracehttp.WithTimeout(5*time.Second),
		otlptracehttp.WithRetry(otlptracehttp.RetryConfig{
			Enabled:         true,
			InitialInterval: time.Second,
			MaxInterval:     3 * time.Second,
			MaxElapsedTime:  10 * time.Second,
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("initialize OTLP HTTP exporter: %w", err)
	}
	options := []sdktrace.TracerProviderOption{
		sdktrace.WithBatcher(exporter),
		sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", serviceName))),
	}
	if os.Getenv("OTEL_TRACES_SAMPLER") == "" {
		// Preserve existing behavior, including for unsampled remote parents.
		options = append(options, sdktrace.WithSampler(sdktrace.AlwaysSample()))
	}
	provider := sdktrace.NewTracerProvider(options...)
	return &Tracer{provider: provider, shutdown: provider.Shutdown}, nil
}

// NewWithProvider accepts a provider for in-memory tracing and tests.
// The caller owns this provider's lifetime.
func NewWithProvider(provider trace.TracerProvider) *Tracer {
	if provider == nil {
		provider = noop.NewTracerProvider()
	}
	return &Tracer{provider: provider}
}

// Shutdown flushes and stops the exporter. The caller supplies the deadline.
func (t *Tracer) Shutdown(ctx context.Context) error {
	if t == nil || t.shutdown == nil {
		return nil
	}
	return t.shutdown(ctx)
}

type tracerKey struct{}

// Context makes this tracer available to synchronous and background work.
func (t *Tracer) Context(ctx context.Context) context.Context {
	return context.WithValue(ctx, tracerKey{}, t)
}

// ContextHandler injects the provider without creating a span. This is useful
// for Console handlers whose individual operations start separate traces.
func (t *Tracer) ContextHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(t.Context(r.Context())))
	})
}

// Handler creates a server span named from a fixed method allowlist, without
// capturing request URLs, headers, peer information, or status descriptions.
// It must be mounted only on the MCP endpoint.
func (t *Tracer) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := t.Context(r.Context())
		// Only the W3C traceparent header crosses the HTTP trust boundary. Drop
		// any preexisting span context, tracestate and baggage from the request.
		ctx = trace.ContextWithSpanContext(ctx, trace.SpanContext{})
		ctx = baggage.ContextWithoutBaggage(ctx)
		ctx = propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": r.Header.Get("traceparent")})
		ctx, span := Start(ctx, httpSpanName(r.Method), withServerKind())
		observed := &statusWriter{ResponseWriter: w}
		completed := false
		defer func() {
			outcome := OutcomeOK
			switch {
			case !completed || observed.status.Load() >= http.StatusBadRequest:
				outcome = OutcomeError
			case r.Context().Err() != nil:
				outcome = OutcomeCancelled
			}
			span.Set(Attributes{Outcome: outcome})
			span.End()
		}()
		next.ServeHTTP(observed, r.WithContext(ctx))
		completed = true
	})
}

func httpSpanName(method string) string {
	switch method {
	case http.MethodGet:
		return "http.get /mcp"
	case http.MethodPost:
		return "http.post /mcp"
	case http.MethodDelete:
		return "http.delete /mcp"
	case http.MethodHead:
		return "http.head /mcp"
	default:
		return "http.other /mcp"
	}
}

// Unwrap preserves ResponseController's streaming and deadline operations.
type statusWriter struct {
	http.ResponseWriter
	status atomic.Int32
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) WriteHeader(status int) {
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status.CompareAndSwap(0, int32(status)) {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *statusWriter) Write(b []byte) (int, error) {
	w.status.CompareAndSwap(0, http.StatusOK)
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() { _ = w.FlushError() }

func (w *statusWriter) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil {
		w.status.CompareAndSwap(0, http.StatusOK)
	}
	return err
}

type startOptions struct {
	kind      trace.SpanKind
	newRoot   bool
	links     []trace.Link
	startTime time.Time
}

type StartOption func(*startOptions)

// WithClientKind marks a span representing an outbound transport operation.
func WithClientKind() StartOption { return func(o *startOptions) { o.kind = trace.SpanKindClient } }

func withServerKind() StartOption { return func(o *startOptions) { o.kind = trace.SpanKindServer } }

// WithNewRoot starts an independent trace, even if ctx contains a parent.
func WithNewRoot() StartOption { return func(o *startOptions) { o.newRoot = true } }

// WithLink links a span to a valid W3C traceparent. Invalid input is ignored.
func WithLink(parent string) StartOption {
	return func(o *startOptions) {
		carrier := propagation.MapCarrier{"traceparent": parent}
		ctx := propagation.TraceContext{}.Extract(context.Background(), carrier)
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			o.links = append(o.links, trace.Link{SpanContext: sc})
		}
	}
}

// WithStartTime backfills the start of a completed operation.
func WithStartTime(t time.Time) StartOption { return func(o *startOptions) { o.startTime = t } }

type endOptions struct{ endTime time.Time }
type EndOption func(*endOptions)

// WithEndTime backfills the end of a completed operation.
func WithEndTime(t time.Time) EndOption { return func(o *endOptions) { o.endTime = t } }

// Span only permits the validated fields in Attributes; it never records raw errors.
type Span struct{ span trace.Span }

var allowedSpanNames = map[string]struct{}{
	"http.get /mcp": {}, "http.post /mcp": {}, "http.delete /mcp": {}, "http.head /mcp": {}, "http.other /mcp": {},
	"oauth.http": {}, "agent.connect": {}, "console.http": {},
	"oauth.authenticate": {}, "mcp.tools/call": {},
	"admin.pause": {}, "admin.revoke_all": {},
	"policy.evaluate": {}, "policy.recheck": {}, "approval.wait": {},
	"tunnel.dispatch": {}, "local.execute": {}, "approval.resolve": {}, "job.execute": {},
}

// Start creates a span only for a fixed, application-defined operation name.
func Start(ctx context.Context, name string, opts ...StartOption) (context.Context, *Span) {
	if _, ok := allowedSpanNames[name]; !ok {
		name = "unknown"
	}
	o := startOptions{kind: trace.SpanKindInternal}
	for _, opt := range opts {
		opt(&o)
	}
	provider := trace.TracerProvider(noop.NewTracerProvider())
	if t, ok := ctx.Value(tracerKey{}).(*Tracer); ok && t != nil && t.provider != nil {
		provider = t.provider
	}
	spanOpts := []trace.SpanStartOption{trace.WithSpanKind(o.kind)}
	if o.newRoot {
		spanOpts = append(spanOpts, trace.WithNewRoot())
	}
	if len(o.links) != 0 {
		spanOpts = append(spanOpts, trace.WithLinks(o.links...))
	}
	if !o.startTime.IsZero() {
		spanOpts = append(spanOpts, trace.WithTimestamp(o.startTime))
	}
	ctx, span := provider.Tracer(instrumentationName).Start(ctx, name, spanOpts...)
	return ctx, &Span{span: span}
}

// TraceParent returns the current sampled trace context for durable Span Links.
func TraceParent(ctx context.Context) string {
	if !trace.SpanContextFromContext(ctx).IsValid() {
		return ""
	}
	carrier := propagation.MapCarrier{}
	propagation.TraceContext{}.Inject(ctx, carrier)
	return carrier.Get("traceparent")
}

func (s *Span) End(opts ...EndOption) {
	if s == nil || s.span == nil {
		return
	}
	o := endOptions{}
	for _, opt := range opts {
		opt(&o)
	}
	if o.endTime.IsZero() {
		s.span.End()
	} else {
		s.span.End(trace.WithTimestamp(o.endTime))
	}
}

// Outcome is a scoped span outcome. Only the defined values are exported.
type Outcome string

const (
	OutcomeOK              Outcome = "ok"
	OutcomeNonzeroExit     Outcome = "nonzero_exit"
	OutcomeError           Outcome = "error"
	OutcomeCancelled       Outcome = "cancelled"
	OutcomeDenied          Outcome = "denied"
	OutcomeApproved        Outcome = "approved"
	OutcomeTimeout         Outcome = "timeout"
	OutcomeApprovalTimeout Outcome = "approval_timeout"
	OutcomeUnavailable     Outcome = "unavailable"
	OutcomePaused          Outcome = "paused"
	OutcomeBusy            Outcome = "busy"
	OutcomeOffline         Outcome = "offline"
	OutcomeInvalid         Outcome = "invalid"
	OutcomeDeviceRequired  Outcome = "device_required"
	OutcomeUnknownDevice   Outcome = "unknown_device"
	OutcomeDisconnected    Outcome = "disconnected"
	OutcomeResultTooLarge  Outcome = "result_too_large"
	OutcomeSucceeded       Outcome = "succeeded"
	OutcomeFailed          Outcome = "failed"
	OutcomeRunning         Outcome = "running"
	OutcomeQueued          Outcome = "queued"
	OutcomeOrphaned        Outcome = "orphaned"
	OutcomePendingApproval Outcome = "pending_approval"
)

func (o Outcome) valid() bool {
	switch o {
	case OutcomeOK, OutcomeNonzeroExit, OutcomeError, OutcomeCancelled, OutcomeDenied, OutcomeApproved,
		OutcomeTimeout, OutcomeApprovalTimeout, OutcomeUnavailable, OutcomePaused, OutcomeBusy, OutcomeOffline, OutcomeInvalid,
		OutcomeDeviceRequired, OutcomeUnknownDevice, OutcomeDisconnected, OutcomeResultTooLarge, OutcomeSucceeded,
		OutcomeFailed, OutcomeRunning, OutcomeQueued, OutcomeOrphaned, OutcomePendingApproval:
		return true
	default:
		return false
	}
}

// Attributes contains the complete span attribute allowlist. Callers must
// supply IDs only after resolving/authenticating them against Hub state.
type Attributes struct {
	ToolName, DeviceID, GrantID, RequestID, JobID string
	PolicyMode, ApprovalSource                    string
	Outcome                                       Outcome
	Result                                        Result
	ArgsBytes, ResultBytes                        int64
	Truncated                                     bool
	ExitCode                                      *int
	AgentPlatform                                 string
	AgentExecMS, AgentProcessMS                   *int64
	TunnelConnEpoch                               uint64
}

// Set validates values as well as keys. No arbitrary field names are accepted.
func (s *Span) Set(a Attributes) {
	if s == nil || s.span == nil || !s.span.IsRecording() {
		return
	}
	attrs := make([]attribute.KeyValue, 0, 18)
	if validTool(a.ToolName) {
		attrs = append(attrs, attribute.String("mcp.tool.name", a.ToolName))
	}
	if device.ValidDeviceID(a.DeviceID) {
		attrs = append(attrs, attribute.String("mcp.device.id", a.DeviceID))
	}
	if validGrantID(a.GrantID) {
		attrs = append(attrs, attribute.String("mcp.grant.id", a.GrantID))
	}
	if validRandomID(a.RequestID) {
		attrs = append(attrs, attribute.String("mcp.request.id", a.RequestID))
	}
	if strings.HasPrefix(a.JobID, "job_") && validRandomID(strings.TrimPrefix(a.JobID, "job_")) {
		attrs = append(attrs, attribute.String("mcp.job.id", a.JobID))
	}
	if oneOf(a.PolicyMode, "allow", "auto", "ask", "deny") {
		attrs = append(attrs, attribute.String("mcp.policy.mode", a.PolicyMode))
	}
	if oneOf(a.ApprovalSource, "human", "auto", "timeout") {
		attrs = append(attrs, attribute.String("mcp.approval.source", a.ApprovalSource))
	}
	if a.Outcome.valid() {
		attrs = append(attrs, attribute.String("mcp.outcome", string(a.Outcome)))
	}
	if a.Result.Valid() {
		attrs = append(attrs, attribute.String("mcp.result.source", a.Result.Source), attribute.String("mcp.result.reason", a.Result.Reason))
	}
	if a.ArgsBytes > 0 {
		attrs = append(attrs, attribute.Int64("mcp.args.bytes", a.ArgsBytes))
	}
	if a.ResultBytes > 0 {
		attrs = append(attrs, attribute.Int64("mcp.result.bytes", a.ResultBytes))
	}
	if a.Truncated {
		attrs = append(attrs, attribute.Bool("mcp.truncated", true))
	}
	if a.ExitCode != nil && *a.ExitCode >= -1 && int64(*a.ExitCode) <= 1<<32-1 {
		attrs = append(attrs, attribute.Int("mcp.exit_code", *a.ExitCode))
	}
	if oneOf(a.AgentPlatform, "linux", "android", "windows", "darwin") {
		attrs = append(attrs, attribute.String("agent.platform", a.AgentPlatform))
	}
	if a.AgentExecMS != nil && *a.AgentExecMS >= 0 {
		attrs = append(attrs, attribute.Int64("agent.exec_ms", *a.AgentExecMS))
	}
	if device.IsCommandExecutionTool(a.ToolName) && a.AgentProcessMS != nil && a.AgentExecMS != nil &&
		*a.AgentProcessMS >= 0 && *a.AgentProcessMS <= *a.AgentExecMS {
		attrs = append(attrs, attribute.Int64("agent.process_ms", *a.AgentProcessMS))
	}
	if a.TunnelConnEpoch > 0 && a.TunnelConnEpoch <= 1<<63-1 {
		attrs = append(attrs, attribute.Int64("tunnel.conn_epoch", int64(a.TunnelConnEpoch)))
	}
	s.span.SetAttributes(attrs...)
}

func validTool(name string) bool {
	return device.ValidDeviceOperation(name) || oneOf(name, device.ToolRunCapability, "ping", "list_devices", "get_device_context", "submit_job", "get_job", "list_jobs", "cancel_job", "unknown")
}

func validGrantID(s string) bool {
	if id, ok := strings.CutPrefix(s, "pat:"); ok {
		return validRandomID(id)
	}
	if len(s) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func validRandomID(s string) bool {
	if len(s) != 26 {
		return false
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
	return err == nil && len(b) == 16
}

func oneOf(value string, allowed ...string) bool {
	if value == "" {
		return false
	}
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}
