package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/targetsummary"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// JobService is the grant-scoped persistent job interface exposed over MCP.
type JobService interface {
	SubmitWithOptions(context.Context, device.ResolvedTarget, string, json.RawMessage, jobs.SubmitOptions) (jobs.View, error)
	GetForMCP(context.Context, string, jobs.GetOptions, func(string) bool) (jobs.View, error)
	List(context.Context, jobs.Filter) (jobs.Page, error)
	Cancel(context.Context, string) (store.Job, error)
	MaxArgsBytes() int
	MaxTimeoutSeconds() int
}

// Option configures optional server capabilities.
type Option func(*server)

// WithJobs exposes persistent job tools through the authenticated MCP endpoint.
func WithJobs(service JobService) Option { return func(s *server) { s.jobs = service } }

func (s *server) addJobTools(protocol *mcp.Server) error {
	str := func() map[string]any { return map[string]any{"type": "string", "minLength": 1} }
	integer := func(min, max int) map[string]any {
		return map[string]any{"type": "integer", "minimum": min, "maximum": max}
	}
	waitSeconds := integer(0, limits.JobMaxWaitSeconds)
	waitSeconds["description"] = "Defaults to 0. Leave time for network and processing before the client RPC deadline."
	arguments := map[string]any{"type": "object"}
	if s.tools[device.ToolRunCommand].jobSchema != nil {
		arguments["description"] = fmt.Sprintf("For run_command, arguments.timeout_seconds accepts 1 to %d seconds. The shorter of the command and job timeouts applies. Omit the command timeout to use the job timeout. Keep secrets out of arguments.env. Jobs store the arguments until completion.", limits.JobMaxTimeoutSeconds)
	}
	tools := []struct {
		tool   device.Tool
		route  bool
		handle func(context.Context, device.ResolvedTarget, validatedArguments) device.Result
	}{
		{device.Tool{Name: "submit_job", Description: "Submit a persistent device job. Set timeout_seconds for execution and wait_seconds for this call only. For edit_file or overwrite with write_file, pass the original file_revision in arguments.if_revision. For creation, pass only arguments.if_absent=true as the condition. Complete command output appears once in job.result with events=[]. Replay available events with get_job(include_result=false). Command process groups are terminated when the job exits. Keep daemon start/use/stop in one job or use session_start (Unix). status=\"pending_approval\" returns immediately. Without approval_expires_at, model review is running. Follow with get_job(wait_seconds>0). If approval_expires_at is set, stop polling and tell the user in chat.", InputSchema: device.ObjectSchema(map[string]any{
			"tool": str(), "arguments": arguments,
			"idempotency_key": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]+$",
				"description": "Reuse a random key only for the same request under this authorization while its record is retained. A changed revision requires a new key."},
			"timeout_seconds": integer(1, s.jobs.MaxTimeoutSeconds()), "wait_seconds": waitSeconds,
		}, "tool", "arguments"), Annotations: &device.ToolAnnotations{Destructive: true, OpenWorld: true}}, true, s.submitJob},
		{device.Tool{Name: "get_job", Description: "Get a job and progress events. Poll with positive wait_seconds, previous last_seq as since_seq, and stream_generation until terminal; never busy-poll. Waiting never cancels the job. If status stays \"pending_approval\" with approval_expires_at set after waiting, stop polling and tell the user in chat. Omitting since_seq returns available events immediately. Running jobs report elapsed_ms and, once output arrives, last_output_at.", InputSchema: device.ObjectSchema(map[string]any{
			"job_id": str(), "since_seq": map[string]any{"type": "integer", "minimum": 0, "maximum": int64(math.MaxInt64)},
			"include_result":    map[string]any{"type": "boolean", "description": "Defaults to true. Use job.result.value.file_revision from a successful file operation for the next edit. On job.error_code=file_changed or file_exists, reread and compare before resubmitting."},
			"stream_generation": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
			"wait_seconds":      waitSeconds,
		}, "job_id"), Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true}}, false, s.getJob},
		{device.Tool{Name: "list_jobs", Description: "List jobs belonging to the current authorization, newest first. Pass next_cursor as cursor with the same filters for older jobs.", InputSchema: device.ObjectSchema(map[string]any{
			"status": map[string]any{"type": "string", "enum": []string{"pending_approval", "queued", "running", "orphaned", "succeeded", "failed", "cancelled", "denied", "approval_timeout"}},
			"device": str(), "limit": integer(1, 100), "cursor": str(),
		}), Annotations: &device.ToolAnnotations{ReadOnly: true, Idempotent: true}}, false, s.listJobs},
		{device.Tool{Name: "cancel_job", Description: "Request cancellation of a job under the current authorization. The reply can precede cleanup. Detached descendants may survive and side effects remain. Check the device, locks and artifacts before retrying.", InputSchema: device.ObjectSchema(map[string]any{"job_id": str()}, "job_id"), Annotations: &device.ToolAnnotations{Destructive: true}}, false, s.cancelJob},
	}
	for _, tool := range tools {
		if err := s.addTool(protocol, tool.tool, tool.route, tool.handle); err != nil {
			return err
		}
	}
	return nil
}

func (s *server) validateJobArguments(input *validatedArguments, args json.RawMessage) error {
	limit := s.jobs.MaxArgsBytes()
	if len(args) > limit {
		return errors.New("job arguments exceed the size limit")
	}
	name, present := input.values["tool"]
	if !present {
		return errors.New("tool is required")
	}
	// Validate against the built-in tool's job schema. The outer device field
	// controls routing even when the built-in schema allows extra properties.
	schema := s.tools[name.(string)].jobSchema
	if schema == nil {
		return errors.New("unknown or unsupported job tool")
	}
	fields, err := scanObjectFields(args, schema, "arguments")
	if errors.Is(err, errDuplicateArgumentKey) {
		return errors.New("job arguments contain a duplicate field")
	}
	if errors.Is(err, errArgumentSchema) {
		return err
	}
	if err != nil || len(args) == 0 {
		return errors.New("job arguments must be a JSON object")
	}
	if _, nestedDevice := fields["device"]; nestedDevice {
		return errors.New("device must be specified outside job arguments")
	}
	if name == device.ToolRunCapability {
		input.capabilityArgs, err = takeCapabilityArguments(fields, schema)
		if err != nil {
			return err
		}
	}
	value, changed, err := decodeArgumentObject(fields, schema, "arguments.")
	if err != nil {
		return err
	}
	if err := schema.Validate(value); err != nil {
		return formatSchemaError(err, "arguments")
	}
	input.values["arguments"] = value
	if name == device.ToolRunCapability {
		return nil
	}
	input.jobArgs = args
	if changed {
		input.jobArgs = encodeArgumentObject(fields)
		if len(input.jobArgs) > limit {
			return errors.New("job arguments exceed the size limit")
		}
	}
	return nil
}

func (s *server) submitJob(ctx context.Context, target device.ResolvedTarget, args validatedArguments) device.Result {
	opts := jobs.SubmitOptions{
		TimeoutSeconds: int(optionalArgument(args, "timeout_seconds", int64(0))),
		WaitSeconds:    int(optionalArgument(args, "wait_seconds", int64(0))),
		IdempotencyKey: optionalArgument(args, "idempotency_key", ""),
	}
	toolName := args.values["tool"].(string)
	jobArgs := args.jobArgs
	if toolName == device.ToolRunCapability {
		capValues := args.values["arguments"].(map[string]any)
		capTool, payload, maxTimeout, innerTimeout, failure := s.prepareCapabilityExecution(
			ctx, target, device.CallInfoFrom(ctx), capValues, args.capabilityArgs, s.jobs.MaxArgsBytes(),
		)
		if failure != nil {
			return *failure
		}
		if opts.TimeoutSeconds > maxTimeout {
			redactor := s.db.DeviceOutputRedactor(target.OwnerUserID, target.DeviceID)
			return *capabilityInvalidResult(redactor, fmt.Sprintf("timeout_seconds must be at most %d for capability %q", maxTimeout, capValues["capability"].(string)))
		}
		if opts.TimeoutSeconds == 0 {
			if innerTimeout != nil {
				opts.TimeoutSeconds = min(*innerTimeout, s.jobs.MaxTimeoutSeconds())
			} else {
				opts.TimeoutSeconds = min(maxTimeout, s.jobs.MaxTimeoutSeconds())
			}
		}
		toolName, jobArgs = capTool, payload
	}
	view, err := s.jobs.SubmitWithOptions(ctx, target, toolName, jobArgs, opts)
	if err != nil {
		// Policy or device facts may change between preflight and admission.
		if name, ok := device.ParseCapabilityTool(toolName); ok && errors.Is(err, jobs.ErrPolicyDenied) {
			res := unavailableCapability(name, target.DeviceID)
			res.Meta.Status = device.StatusDenied
			return res
		}
		return jobFailure(err)
	}
	setJobAudit(ctx, view.Job)
	route := ctx.Value(toolRouteKey{}).(*toolRoute)
	jobTool := cmp.Or(view.Job.ToolName, toolName)
	jobTarget := view.Job.TargetSummary
	if jobTarget == "" && len(jobArgs) > 0 {
		jobTarget = targetsummary.ToolArgs(jobTool, jobArgs, s.reviewRedactor,
			s.db.DeviceOutputRedactor(target.OwnerUserID, target.DeviceID))
	}
	switch {
	case jobTarget != "":
		route.targetSummary = targetsummary.Clamp(jobTool + ": " + jobTarget)
	case jobTool != "" && view.Job.ID != "":
		route.targetSummary = targetsummary.Clamp(jobTool + " (" + view.Job.ID + ")")
	case jobTool != "":
		route.targetSummary = targetsummary.Clamp(jobTool)
	}
	redactor := s.db.DeviceOutputRedactor(target.OwnerUserID, view.Job.DeviceID)
	view.StreamGeneration = jobs.MCPStreamGeneration(view.StreamGeneration, redactor != nil)
	// Only exited commands reliably include both output streams in their result.
	exited := view.Job.Status == store.JobSucceeded || view.Job.ErrorCode == device.StatusNonzeroExit
	return jobViewResult(view, jobViewOptions{
		redactor:              redactor,
		omitDuplicateProgress: exited && device.IsCommandExecutionTool(jobTool),
	})
}

func (s *server) getJob(ctx context.Context, _ device.ResolvedTarget, args validatedArguments) device.Result {
	opts := jobs.GetOptions{
		Cursor: jobs.ProgressCursor{
			Seq:        optionalArgument(args, "since_seq", int64(0)),
			Generation: optionalArgument(args, "stream_generation", ""),
		},
		IncludeResult: optionalArgument(args, "include_result", true),
		WaitSeconds:   int(optionalArgument(args, "wait_seconds", int64(0))),
	}
	var redactor *config.OutputRedactor
	view, err := s.jobs.GetForMCP(ctx, args.values["job_id"].(string), opts, func(deviceID string) bool {
		redactor = s.db.DeviceOutputRedactor(device.CallInfoFrom(ctx).OwnerUserID, deviceID)
		return redactor != nil
	})
	if err != nil {
		return jobFailure(err)
	}
	setJobAudit(ctx, view.Job)
	ctx.Value(toolRouteKey{}).(*toolRoute).targetSummary = targetsummary.Clamp(view.Job.ID)
	if !opts.IncludeResult {
		view.Job.ResultJSON = nil
	}
	return jobViewResult(view, jobViewOptions{cursor: opts.Cursor, redactor: redactor})
}

func (s *server) listJobs(ctx context.Context, _ device.ResolvedTarget, args validatedArguments) device.Result {
	filter := jobs.Filter{
		Status:   store.JobStatus(optionalArgument(args, "status", "")),
		DeviceID: optionalArgument(args, "device", ""),
		Limit:    int(optionalArgument(args, "limit", int64(20))),
		Cursor:   optionalArgument(args, "cursor", ""),
	}
	page, err := s.jobs.List(ctx, filter)
	if err != nil {
		return jobFailure(err)
	}
	var filterParts []string
	if filter.DeviceID != "" && device.ValidDeviceID(filter.DeviceID) {
		filterParts = append(filterParts, "device="+filter.DeviceID)
	}
	if filter.Status != "" && filter.Status.Valid() {
		filterParts = append(filterParts, "status="+string(filter.Status))
	}
	if len(filterParts) > 0 {
		ctx.Value(toolRouteKey{}).(*toolRoute).targetSummary = targetsummary.Text(strings.Join(filterParts, " "), s.reviewRedactor)
	}
	views := make([]mcpJobView, 0, len(page.Jobs))
	for _, job := range page.Jobs {
		views = append(views, projectJob(job))
	}
	return boundedJobResult(device.Result{Value: struct {
		Jobs       []mcpJobView `json:"jobs"`
		NextCursor string       `json:"next_cursor,omitempty"`
	}{Jobs: views, NextCursor: page.NextCursor}})
}

func (s *server) cancelJob(ctx context.Context, _ device.ResolvedTarget, args validatedArguments) device.Result {
	job, err := s.jobs.Cancel(ctx, args.values["job_id"].(string))
	if err != nil {
		return jobFailure(err)
	}
	setJobAudit(ctx, job)
	ctx.Value(toolRouteKey{}).(*toolRoute).targetSummary = targetsummary.Clamp(job.ID)
	return boundedJobResult(device.Result{Value: map[string]any{"job": projectJob(jobs.View{Job: job})}})
}

func setJobAudit(ctx context.Context, job store.Job) {
	route := ctx.Value(toolRouteKey{}).(*toolRoute)
	route.jobID, route.jobApproval = job.ID, job.ApprovalSource
}

func jobFailure(err error) device.Result {
	switch {
	case errors.Is(err, context.Canceled):
		return device.StatusFailure(device.StatusCancelled, "tool call was cancelled")
	case errors.Is(err, context.DeadlineExceeded):
		return device.StatusFailure(device.StatusTimeout, "tool call timed out")
	case errors.Is(err, jobs.ErrUnauthorized), errors.Is(err, jobs.ErrNotFound):
		// Keep the same public error for inaccessible and nonexistent jobs.
		failure := device.Failure("job is unavailable")
		failure.Meta = &device.ResultMeta{Status: device.StatusInvalid}
		if errors.Is(err, jobs.ErrUnauthorized) {
			failure.Meta.Status = device.StatusDenied
		}
		return failure
	case errors.Is(err, jobs.ErrInvalid):
		return device.StatusFailure(device.StatusInvalid, "invalid job request")
	case errors.Is(err, jobs.ErrPaused):
		return device.StatusFailure(device.StatusPaused, "tool execution is paused for maintenance")
	case errors.Is(err, jobs.ErrPolicyDenied):
		return device.StatusFailureWithApproval(device.StatusDenied, "job was denied", "policy")
	case errors.Is(err, jobs.ErrApprovalContextChanged):
		return device.StatusFailure(device.ApprovalContextChanged, "device capability contract changed; refresh device capabilities and retry")
	case errors.Is(err, jobs.ErrDenied):
		return device.StatusFailure(device.StatusDenied, "job was denied")
	case errors.Is(err, store.ErrCapacity):
		return device.Failure("job capacity is unavailable")
	case errors.Is(err, store.ErrSubmissionConflict):
		return device.StatusFailure(device.StatusConflict, store.ErrSubmissionConflict.Error())
	case errors.Is(err, store.ErrConflict):
		return device.Failure("job state does not allow this action")
	default:
		return device.StatusFailure(device.StatusUnavailable, "job service is temporarily unavailable")
	}
}

type mcpJobView struct {
	JobID             string                `json:"job_id"`
	DeviceID          string                `json:"device_id"`
	ToolName          string                `json:"tool_name"`
	ArgsShape         json.RawMessage       `json:"args_shape"`
	ArgsBytes         int64                 `json:"args_bytes"`
	Status            store.JobStatus       `json:"status"`
	ApprovalExpiresAt *time.Time            `json:"approval_expires_at,omitempty"`
	ApprovalSource    device.ApprovalSource `json:"approval_source,omitempty"`
	ApprovedAt        *time.Time            `json:"approved_at,omitempty"`
	QueuedAt          *time.Time            `json:"queued_at,omitempty"`
	QueuedExpiresAt   *time.Time            `json:"queued_expires_at,omitempty"`
	TimeoutSeconds    int                   `json:"timeout_seconds"`
	Result            json.RawMessage       `json:"result,omitempty"`
	IsError           bool                  `json:"is_error"`
	ErrorCode         string                `json:"error_code,omitempty"`
	ExitCode          *int                  `json:"exit_code,omitempty"`
	ExecMS            *int64                `json:"exec_ms,omitempty"`
	ResultBytes       int64                 `json:"result_bytes"`
	OrphanedAt        *time.Time            `json:"orphaned_at,omitempty"`
	CreatedAt         time.Time             `json:"created_at"`
	StartedAt         *time.Time            `json:"started_at,omitempty"`
	ElapsedMS         *int64                `json:"elapsed_ms,omitempty"`
	LastOutputAt      time.Time             `json:"last_output_at,omitzero"`
	FinishedAt        *time.Time            `json:"finished_at,omitempty"`
	ExpiresAt         time.Time             `json:"expires_at"`
	Revision          int64                 `json:"revision"`
}

type mcpJobViewEnvelope struct {
	Job              mcpJobView   `json:"job"`
	Events           []jobs.Event `json:"events"`
	EventsTruncated  bool         `json:"events_truncated"`
	LastSeq          int64        `json:"last_seq"`
	StreamGeneration string       `json:"stream_generation"`
	Redacted         bool         `json:"redacted,omitempty"`
}

func projectJob(view jobs.View) mcpJobView {
	job := view.Job
	out := mcpJobView{
		JobID: job.ID, DeviceID: job.DeviceID, ToolName: job.ToolName, ArgsShape: job.ArgsShapeJSON, ArgsBytes: job.ArgsBytes,
		Status: job.Status, ApprovalExpiresAt: job.ApprovalExpiresAt, ApprovalSource: job.ApprovalSource, ApprovedAt: job.ApprovedAt,
		QueuedAt: job.QueuedAt, QueuedExpiresAt: job.QueuedExpiresAt, TimeoutSeconds: job.TimeoutSeconds,
		IsError: job.IsError, ErrorCode: job.ErrorCode, ExitCode: job.ExitCode, ExecMS: job.ExecMS, ResultBytes: job.ResultBytes,
		OrphanedAt: job.OrphanedAt, CreatedAt: job.CreatedAt, StartedAt: job.StartedAt, FinishedAt: job.FinishedAt,
		ExpiresAt: job.ExpiresAt, Revision: job.Revision,
	}
	if job.Status == store.JobRunning {
		out.ElapsedMS = new(max(int64(0), time.Since(*job.StartedAt).Milliseconds()))
		out.LastOutputAt = view.LastOutputAt
	}
	return out
}

type jobViewOptions struct {
	cursor                jobs.ProgressCursor
	redactor              *config.OutputRedactor
	omitDuplicateProgress bool
}

func jobViewResult(view jobs.View, opts jobViewOptions) device.Result {
	// Keep the stored value as JSON to preserve large strings and exact numbers.
	final := device.Result{Value: new(json.RawMessage)}
	decoded := len(view.Job.ResultJSON) != 0 && json.Unmarshal(view.Job.ResultJSON, &final) == nil
	// Project the cursor first so redacted partial lines still count at EOF.
	progressChanged := opts.redactor != nil && redactProgress(&view, opts.cursor, opts.redactor)
	if opts.omitDuplicateProgress && decoded && (final.Meta == nil || !final.Meta.Truncated) {
		view.Events = []jobs.Event{}
		progressChanged = false
	}
	envelope := mcpJobViewEnvelope{
		Job: projectJob(view), Events: view.Events, EventsTruncated: view.EventsTruncated, LastSeq: view.LastSeq,
		StreamGeneration: view.StreamGeneration, Redacted: progressChanged,
	}
	envelope.Job.Result = view.Job.ResultJSON
	result := device.Result{Value: envelope}
	resultChanged := false
	if opts.redactor != nil && len(view.Job.ResultJSON) != 0 {
		if !decoded {
			return device.Failure("stored tool result could not be decoded")
		}
		final, resultChanged = redactResult(final, opts.redactor, view.Job.ToolName)
		envelope.Redacted = progressChanged || resultChanged
	}
	if decoded {
		result.Meta = jobResultMeta(final)
		if final.Image != nil || opts.redactor != nil {
			var err error
			result, err = projectJobResult(&envelope, final)
			if err != nil {
				return jobResultTooLarge()
			}
		}
	}
	if jobResultFits(result) {
		return result
	}
	// Progress is transient. Keep the durable result when both together exceed
	// the response budget; callers can retry the same cursor without the result.
	if len(envelope.Events) > 0 {
		envelope.Events = []jobs.Event{}
		envelope.EventsTruncated = true
		envelope.Redacted = resultChanged
		result.Value = envelope
		if jobResultFits(result) {
			return result
		}
	}
	if !decoded {
		return jobResultTooLarge()
	}
	return fitJobResult(envelope, final)
}

func fitJobResult(envelope mcpJobViewEnvelope, final device.Result) device.Result {
	// A failed stored tool stays inside the job. FitJSONResult's error instead
	// describes failure to encode the outer MCP response.
	storedIsError := final.IsError
	final.IsError = false
	var result device.Result
	fitted, _ := limits.FitJSONResult(final, jobResultBudget, func(candidate device.Result) ([]byte, error) {
		if candidate.IsError {
			return json.Marshal(candidate)
		}
		candidate.IsError = storedIsError
		var err error
		result, err = projectJobResult(&envelope, candidate)
		if err != nil {
			return nil, err
		}
		return json.Marshal(result)
	})
	if fitted.IsError {
		return fitted
	}
	return result
}

func projectJobResult(envelope *mcpJobViewEnvelope, final device.Result) (device.Result, error) {
	image := final.Image
	final.Image = nil
	raw, err := json.Marshal(final)
	if err != nil {
		return device.Result{}, err
	}
	envelope.Job.Result = raw
	return device.Result{Value: *envelope, Image: image, Meta: jobResultMeta(final)}, nil
}

func jobResultMeta(final device.Result) *device.ResultMeta {
	if final.Meta != nil && final.Meta.Truncated {
		return &device.ResultMeta{Truncated: true}
	}
	return nil
}

// Bound metadata-only list and cancellation responses.
func boundedJobResult(result device.Result) device.Result {
	if !jobResultFits(result) {
		return jobResultTooLarge()
	}
	return result
}

func jobResultTooLarge() device.Result {
	result := device.StatusFailure(device.StatusResultTooLarge, "tool result exceeded the size limit")
	result.Meta.Truncated = true
	return result
}

// Reserve space for the authoritative device field added to submit_job.
const jobResultBudget = limits.ToolResultBytes - 1024

func jobResultFits(result device.Result) bool {
	encoded, err := json.Marshal(result)
	return err == nil && len(encoded) <= jobResultBudget
}
