package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
)

var (
	ErrNotFound           = errors.New("store: record not found")
	ErrConflict           = errors.New("job state conflict")
	ErrSubmissionConflict = errors.New("idempotency key already used for a different job")
	ErrCapacity           = errors.New("job capacity exceeded")
	ErrDenied             = errors.New("job execution denied")
	ErrPaused             = fmt.Errorf("job execution paused: %w", ErrDenied)
)

type JobStatus string

const (
	JobPendingApproval JobStatus = "pending_approval"
	JobQueued          JobStatus = "queued"
	JobRunning         JobStatus = "running"
	JobOrphaned        JobStatus = "orphaned"
	JobSucceeded       JobStatus = "succeeded"
	JobFailed          JobStatus = "failed"
	JobCancelled       JobStatus = "cancelled"
	JobDenied          JobStatus = "denied"
	JobApprovalTimeout JobStatus = "approval_timeout"
)

func (s JobStatus) Terminal() bool {
	switch s {
	case JobSucceeded, JobFailed, JobCancelled, JobDenied, JobApprovalTimeout:
		return true
	default:
		return false
	}
}

// Valid reports whether s is a persisted job status.
func (s JobStatus) Valid() bool {
	return s.Terminal() || s == JobPendingApproval || s == JobQueued || s == JobRunning || s == JobOrphaned
}

// Job is an internal persistence snapshot. Transport handlers expose their own
// projections. Arguments are read only for dispatch and approval previews.
type Job struct {
	ID                string
	OwnerUserID       string
	DeviceID          string
	ToolName          string
	TargetSummary     string
	ArgsJSON          json.RawMessage
	ArgsShapeJSON     json.RawMessage
	ArgsBytes         int64
	ArgsTruncated     bool
	Status            JobStatus
	AuthType          string
	GrantID           string
	ClientID          string
	TokenEpoch        int64
	UserEpoch         int64
	RequestID         string
	DeviceTokenHash   string
	TraceParent       string
	ApprovalExpiresAt *time.Time
	ApprovalScope     device.ApprovalScope
	OnTimeout         string
	ReasonCode        string
	ReviewRequired    bool // Set only by the insert that owns the model request.
	requestSHA256     string
	ApprovalSource    device.ApprovalSource
	ApprovedBy        string
	ApprovedAt        *time.Time
	QueuedAt          *time.Time
	QueuedExpiresAt   *time.Time
	TimeoutSeconds    int
	ResultJSON        json.RawMessage
	IsError           bool
	ErrorCode         string
	ExitCode          *int
	ExecMS            *int64
	ProcessMS         *int64
	ResultBytes       int64
	OrphanedAt        *time.Time
	CreatedAt         time.Time
	StartedAt         *time.Time
	FinishedAt        *time.Time
	ExpiresAt              time.Time
	Revision               int64
	DispatchClaimID        string
	CapabilityContractHash string
}

func (j Job) callTarget() device.ResolvedTarget {
	return device.ResolvedTarget{DeviceID: j.DeviceID, OwnerUserID: j.OwnerUserID, TokenHash: j.DeviceTokenHash}
}

func (j Job) callInfo() device.CallInfo {
	return device.CallInfo{
		RequestID: j.RequestID, GrantID: j.GrantID, ClientID: j.ClientID, OwnerUserID: j.OwnerUserID,
		TokenEpoch: j.TokenEpoch, UserEpoch: j.UserEpoch, AuthType: j.AuthType,
	}
}

// The device sees only ApprovalScope. The Hub also binds the operation and
// effective rule, so a changed timeout duration never rewrites a live deadline.
type jobApprovalScope struct {
	device.ApprovalScope
	OnTimeout     string `json:"onTimeout"`
	RequestSHA256 string `json:"requestSha256"`
}

// PermittedBy checks the original rule for pending and approved jobs.
func (j Job) PermittedBy(decision device.PolicyDecision) bool {
	if j.ApprovalScope == (device.ApprovalScope{}) {
		return decision.Mode == device.ModeAllow && j.Status != JobPendingApproval &&
			j.ApprovedAt == nil && j.ApprovalSource == device.ApprovalNone
	}
	rule := Approval{OnTimeout: j.OnTimeout}
	if !rule.Matches(decision) {
		return false
	}
	if j.Status == JobPendingApproval {
		return j.ApprovedAt == nil && j.ApprovalSource == device.ApprovalNone
	}
	if j.ApprovedAt == nil {
		return false
	}
	switch j.ApprovalSource {
	case device.ApprovalHuman:
		return j.ApprovedBy == j.OwnerUserID
	case device.ApprovalAuto:
		return decision.AutoReviewEligible(j.ToolName)
	case device.ApprovalTimeout:
		return decision.AutoReviewEligible(j.ToolName) && j.OnTimeout == "allow"
	default:
		return false
	}
}

type JobCreateOptions struct {
	IdempotencyKey                string
	ReviewRedactor                *config.Redactor
	TargetInfo                    device.Info // Live restrictions from the resolved route.
	QueueTTL                      time.Duration
	RetentionTTL                  time.Duration
	MaxPending                    int
	MaxActive                     int
	MaxArgsBytes                  int64
	MaxQueuedArgumentBytes        int64
	MaxPendingPerUser             int
	MaxActivePerUser              int
	MaxQueuedArgumentBytesPerUser int64
}

type JobFilter struct {
	OwnerUserID string
	GrantID     string
	MCPCaller   *device.CallInfo
	DeviceID    string
	Status      JobStatus
	Statuses    []JobStatus
	Limit       int
	Cursor      string
}

type JobPage struct {
	Jobs       []Job
	NextCursor string
}

type JobWithPolicy struct {
	Job    Job
	Policy device.PolicyDecision
}

const (
	activeJobStatuses   = "'pending_approval','queued','running','orphaned'"
	terminalJobStatuses = "'succeeded','failed','cancelled','denied','approval_timeout'"
	jobPreviewBytes     = limits.MaxReviewPayloadBytes
)

var (
	jobSummaryColumns          = jobColumns("", false)
	jobResultColumns           = jobColumns("", true)
	qualifiedJobSummaryColumns = jobColumns("j.", false)
)

func jobColumns(qualifier string, includeResult bool) string {
	columns := []string{
		"job_id", "owner_user_id", "device_id", "tool_name", "target_summary", "args_shape_json", "args_bytes",
		"status", "auth_type", "grant_id", "client_id", "token_epoch", "user_epoch",
		"request_id", "device_token_hash", "trace_parent", "approval_expires_at", "approval_scope_json",
		"approval_source", "approved_by", "approved_at", "queued_at", "queued_expires_at", "timeout_seconds",
		"result_json", "is_error", "error_code", "exit_code", "exec_ms", "process_ms", "result_bytes",
		"orphaned_at", "created_at", "started_at", "finished_at", "expires_at", "revision", "dispatch_claim_id",
	}
	for i, column := range columns {
		if column == "result_json" && !includeResult {
			columns[i] = "NULL"
		} else {
			columns[i] = qualifier + column
		}
	}
	columns = append(columns, fmt.Sprintf("CASE WHEN starts_with(%stool_name, 'cap.') THEN COALESCE(%sargs_json::json ->> 'contract_hash', '') ELSE '' END", qualifier, qualifier))
	return strings.Join(columns, ", ")
}

func scanJob(row scanner, extra ...any) (Job, error) {
	var j Job
	var shape string
	var result, claim, scope sql.NullString
	var approval, approved, queued, queuedExpires, orphaned, started, finished sql.NullInt64
	var created, expires int64
	dest := []any{
		&j.ID, &j.OwnerUserID, &j.DeviceID, &j.ToolName, &j.TargetSummary, &shape, &j.ArgsBytes,
		&j.Status, &j.AuthType, &j.GrantID, &j.ClientID, &j.TokenEpoch, &j.UserEpoch,
		&j.RequestID, &j.DeviceTokenHash, &j.TraceParent, &approval, &scope,
		&j.ApprovalSource, &j.ApprovedBy, &approved, &queued, &queuedExpires, &j.TimeoutSeconds,
		&result, &j.IsError, &j.ErrorCode, &j.ExitCode, &j.ExecMS, &j.ProcessMS, &j.ResultBytes,
		&orphaned, &created, &started, &finished, &expires, &j.Revision, &claim, &j.CapabilityContractHash,
	}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return Job{}, err
	}
	j.ArgsShapeJSON = json.RawMessage(shape)
	if result.Valid {
		j.ResultJSON = json.RawMessage(result.String)
	}
	if scope.Valid {
		var bound jobApprovalScope
		if err := json.Unmarshal([]byte(scope.String), &bound); err != nil ||
			!device.ValidApprovalFingerprint(bound.RootsSHA256) || !device.ValidApprovalFingerprint(bound.RequestSHA256) ||
			(bound.OnTimeout != "" && bound.OnTimeout != "allow" && bound.OnTimeout != "deny") {
			return Job{}, errors.New("invalid stored job approval scope")
		}
		j.ApprovalScope, j.OnTimeout, j.requestSHA256 = bound.ApprovalScope, bound.OnTimeout, bound.RequestSHA256
	}
	j.DispatchClaimID = claim.String
	j.ApprovalExpiresAt, j.ApprovedAt = optionalTime(approval), optionalTime(approved)
	j.QueuedAt, j.QueuedExpiresAt = optionalTime(queued), optionalTime(queuedExpires)
	j.OrphanedAt, j.StartedAt, j.FinishedAt = optionalTime(orphaned), optionalTime(started), optionalTime(finished)
	j.CreatedAt, j.ExpiresAt = time.Unix(0, created).UTC(), time.Unix(0, expires).UTC()
	return j, nil
}

// ValidJobID reports whether id has the required prefix and length.
func ValidJobID(id string) bool {
	return strings.HasPrefix(id, "job_") && len(id) > len("job_") && len(id) <= 128
}

// GetJob never loads arguments. Result payloads are loaded only on request.
func (s *Store) GetJob(ctx context.Context, id string, includeResult bool) (Job, error) {
	columns := jobSummaryColumns
	if includeResult {
		columns = jobResultColumns
	}
	var job Job
	err := s.view(ctx, func(tx readTx) error {
		var err error
		job, err = scanJob(tx.QueryRowContext(ctx, `SELECT `+columns+` FROM tool_jobs WHERE job_id = $1`, id))
		return err
	})
	return job, onNoRows(err, ErrNotFound)
}

func enabledOwnedDeviceSQL(deviceExpr string, ownerIdx int) string {
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM devices d WHERE d.id = %s AND d.owner_user_id = $%d AND d.enabled = TRUE)`, deviceExpr, ownerIdx)
}

// Precondition: owner is authenticated and deviceID already passed liveScope.Allows.
func (s *Store) enabledOwnedDeviceTx(ctx context.Context, q readTx, deviceID, owner string) (bool, error) {
	var allowed bool
	err := q.QueryRowContext(ctx, `SELECT `+enabledOwnedDeviceSQL("$1", 2), deviceID, owner).Scan(&allowed)
	return allowed, err
}

// GetMCPJob authorizes an MCP caller and returns the job only when it belongs
// to the caller's grant and its target device is currently enabled and in scope.
func (s *Store) GetMCPJob(ctx context.Context, id string, includeResult bool, call device.CallInfo) (Job, error) {
	columns := jobSummaryColumns
	if includeResult {
		columns = jobResultColumns
	}
	return readSnapshot(ctx, s, func(tx readTx) (Job, error) {
		liveScope, err := s.authenticateCallScopeTx(ctx, tx, call, time.Now())
		if err != nil {
			return Job{}, err
		}
		job, err := scanJob(tx.QueryRowContext(ctx, `SELECT `+columns+` FROM tool_jobs WHERE job_id = $1`, id))
		if err != nil {
			return Job{}, onNoRows(err, ErrNotFound)
		}
		if job.OwnerUserID != call.OwnerUserID || job.GrantID != call.GrantID || !liveScope.Allows(job.DeviceID) {
			return Job{}, ErrNotFound
		}
		ok, err := s.enabledOwnedDeviceTx(ctx, tx, job.DeviceID, call.OwnerUserID)
		if err != nil {
			return Job{}, err
		}
		if !ok {
			return Job{}, ErrNotFound
		}
		return job, nil
	})
}

func jobWhere(filter JobFilter, activeOnly bool, mcpScope *device.DeviceScope) (string, []any, error) {
	if filter.Status != "" && (!filter.Status.Valid() || len(filter.Statuses) != 0) {
		return "", nil, ErrInvalid
	}
	conditions := []string{"1 = 1"}
	var args []any
	add := func(column string, value any) {
		args = append(args, value)
		conditions = append(conditions, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if filter.GrantID != "" {
		add("grant_id", filter.GrantID)
	}
	if filter.OwnerUserID != "" {
		add("owner_user_id", filter.OwnerUserID)
	}
	if filter.DeviceID != "" {
		add("device_id", filter.DeviceID)
	}
	if filter.Status != "" {
		add("status", filter.Status)
	}
	if len(filter.Statuses) > 0 {
		conditions = append(conditions, "status IN "+placeholderTuple(len(args)+1, len(filter.Statuses)))
		for _, status := range filter.Statuses {
			if !status.Valid() {
				return "", nil, ErrInvalid
			}
			args = append(args, status)
		}
	}
	if mcpScope != nil {
		args = append(args, filter.OwnerUserID)
		conditions = append(conditions, enabledOwnedDeviceSQL("tool_jobs.device_id", len(args)))
		switch mcpScope.Mode {
		case device.DeviceScopeAll:
		case device.DeviceScopeSelected:
			if len(mcpScope.Devices) == 0 {
				conditions = append(conditions, "1 = 0")
			} else {
				ids := slices.Sorted(maps.Keys(mcpScope.Devices))
				conditions = append(conditions, "device_id IN "+placeholderTuple(len(args)+1, len(ids)))
				for _, id := range ids {
					args = append(args, id)
				}
			}
		default:
			// mcpScope is parsed via authenticateCallScopeTx; reject unvalidated scopes closed.
			return "", nil, ErrInvalid
		}
	}
	// The cursor supplies only a position. Every page applies the caller's
	// current authorization and filters, even if the boundary job has expired.
	if filter.Cursor != "" {
		stamp, id, _ := strings.Cut(filter.Cursor, ":")
		createdAt, err := strconv.ParseInt(stamp, 10, 64)
		if activeOnly || err != nil || !ValidJobID(id) || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
			return "", nil, ErrInvalid
		}
		args = append(args, createdAt, id)
		conditions = append(conditions, fmt.Sprintf("(created_at, job_id) < ($%d, $%d)", len(args)-1, len(args)))
	}
	if activeOnly {
		conditions = append(conditions, `status IN (`+activeJobStatuses+`)`)
	}
	return strings.Join(conditions, " AND "), args, nil
}

func (s *Store) listJobs(ctx context.Context, filter JobFilter, activeOnly bool) ([]Job, error) {
	return readSnapshot(ctx, s, func(tx readTx) ([]Job, error) {
		var mcpScope *device.DeviceScope
		if filter.MCPCaller != nil {
			if activeOnly {
				return nil, ErrInvalid
			}
			liveScope, err := s.authenticateCallScopeTx(ctx, tx, *filter.MCPCaller, time.Now())
			if err != nil {
				return nil, err
			}
			filter.OwnerUserID = filter.MCPCaller.OwnerUserID
			filter.GrantID = filter.MCPCaller.GrantID
			mcpScope = &liveScope
		}
		return listJobSummariesScoped(ctx, tx, filter, activeOnly, mcpScope)
	})
}

func listJobSummaries(ctx context.Context, tx readTx, filter JobFilter, activeOnly bool) ([]Job, error) {
	if filter.MCPCaller != nil {
		return nil, ErrInvalid
	}
	return listJobSummariesScoped(ctx, tx, filter, activeOnly, nil)
}

func listJobSummariesScoped(ctx context.Context, tx readTx, filter JobFilter, activeOnly bool, mcpScope *device.DeviceScope) ([]Job, error) {
	where, args, err := jobWhere(filter, activeOnly, mcpScope)
	if err != nil {
		return nil, err
	}
	query := `SELECT ` + jobSummaryColumns + ` FROM tool_jobs WHERE ` + where
	if activeOnly {
		query += ` ORDER BY created_at, job_id`
	} else {
		args = append(args, filter.Limit+1)
		query += fmt.Sprintf(` ORDER BY created_at DESC, job_id DESC LIMIT $%d`, len(args))
	}
	return appendRows(ctx, tx, []Job{}, func(row scanner) (Job, error) { return scanJob(row) }, query, args...)
}

// ListJobs reads one extra summary to distinguish a full final page.
func (s *Store) ListJobs(ctx context.Context, filter JobFilter) (JobPage, error) {
	if filter.Limit <= 0 {
		filter.Limit = 20
	}
	filter.Limit = min(filter.Limit, 100)
	rows, err := s.listJobs(ctx, filter, false)
	if err != nil {
		return JobPage{}, err
	}
	page := JobPage{Jobs: rows}
	if len(rows) > filter.Limit {
		page.Jobs = rows[:filter.Limit]
		last := page.Jobs[filter.Limit-1]
		page.NextCursor = fmt.Sprintf("%d:%s", last.CreatedAt.UnixNano(), last.ID)
	}
	return page, nil
}

// ActiveJobs is an untruncated scheduler scan and never loads args or results.
func (s *Store) ActiveJobs(ctx context.Context, filter JobFilter) ([]Job, error) {
	return s.listJobs(ctx, filter, true)
}

// PendingJobCount counts unexpired approvals across all owners.
func (s *Store) PendingJobCount(ctx context.Context) (int, error) {
	return s.pendingJobCount(ctx, "")
}

func (s *Store) PendingJobCountOwned(ctx context.Context, owner string) (int, error) {
	if owner == "" {
		return 0, ErrInvalid
	}
	return s.pendingJobCount(ctx, owner)
}

func (s *Store) pendingJobCount(ctx context.Context, owner string) (int, error) {
	return readSnapshot(ctx, s, func(tx readTx) (int, error) {
		// Read the clock after acquiring a pooled connection.
		return pendingJobCountAt(ctx, tx, time.Now(), owner)
	})
}

func pendingJobCountAt(ctx context.Context, tx readTx, now time.Time, owner string) (int, error) {
	var count int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_jobs
		WHERE status = 'pending_approval' AND approval_expires_at > $1 AND ($2 = '' OR owner_user_id = $2)`,
		now.UnixNano(), owner).Scan(&count)
	return count, err
}

var activeJobPolicyQuery = `SELECT ` + qualifiedJobSummaryColumns + toolCallGateColumns +
	` FROM tool_jobs j ` + toolCallGateJoins +
	` WHERE j.status IN (` + activeJobStatuses + `) ORDER BY j.created_at, j.job_id`

// ActiveJobsWithPolicies reads active summaries and their gates in one query.
// Decisions that mutate a job recheck the relevant gates inside their write.
func (s *Store) ActiveJobsWithPolicies(ctx context.Context) ([]JobWithPolicy, error) {
	scan := func(row scanner) (JobWithPolicy, error) {
		var gate toolCallGate
		job, err := scanJob(row, gate.scanArgs()...)
		if err != nil {
			return JobWithPolicy{}, err
		}
		policy, err := s.evalToolCallGate(gate, job.callTarget(), job.ToolName, job.callInfo())
		return JobWithPolicy{Job: job, Policy: policy}, err
	}
	return readSnapshot(ctx, s, func(tx readTx) ([]JobWithPolicy, error) {
		return appendRows(ctx, tx, []JobWithPolicy{}, scan, activeJobPolicyQuery, time.Now().UnixNano())
	})
}

const pendingJobApprovalRows = `
	FROM tool_jobs j JOIN tool_approvals a ON a.id = j.job_id AND a.owner_user_id = j.owner_user_id
	WHERE j.status = 'pending_approval' AND j.approval_expires_at > $1 AND ($2 = '' OR j.owner_user_id = $2)
		AND a.resolved_at IS NULL AND a.human_started_at IS NOT NULL
	ORDER BY j.created_at, j.job_id`

// PendingJobAudit reads human approval metadata across owners without loading arguments.
func (s *Store) PendingJobAudit(ctx context.Context) ([]Job, error) {
	scan := func(row scanner) (Job, error) {
		var reason string
		job, err := scanJob(row, &reason)
		job.ReasonCode = reason
		return job, err
	}
	return readSnapshot(ctx, s, func(tx readTx) ([]Job, error) {
		return appendRows(ctx, tx, []Job{}, scan, `SELECT `+qualifiedJobSummaryColumns+`, a.reason_code`+
			pendingJobApprovalRows, time.Now().UnixNano(), "")
	})
}

// PendingJobPreviews returns bounded argument previews for unexpired approvals.
func (s *Store) PendingJobPreviews(ctx context.Context, maxBytes int) ([]Job, error) {
	return s.pendingJobPreviews(ctx, maxBytes, "")
}

func (s *Store) PendingJobPreviewsOwned(ctx context.Context, maxBytes int, owner string) ([]Job, error) {
	if owner == "" {
		return nil, ErrInvalid
	}
	return s.pendingJobPreviews(ctx, maxBytes, owner)
}

func (s *Store) pendingJobPreviews(ctx context.Context, maxBytes int, owner string) ([]Job, error) {
	if maxBytes < 64 {
		return nil, ErrInvalid
	}
	maxBytes = min(maxBytes, jobPreviewBytes)
	scan := func(row scanner) (Job, error) {
		var preview, reason string
		var precomputed bool
		job, err := scanJob(row, &preview, &precomputed, &reason)
		if err != nil {
			return Job{}, err
		}
		job.ArgsJSON, job.ArgsTruncated = ApprovalPreview(job.ToolName, json.RawMessage(preview), maxBytes)
		if _, capability := device.ParseCapabilityTool(job.ToolName); !capability {
			job.ArgsTruncated = job.ArgsTruncated || precomputed
		}
		job.ReasonCode = reason
		return job, nil
	}
	return readSnapshot(ctx, s, func(tx readTx) ([]Job, error) {
		return appendRows(ctx, tx, []Job{}, scan, `SELECT `+qualifiedJobSummaryColumns+`,
			COALESCE(j.args_preview_json, j.args_json), j.args_preview_json IS NOT NULL, a.reason_code`+
			pendingJobApprovalRows, time.Now().UnixNano(), owner)
	})
}
