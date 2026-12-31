package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/targetsummary"
)

var jobGateLock = lockReq{lockAuthzGate, modeShared}

// Bind retries to a grant and the effective request, excluding the per-call
// wait and request ID. Do not retain the key or a second copy of the arguments.
func submissionHashes(input Job, key string) (string, string, error) {
	if key == "" {
		return "", "", nil
	}
	if len(key) > 128 {
		return "", "", ErrInvalid
	}
	for _, r := range key {
		if r < '!' || r > '~' {
			return "", "", ErrInvalid
		}
	}
	scope, _ := json.Marshal([]string{input.OwnerUserID, input.GrantID, key})
	keyHash := sha256.Sum256(scope)
	// Include contract_hash for capabilities and use the effective timeout for every tool.
	dec := json.NewDecoder(bytes.NewReader(input.ArgsJSON))
	dec.UseNumber()
	var args map[string]any
	if err := dec.Decode(&args); err != nil {
		return "", "", ErrInvalid
	}
	mac := hmac.New(sha256.New, []byte(key))
	// Only validated JSON values are written to the in-memory hash.
	_ = json.NewEncoder(mac).Encode([]any{input.DeviceID, input.ToolName, input.TimeoutSeconds, args})
	return hex.EncodeToString(keyHash[:]), hex.EncodeToString(mac.Sum(nil)), nil
}

func approvalRequestHash(tool string, args json.RawMessage) string {
	hash := sha256.New()
	hash.Write([]byte(tool + "\n"))
	hash.Write(args)
	return hex.EncodeToString(hash.Sum(nil))
}

// CreateJob checks the current policy and reserves queue capacity in the same
// transaction that inserts the job. A non-empty job returned with an error is
// an unconfirmed insert and must be checked against committed state before use.
func (s *Store) CreateJob(ctx context.Context, input Job, opt JobCreateOptions) (Job, device.PolicyDecision, error) {
	if input.ID == "" {
		input.ID = "job_" + rand.Text()
	}
	if !ValidJobID(input.ID) || input.DeviceID == "" || input.ToolName == "" || input.TimeoutSeconds <= 0 ||
		!validToolCallIdentity(input.callInfo()) || opt.RetentionTTL <= 0 ||
		opt.MaxPending <= 0 || opt.MaxActive <= 0 || opt.MaxArgsBytes <= 0 || opt.MaxQueuedArgumentBytes <= 0 ||
		opt.MaxPendingPerUser <= 0 || opt.MaxActivePerUser <= 0 || opt.MaxQueuedArgumentBytesPerUser <= 0 {
		return Job{}, device.PolicyDecision{}, ErrInvalid
	}
	if len(input.ArgsJSON) == 0 {
		input.ArgsJSON = json.RawMessage(`{}`)
	}
	if len(input.ArgsShapeJSON) == 0 {
		input.ArgsShapeJSON = json.RawMessage(`{}`)
	}
	argsBytes := int64(len(input.ArgsJSON))
	if argsBytes > min(opt.MaxArgsBytes, opt.MaxQueuedArgumentBytes, opt.MaxQueuedArgumentBytesPerUser) {
		return Job{}, device.PolicyDecision{}, ErrCapacity
	}
	args := bytes.TrimSpace(input.ArgsJSON)
	if len(args) == 0 || args[0] != '{' || !utf8.Valid(input.ArgsJSON) || !json.Valid(input.ArgsJSON) ||
		len(input.ArgsShapeJSON) > 4096 || !safeJobShape(input.ArgsShapeJSON) {
		return Job{}, device.PolicyDecision{}, ErrInvalid
	}

	keyHash, requestHash, err := submissionHashes(input, opt.IdempotencyKey)
	if err != nil {
		return Job{}, device.PolicyDecision{}, err
	}
	var created Job
	var decision device.PolicyDecision
	target := input.callTarget()
	target.Info = opt.TargetInfo
	plan := txPlan{Locks: []lockReq{jobGateLock, {lockJobCapacity, modeExclusive}}}
	err = s.update(ctx, plan, func(tx *sql.Tx, now time.Time) error {
		var err error
		decision, err = s.evaluateToolCall(ctx, tx, target, input.ToolName, input.callInfo(), now)
		if err != nil {
			return err
		}
		switch decision.Mode {
		case device.ModeAllow, device.ModeAsk, device.ModeAuto:
		default:
			return jobDenial(decision)
		}
		var manifest device.CapabilityManifest
		capName, isCap := device.ParseCapabilityTool(input.ToolName)
		if isCap {
			// Pin the device row FOR SHARE so a concurrent RecordReport cannot drift
			// capabilities_json before the job row commits.
			_, dbCaps, err := lockDeviceApprovalScope(ctx, tx, input.DeviceID)
			if err != nil {
				return err
			}
			hash := device.ExtractCapabilityContractHash(input.ArgsJSON)
			var dbFound bool
			manifest, dbFound = device.FindCapability(dbCaps, capName)
			matched := device.ValidApprovalFingerprint(hash) && dbFound && manifest.ContractHash == hash
			if matched && opt.TargetInfo.Online {
				liveManifest, liveFound := device.FindCapability(opt.TargetInfo.CapabilityManifests, capName)
				matched = liveFound && liveManifest.ContractHash == hash
			}
			if !matched {
				decision.Mode = device.ModeDeny
				decision.Source = device.SourceAgentLocal
				decision.DenyReason = device.ApprovalContextChanged
				return ErrDenied
			}
		}
		// Only look up retries under the current policy and capability contract.
		// The capacity lock serializes submissions, including concurrent retries.
		if keyHash != "" {
			var priorHash string
			prior, err := scanJob(tx.QueryRowContext(ctx, `SELECT `+qualifiedJobSummaryColumns+`, k.request_hash
				FROM job_submission_keys k JOIN tool_jobs j ON j.job_id = k.job_id
				WHERE k.key_hash = $1 AND j.owner_user_id = $2 AND j.grant_id = $3`,
				keyHash, input.OwnerUserID, input.GrantID), &priorHash)
			if err == nil {
				if prior.DeviceID != input.DeviceID || prior.ToolName != input.ToolName || prior.TimeoutSeconds != input.TimeoutSeconds || priorHash != requestHash {
					return ErrSubmissionConflict
				}
				created = prior
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		pending := decision.Mode != device.ModeAllow
		if err := checkJobCapacity(ctx, tx, input.OwnerUserID, argsBytes, pending, opt); err != nil {
			return err
		}
		createdAt := now.UnixNano()
		expiresAt := now.Add(opt.RetentionTTL).UnixNano()
		if expiresAt <= createdAt {
			return ErrInvalid
		}
		status := JobQueued
		var preview, approvalExpires, approvalScope, queuedAt, queuedExpires any
		var approval Approval
		if pending {
			status = JobPendingApproval
			approval = Approval{
				ID: input.ID, OwnerUserID: input.OwnerUserID, DeviceID: input.DeviceID, ToolName: input.ToolName,
				ClientID: input.ClientID, RequestID: input.RequestID, CreatedAt: now,
				HumanTimeoutSeconds: decision.AsyncHumanTimeoutSeconds, OnTimeout: decision.OnTimeout,
			}
			if decision.Mode == device.ModeAsk {
				approval.HumanStartedAt = &now
				approvalExpires = approval.ExpiresAt().UnixNano()
			}
			rawScope, _ := json.Marshal(jobApprovalScope{ApprovalScope: opt.TargetInfo.ApprovalScope(),
				OnTimeout: decision.OnTimeout, RequestSHA256: approvalRequestHash(input.ToolName, input.ArgsJSON)})
			approvalScope = string(rawScope)
			if isCap {
				raw, err := PrepareCapabilityPreview(manifest, input.ArgsJSON, opt.ReviewRedactor)
				if err != nil {
					return err
				}
				preview = string(raw)
			} else if argsBytes > jobPreviewBytes {
				// A stored non-capability preview signals truncation. Hiding a revision can make the full edit fit.
				if raw, truncated := ApprovalPreview(input.ToolName, input.ArgsJSON, jobPreviewBytes); truncated {
					preview = string(raw)
				}
			}
		} else {
			deadline := now.Add(opt.QueueTTL).UnixNano()
			if opt.QueueTTL <= 0 || deadline <= createdAt {
				return ErrInvalid
			}
			queuedAt, queuedExpires = createdAt, deadline
		}
		targetSummary := targetsummary.ToolArgs(input.ToolName, input.ArgsJSON, opt.ReviewRedactor,
			s.DeviceOutputRedactor(input.OwnerUserID, input.DeviceID))
		created, err = scanJob(tx.QueryRowContext(ctx, `INSERT INTO tool_jobs
			(job_id, owner_user_id, device_id, tool_name, target_summary, args_json, args_preview_json, args_shape_json,
			args_bytes, status, auth_type, grant_id, client_id, token_epoch, user_epoch, request_id,
			device_token_hash, trace_parent, approval_expires_at, queued_at, queued_expires_at,
			timeout_seconds, created_at, expires_at, approval_scope_json)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
			ON CONFLICT (job_id) DO NOTHING RETURNING `+jobSummaryColumns,
			input.ID, input.OwnerUserID, input.DeviceID, input.ToolName, targetSummary, string(input.ArgsJSON), preview, string(input.ArgsShapeJSON),
			argsBytes, status, input.AuthType, input.GrantID, input.ClientID, input.TokenEpoch, input.UserEpoch, input.RequestID,
			input.DeviceTokenHash, input.TraceParent, approvalExpires, queuedAt, queuedExpires,
			input.TimeoutSeconds, createdAt, expiresAt, approvalScope))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		if pending {
			if err := insertApproval(ctx, tx, &approval); err != nil {
				return err
			}
			created.ReviewRequired = decision.Mode == device.ModeAuto
		}
		if keyHash != "" {
			_, err = tx.ExecContext(ctx, `INSERT INTO job_submission_keys (key_hash, request_hash, job_id) VALUES ($1, $2, $3)`,
				keyHash, requestHash, created.ID)
		}
		return err
	})
	return created, decision, err
}

func safeJobShape(raw []byte) bool {
	var counts map[string]int
	if json.Unmarshal(raw, &counts) != nil || counts == nil {
		return false
	}
	for key, count := range counts {
		switch key {
		case "fields", "string", "number", "boolean", "object", "array", "null":
			if count < 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func checkJobCapacity(ctx context.Context, tx *sql.Tx, owner string, argsBytes int64, isPending bool, opt JobCreateOptions) error {
	var active, pending, userActive, userPending int
	var activeBytes, userBytes int64
	// Running and orphaned jobs reserve their arguments until a terminal write.
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
		COUNT(CASE WHEN status = 'pending_approval' THEN 1 END),
		COALESCE(SUM(args_bytes),0),
		COUNT(CASE WHEN owner_user_id = $1 THEN 1 END),
		COUNT(CASE WHEN owner_user_id = $1 AND status = 'pending_approval' THEN 1 END),
		COALESCE(SUM(CASE WHEN owner_user_id = $1 THEN args_bytes END),0)
		FROM tool_jobs WHERE status IN (`+activeJobStatuses+`)`, owner).
		Scan(&active, &pending, &activeBytes, &userActive, &userPending, &userBytes)
	if err != nil {
		return err
	}
	if active >= opt.MaxActive || userActive >= opt.MaxActivePerUser ||
		activeBytes > opt.MaxQueuedArgumentBytes-argsBytes || userBytes > opt.MaxQueuedArgumentBytesPerUser-argsBytes ||
		isPending && (pending >= opt.MaxPending || userPending >= opt.MaxPendingPerUser) {
		return ErrCapacity
	}
	return nil
}

func jobDenial(decision device.PolicyDecision) error {
	if decision.DenyReason == "paused" {
		return ErrPaused
	}
	return ErrDenied
}

func (s *Store) jobForUpdate(ctx context.Context, tx *sql.Tx, id string) (Job, error) {
	query := `SELECT ` + jobSummaryColumns + ` FROM tool_jobs WHERE job_id = $1 FOR UPDATE`
	return scanJob(tx.QueryRowContext(ctx, query, id))
}

// Hash inside PostgreSQL so a review or failed claim never loads raw arguments.
func lockJobRequest(ctx context.Context, tx *sql.Tx, id string) (Job, bool, error) {
	query := `SELECT ` + jobSummaryColumns + `,
		CASE WHEN approval_scope_json IS NULL THEN '' ELSE encode(sha256(convert_to(tool_name || E'\n' || args_json, 'UTF8')), 'hex') END
		FROM tool_jobs WHERE job_id = $1 FOR UPDATE`
	var digest string
	job, err := scanJob(tx.QueryRowContext(ctx, query, id), &digest)
	if err != nil {
		return job, false, err
	}
	capName, isCap := device.ParseCapabilityTool(job.ToolName)
	if job.ApprovalScope == (device.ApprovalScope{}) && !isCap {
		return job, true, nil
	}
	scope, caps, err := lockDeviceApprovalScope(ctx, tx, job.DeviceID)
	if err != nil {
		return job, false, err
	}
	same := true
	if job.ApprovalScope != (device.ApprovalScope{}) {
		same = job.requestSHA256 == digest && scope == job.ApprovalScope
	}
	if isCap {
		manifest, found := device.FindCapability(caps, capName)
		same = same && found && job.CapabilityContractHash != "" && manifest.ContractHash == job.CapabilityContractHash
	}
	return job, same, nil
}

// RecordReport and RecordAck can change host facts independently of the
// authorization gate. Keep the latest facts pinned even while offline.
func lockDeviceApprovalScope(ctx context.Context, tx *sql.Tx, deviceID string) (device.ApprovalScope, []device.CapabilityManifest, error) {
	var workspace, rawRoots, rawCaps string
	var platform sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT workspace, allowed_roots_json, agent_info_json::json ->> 'os', capabilities_json
		FROM devices WHERE id = $1 FOR SHARE`, deviceID).Scan(&workspace, &rawRoots, &platform, &rawCaps)
	if err != nil {
		return device.ApprovalScope{}, nil, onNoRows(err, nil)
	}
	var roots []string
	if err := json.Unmarshal([]byte(rawRoots), &roots); err != nil {
		return device.ApprovalScope{}, nil, err
	}
	caps, err := decodeStoredCapabilities(rawCaps)
	if err != nil {
		return device.ApprovalScope{}, nil, err
	}
	return device.CaptureApprovalScope(platform.String, workspace, roots), caps, nil
}

func (s *Store) lockJobRow(ctx context.Context, tx *sql.Tx, id string) error {
	var locked string
	return tx.QueryRowContext(ctx, `SELECT job_id FROM tool_jobs WHERE job_id = $1 FOR UPDATE`, id).Scan(&locked)
}

func (s *Store) evaluateJob(ctx context.Context, tx *sql.Tx, job Job, now time.Time) (device.PolicyDecision, error) {
	return s.evaluateToolCall(ctx, tx, job.callTarget(), job.ToolName, job.callInfo(), now)
}

// All terminal writes release the argument reservation and apply retention
// from completion while preserving the TTL chosen at admission.
const finishJobFields = `args_json = '{}', args_preview_json = NULL, approval_scope_json = NULL, finished_at = $1,
	expires_at = $1 + (expires_at - created_at), status = $2, revision = revision + 1, dispatch_claim_id = NULL`

const finishJobWithoutResultFields = finishJobFields + `, result_json = NULL, result_bytes = 0,
	is_error = FALSE, exit_code = NULL, exec_ms = NULL, process_ms = NULL`

func finishPolicyJob(ctx context.Context, tx *sql.Tx, id string, now time.Time, status JobStatus, code string) (Job, error) {
	return scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs SET `+finishJobWithoutResultFields+`,
		error_code = $3 WHERE job_id = $4 RETURNING `+jobSummaryColumns, now.UnixNano(), status, code, id))
}

// StartJob claims a queued job under the device's running-slot lock. If the
// commit is uncertain, the returned claim identifiers support an exact requeue.
func (s *Store) StartJob(ctx context.Context, id, deviceID string, maxPerDevice int) (Job, error) {
	if id == "" || deviceID == "" || maxPerDevice <= 0 {
		return Job{}, ErrInvalid
	}
	claimID := rand.Text()
	var outcome Job
	var denied error
	plan := txPlan{Locks: []lockReq{jobGateLock}, DeviceStartKey: deviceID}
	err := s.update(ctx, plan, func(tx *sql.Tx, _ time.Time) error {
		job, sameRequest, err := lockJobRequest(ctx, tx, id)
		if err != nil {
			return onNoRows(err, ErrConflict)
		}
		now := time.Now().UTC()
		if job.DeviceID != deviceID || job.Status != JobQueued || job.QueuedExpiresAt == nil || !now.Before(*job.QueuedExpiresAt) {
			return ErrConflict
		}
		decision, err := s.evaluateJob(ctx, tx, job, now)
		if err != nil {
			return err
		}
		if !sameRequest || !job.PermittedBy(decision) {
			denied = jobDenial(decision)
			code := device.StatusPolicyChanged
			if !sameRequest {
				code = device.ApprovalContextChanged
			}
			outcome, err = finishPolicyJob(ctx, tx, id, now, JobDenied, code)
			return err
		}
		var running int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_jobs WHERE device_id = $1 AND status = 'running'`, deviceID).Scan(&running); err != nil {
			return err
		}
		if running >= maxPerDevice {
			return ErrCapacity
		}
		var args string
		outcome, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs
			SET status = 'running', started_at = $1, revision = revision + 1, dispatch_claim_id = $2
			WHERE job_id = $3 AND queued_expires_at > $1 RETURNING `+jobSummaryColumns+`, args_json`,
			time.Now().UnixNano(), claimID, id), &args)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrConflict
		}
		outcome.ArgsJSON = json.RawMessage(args)
		return err
	})
	if err != nil {
		if outcome.DispatchClaimID != "" {
			return Job{ID: outcome.ID, DeviceID: outcome.DeviceID, Revision: outcome.Revision, DispatchClaimID: outcome.DispatchClaimID}, err
		}
		return Job{}, err
	}
	return outcome, denied
}

type JobCompletion struct {
	OwnerUserID     string
	DeviceID        string
	DeviceTokenHash string
	Status          JobStatus
	ResultJSON      json.RawMessage
	IsError         bool
	ErrorCode       string
	ExitCode        *int
	ExecMS          *int64
	ProcessMS       *int64
	ResultBytes     int64
	// CommandResult is prepared outside the write transaction and selected only
	// after the persisted tool name has been checked under the row lock.
	CommandResult *JobCommandResult
	// UnsentClaims maps uncertain dispatch claim IDs to their exact revisions.
	UnsentClaims map[string]int64
}

type JobCommandResult struct {
	ResultJSON  json.RawMessage
	NonzeroExit bool
	ErrorCode   string
	ExitCode    *int
}

func (s *Store) jobAndCurrentOwnerForUpdate(ctx context.Context, tx *sql.Tx, id string) (Job, string, error) {
	query := `SELECT ` + qualifiedJobSummaryColumns + `, COALESCE(d.owner_user_id, '')
		FROM tool_jobs j LEFT JOIN devices d ON d.id = j.device_id
		WHERE j.job_id = $1 FOR UPDATE OF j`
	var owner string
	job, err := scanJob(tx.QueryRowContext(ctx, query, id), &owner)
	return job, owner, err
}

// CompleteJob verifies the result sender against the current job row, then
// commits the result only while the submitting authorization remains valid.
// ErrNotFound distinguishes an expired or missing job from a rejected sender.
func (s *Store) CompleteJob(ctx context.Context, id string, completion JobCompletion) (Job, bool, error) {
	approvalDenied := completion.Status == JobDenied && completion.ErrorCode == device.ApprovalContextChanged
	agentDenied := completion.Status == JobDenied && completion.ErrorCode == device.StatusDenied
	if id == "" || completion.OwnerUserID == "" || completion.DeviceID == "" ||
		(completion.Status != JobSucceeded && completion.Status != JobFailed && completion.Status != JobCancelled && !approvalDenied && !agentDenied) ||
		completion.ResultBytes < 0 || completion.ExecMS != nil && *completion.ExecMS < 0 ||
		completion.ProcessMS != nil && (completion.ExecMS == nil || *completion.ProcessMS < 0 || *completion.ProcessMS > *completion.ExecMS) {
		return Job{}, false, ErrInvalid
	}
	if command := completion.CommandResult; command != nil {
		if len(command.ResultJSON) == 0 || len(command.ResultJSON) > limits.ToolResultBytes || !utf8.Valid(command.ResultJSON) || !json.Valid(command.ResultJSON) ||
			command.NonzeroExit && (completion.Status != JobSucceeded || completion.IsError || completion.ExitCode == nil || *completion.ExitCode == 0 ||
				command.ErrorCode != device.StatusNonzeroExit && command.ErrorCode != device.StatusResultTooLarge ||
				command.ErrorCode == device.StatusNonzeroExit && (command.ExitCode == nil || *command.ExitCode != *completion.ExitCode) ||
				command.ErrorCode == device.StatusResultTooLarge && command.ExitCode != nil) {
			return Job{}, false, ErrInvalid
		}
	}
	var result any
	raw := completion.ResultJSON
	if len(raw) > 0 {
		if !utf8.Valid(raw) {
			raw = bytes.ToValidUTF8(raw, []byte("�"))
			completion.ResultBytes = int64(len(raw))
		}
		if len(raw) > limits.ToolResultBytes || !json.Valid(raw) {
			return Job{}, false, ErrInvalid
		}
		result = string(raw)
	}
	var outcome Job
	var applied bool
	err := s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		job, currentOwner, err := s.jobAndCurrentOwnerForUpdate(ctx, tx, id)
		if err != nil {
			return onNoRows(err, ErrNotFound)
		}
		if job.OwnerUserID != completion.OwnerUserID || currentOwner != completion.OwnerUserID || job.DeviceID != completion.DeviceID ||
			subtle.ConstantTimeCompare([]byte(job.DeviceTokenHash), []byte(completion.DeviceTokenHash)) != 1 {
			return nil
		}
		if job.Status.Terminal() {
			outcome = job
			return nil
		}
		if job.Status != JobRunning && job.Status != JobOrphaned {
			return nil
		}
		if approvalDenied && job.ApprovalSource == device.ApprovalNone && !device.IsCapabilityTool(job.ToolName) {
			// An unapproved built-in execution has no approval context to change;
			// capability jobs remain bound to their pinned contract_hash and host files.
			completion.Status, completion.ErrorCode = JobFailed, device.StatusToolError
		}
		// The sender does not choose the tool. Use the row locked above.
		completion.ErrorCode = device.ToolErrorCode(job.ToolName, completion.ErrorCode)
		if !device.IsCommandExecutionTool(job.ToolName) {
			completion.ExitCode, completion.ProcessMS = nil, nil
		} else {
			if command := completion.CommandResult; command != nil {
				raw = command.ResultJSON
				if command.NonzeroExit {
					completion.Status, completion.IsError, completion.ErrorCode = JobFailed, true, command.ErrorCode
					completion.ExitCode = command.ExitCode
				}
				completion.ResultBytes, result = int64(len(raw)), string(raw)
			} else if completion.Status == JobSucceeded && !completion.IsError && completion.ExitCode != nil && *completion.ExitCode != 0 {
				return ErrInvalid
			}
			if completion.ErrorCode == device.StatusNonzeroExit && (completion.ExitCode == nil || *completion.ExitCode == 0) {
				completion.ErrorCode = device.StatusToolError
			}
		}
		if revision, unsent := completion.UnsentClaims[job.DispatchClaimID]; job.DispatchClaimID != "" && unsent && revision == job.Revision {
			return nil
		}
		now := time.Now().UTC()
		decision, err := s.evaluateJob(ctx, tx, job, now)
		if err != nil {
			return err
		}
		if !job.PermittedBy(decision) {
			outcome, err = finishPolicyJob(ctx, tx, id, now, JobCancelled, device.StatusRevoked)
		} else {
			outcome, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs SET `+finishJobFields+`,
				result_json = $3, is_error = $4, error_code = $5, exit_code = $6, exec_ms = $7, process_ms = $8, result_bytes = $9
				WHERE job_id = $10 RETURNING `+jobSummaryColumns,
				now.UnixNano(), completion.Status, result, completion.IsError, completion.ErrorCode,
				completion.ExitCode, completion.ExecMS, completion.ProcessMS, completion.ResultBytes, id))
			// Reuse the payload we just wrote instead of reading it back over the connection.
			outcome.ResultJSON = bytes.Clone(raw)
		}
		applied = err == nil
		return err
	})
	if err != nil {
		// A failed commit can still have persisted this exact terminal row.
		// The caller must confirm the candidate before observing it.
		if applied {
			return outcome, false, err
		}
		return Job{}, false, err
	}
	return outcome, applied, nil
}

// TerminateUnauthorizedJob checks current authorization and policy under the
// same locks as the terminal write. A still-permitted row is returned unchanged.
// A missing or mismatched revision returns an empty job.
func (s *Store) TerminateUnauthorizedJob(ctx context.Context, id, owner, grant string, expectedRevision int64) (Job, bool, error) {
	if id == "" || owner == "" || grant == "" || expectedRevision < 0 {
		return Job{}, false, ErrInvalid
	}
	var outcome Job
	var applied bool
	err := s.update(ctx, authzShared, func(tx *sql.Tx, _ time.Time) error {
		job, err := s.jobForUpdate(ctx, tx, id)
		if err != nil {
			return onNoRows(err, nil)
		}
		if job.OwnerUserID != owner || job.GrantID != grant || job.Revision != expectedRevision || job.Status.Terminal() {
			return nil
		}
		now := time.Now().UTC()
		decision, err := s.evaluateJob(ctx, tx, job, now)
		if err != nil {
			return err
		}
		if job.PermittedBy(decision) {
			outcome = job
			return nil
		}
		status, code := JobDenied, jobPolicyErrorCode(decision)
		if job.Status != JobPendingApproval && (job.Status != JobQueued || code == "revoked") {
			status = JobCancelled
		}
		if job.Status == JobPendingApproval {
			if err := abortJobApproval(ctx, tx, id, "invalidated", now); err != nil {
				return err
			}
		}
		outcome, err = finishPolicyJob(ctx, tx, id, now, status, code)
		applied = err == nil
		return err
	})
	if err != nil {
		return Job{}, false, err
	}
	return outcome, applied, nil
}

type JobTermination struct {
	OwnerUserID      string
	Actor            *Actor           // Set for Console requests.
	MCPCaller        *device.CallInfo // Set for MCP cancel_job requests.
	GrantID          string
	ExpectedRevision int64
	Status           JobStatus
	ErrorCode        string
	Unsent           bool
}

// TerminateJob records a terminal outcome without storing a tool result. A
// non-empty job returned with an error is an unconfirmed update and must be
// checked against committed state before use.
func (s *Store) TerminateJob(ctx context.Context, id string, termination JobTermination) (Job, bool, error) {
	if id == "" || termination.OwnerUserID == "" || termination.GrantID == "" || termination.ExpectedRevision < 0 ||
		termination.Actor != nil && termination.Actor.UserID != termination.OwnerUserID ||
		termination.MCPCaller != nil && (termination.Actor != nil || termination.MCPCaller.OwnerUserID != termination.OwnerUserID || termination.MCPCaller.GrantID != termination.GrantID) ||
		(termination.Status != JobCancelled && termination.Status != JobDenied && termination.Status != JobFailed) {
		return Job{}, false, ErrInvalid
	}
	if termination.Unsent && !(termination.Status == JobDenied && (termination.ErrorCode == device.StatusPolicyChanged || termination.ErrorCode == device.ApprovalContextChanged) ||
		termination.Status == JobFailed && (termination.ErrorCode == device.StatusDispatchInvalid || termination.ErrorCode == device.StatusDispatchFailed)) {
		return Job{}, false, ErrInvalid
	}
	var changed Job
	var plan txPlan
	if termination.Actor != nil || termination.MCPCaller != nil {
		plan = authzShared
	}
	err := s.updateAs(ctx, plan, termination.Actor, func(tx *sql.Tx, now time.Time) error {
		job, err := s.jobForUpdate(ctx, tx, id)
		if err != nil {
			if termination.MCPCaller != nil {
				return onNoRows(err, ErrNotFound)
			}
			return onNoRows(err, nil)
		}
		now = time.Now().UTC()
		if termination.MCPCaller != nil {
			liveScope, err := s.authenticateCallScopeTx(ctx, tx, *termination.MCPCaller, now)
			if err != nil {
				return err
			}
			if job.OwnerUserID != termination.OwnerUserID || job.GrantID != termination.GrantID || !liveScope.Allows(job.DeviceID) {
				return ErrNotFound
			}
			ok, err := s.enabledOwnedDeviceTx(ctx, tx, job.DeviceID, termination.OwnerUserID)
			if err != nil {
				return err
			}
			if !ok {
				return ErrNotFound
			}
		}
		changed, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs SET `+finishJobWithoutResultFields+`,
			error_code = $3, started_at = CASE WHEN $4 THEN NULL ELSE started_at END
			WHERE job_id = $5 AND owner_user_id = $6 AND grant_id = $7 AND revision = $8
			AND status IN (`+activeJobStatuses+`) AND (NOT $4 OR status = 'running') RETURNING `+jobSummaryColumns,
			now.UnixNano(), termination.Status, termination.ErrorCode, termination.Unsent, id,
			termination.OwnerUserID, termination.GrantID, termination.ExpectedRevision))
		if err != nil {
			return onNoRows(err, nil)
		}
		if job.Status == JobPendingApproval {
			outcome := "invalidated"
			if termination.Status == JobFailed {
				outcome = "failed"
			} else if termination.Status == JobCancelled && (termination.ErrorCode == "cancelled" || termination.ErrorCode == "") {
				outcome = "cancelled"
			}
			return abortJobApproval(ctx, tx, id, outcome, now)
		}
		return nil
	})
	if err != nil {
		return changed, false, err
	}
	return jobWriteResult(changed, nil)
}

func (s *Store) MarkJobOrphaned(ctx context.Context, id string, expectedRevision int64) (bool, error) {
	return s.setJobConnection(ctx, id, expectedRevision, JobRunning, JobOrphaned)
}

func (s *Store) ResumeOrphanedJob(ctx context.Context, id string, expectedRevision int64) (bool, error) {
	return s.setJobConnection(ctx, id, expectedRevision, JobOrphaned, JobRunning)
}

func (s *Store) setJobConnection(ctx context.Context, id string, revision int64, from, to JobStatus) (bool, error) {
	if id == "" || revision < 0 {
		return false, ErrInvalid
	}
	var changed bool
	err := s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		var orphanedAt any
		if to == JobOrphaned {
			orphanedAt = now.UnixNano()
		}
		var updated string
		err := tx.QueryRowContext(ctx, `UPDATE tool_jobs SET status = $1, orphaned_at = $2,
			dispatch_claim_id = NULL, revision = revision + 1 WHERE job_id = $3 AND revision = $4 AND status = $5
			RETURNING job_id`, to, orphanedAt, id, revision, from).Scan(&updated)
		changed = err == nil
		return onNoRows(err, nil)
	})
	return changed && err == nil, err
}

// RequeueUnsentJob preserves the queue deadline and inputs of an exact claim
// whose start was never sent.
func (s *Store) RequeueUnsentJob(ctx context.Context, id string, expectedRevision int64, claimID string) (Job, bool, error) {
	if id == "" || expectedRevision < 0 || claimID == "" {
		return Job{}, false, ErrInvalid
	}
	var changed Job
	err := s.update(ctx, txPlan{}, func(tx *sql.Tx, _ time.Time) error {
		// Lock by ID so the query can wait for an in-flight claim commit.
		if err := s.lockJobRow(ctx, tx, id); err != nil {
			return onNoRows(err, nil)
		}
		var err error
		changed, err = scanJob(tx.QueryRowContext(ctx, `UPDATE tool_jobs
			SET status = 'queued', started_at = NULL, revision = revision + 1, dispatch_claim_id = NULL
			WHERE job_id = $1 AND revision = $2 AND dispatch_claim_id = $3 AND status = 'running'
			RETURNING `+jobSummaryColumns, id, expectedRevision, claimID))
		return onNoRows(err, nil)
	})
	return jobWriteResult(changed, err)
}

func jobWriteResult(job Job, err error) (Job, bool, error) {
	if err != nil {
		return Job{}, false, err
	}
	return job, job.ID != "", nil
}

const finishedRetentionIDsQuery = `SELECT job_id FROM tool_jobs WHERE status IN (` + terminalJobStatuses + `)
	ORDER BY finished_at DESC, job_id DESC OFFSET $1`

// CleanupJobs deletes expired terminal rows and keeps the newest maxRetained
// terminal rows. The scheduler handles expiry of active jobs.
func (s *Store) CleanupJobs(ctx context.Context, maxRetained int) (int64, error) {
	if maxRetained < 0 {
		return 0, ErrInvalid
	}
	var deleted int64
	err := s.update(ctx, txPlan{}, func(tx *sql.Tx, now time.Time) error {
		var err error
		deleted, err = rowsAffected(tx.ExecContext(ctx, `DELETE FROM tool_jobs WHERE status IN (`+terminalJobStatuses+`) AND expires_at <= $1`, now.UnixNano()))
		if err != nil {
			return err
		}
		n, err := rowsAffected(tx.ExecContext(ctx, `DELETE FROM tool_jobs WHERE job_id IN (`+finishedRetentionIDsQuery+`)`, maxRetained))
		deleted += n
		return err
	})
	return deleted, err
}
