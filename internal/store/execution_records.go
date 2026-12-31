package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

type ExecutionMode string
type ExecutionSort string

const (
	ExecutionAsync ExecutionMode = "async"
	ExecutionSync  ExecutionMode = "sync"
	ExecutionAll   ExecutionMode = "all"

	ExecutionCreatedDesc  ExecutionSort = "created_desc"
	ExecutionCreatedAsc   ExecutionSort = "created_asc"
	ExecutionFinishedDesc ExecutionSort = "finished_desc"
	ExecutionFinishedAsc  ExecutionSort = "finished_asc"
	ExecutionDurationDesc ExecutionSort = "duration_desc"
	ExecutionDurationAsc  ExecutionSort = "duration_asc"
)

type ExecutionFilter struct {
	Mode        ExecutionMode
	IncludeHub  bool
	Audit       bool
	OwnerUserID string
	DeviceID    string
	Generation  string
	Statuses    []JobStatus
	Limit       int
	Cursor      string
	Page        int // Zero selects the original keyset API.
	Sort        ExecutionSort
	Query       string
	Anchor      string
	Finished    *ExecutionFinishWindow
}

// ExecutionFinishWindow uses the dashboard's inclusive completion-time boundaries.
type ExecutionFinishWindow struct {
	From, To time.Time
}

// ExecutionRecord is the metadata shared by personal history and admin audit.
// Raw arguments, results, trace context and token bindings are never loaded.
type ExecutionRecord struct {
	Mode                                ExecutionMode
	ID, OwnerUserID, DeviceID, ToolName string
	TargetSummary                       string
	GrantID, ClientID, ErrorCode        string
	Status                              JobStatus
	CreatedAt                           time.Time
	ExitCode                            *int

	ApprovalSource                device.ApprovalSource
	ApprovedBy                    string
	ApprovalExpiresAt, ApprovedAt *time.Time
	QueuedAt, QueuedExpiresAt     *time.Time
	StartedAt, FinishedAt         *time.Time
	TimeoutSeconds                int
	ExecMS                        *int64

	AuthType, RequestID, OutcomeSource, OutcomeReason string
	IsError, Truncated, Redacted                      bool
	DurationMS                                        int64
}

type ExecutionPage struct {
	Records    []ExecutionRecord
	NextCursor string
	Page       int
	Total      int
}

type ExecutionApproval struct {
	ID      string                `json:"id"`
	Outcome string                `json:"outcome"`
	Source  device.ApprovalSource `json:"source"`
}

// ApprovalForExecution is only requested for an owner's selected detail.
func (s *Store) ApprovalForExecution(ctx context.Context, e ExecutionRecord) (*ExecutionApproval, error) {
	var match, id string
	switch e.Mode {
	case ExecutionAsync:
		match, id = "id = $5", e.ID
	case ExecutionSync:
		// The submit_job control-plane call and its job share a request ID.
		if e.RequestID == "" || e.DeviceID == "" {
			return nil, nil
		}
		match, id = "request_id = $5 AND NOT starts_with(id, 'job_')", e.RequestID
	default:
		return nil, ErrInvalid
	}
	var a ExecutionApproval
	err := s.db.QueryRowContext(ctx, `SELECT id, outcome, source FROM tool_approvals
		WHERE owner_user_id = $1 AND device_id = $2 AND tool_name = $3 AND client_id = $4
		AND `+match+` AND resolved_at > $6`, e.OwnerUserID, e.DeviceID, e.ToolName, e.ClientID, id,
		time.Now().Add(-s.RetentionTTL()).UnixNano()).Scan(&a.ID, &a.Outcome, &a.Source)
	if err != nil {
		return nil, onNoRows(err, nil)
	}
	return &a, nil
}

// ValidCallID reports whether id has the required sync call prefix, length, and UTF-8 safety.
func ValidCallID(id string) bool {
	return strings.HasPrefix(id, "call_") && len(id) > len("call_") && len(id) <= 128 &&
		utf8.ValidString(id) && !strings.ContainsRune(id, 0)
}

func asyncRecordsSQL(target string) string {
	return `SELECT 'async' AS mode, job_id AS id, owner_user_id, device_id, tool_name, ` + target + `,
	grant_id, client_id, error_code, status, created_at, exit_code,
	approval_source, approved_by, approval_expires_at, approved_at, queued_at,
	queued_expires_at, started_at, finished_at, timeout_seconds, exec_ms,
	'' AS auth_type, '' AS request_id, '' AS outcome_source, '' AS outcome_reason,
	FALSE AS is_error, FALSE AS truncated, FALSE AS redacted, 0::bigint AS duration_ms FROM tool_jobs`
}

const syncStatus = `CASE WHEN c.outcome_reason = 'cancelled' THEN 'cancelled'
	     WHEN c.is_error OR c.outcome_reason = 'nonzero_exit' THEN 'failed'
	     ELSE 'succeeded' END`

func syncRecordsSQL(target string) string {
	return `SELECT 'sync' AS mode, call_id AS id, owner_user_id, device_id, tool_name, ` + target + `,
	grant_id, client_id, error_code, ` + syncStatus + ` AS status, created_at, exit_code,
	'' AS approval_source, '' AS approved_by, NULL::bigint AS approval_expires_at, NULL::bigint AS approved_at,
	NULL::bigint AS queued_at, NULL::bigint AS queued_expires_at, NULL::bigint AS started_at, NULL::bigint AS finished_at,
	0 AS timeout_seconds, NULL::bigint AS exec_ms,
	auth_type, request_id, outcome_source, outcome_reason, is_error, truncated, redacted, duration_ms
	FROM tool_call_history c`
}

// Search the owner's complete redacted summary before bounding the list preview.
const executionListColumns = `mode, id, owner_user_id, device_id, tool_name,
	CASE WHEN octet_length(target_summary) <= 512 OR length(target_summary) <= 256 THEN target_summary
		ELSE left(target_summary, 128) || '…' || right(target_summary, 128) END,
	grant_id, client_id, error_code, status, created_at, exit_code,
	approval_source, approved_by, approval_expires_at, approved_at, queued_at,
	queued_expires_at, started_at, finished_at, timeout_seconds, exec_ms,
	auth_type, request_id, outcome_source, outcome_reason, is_error, truncated, redacted, duration_ms`

func scanExecution(row scanner, extra ...any) (ExecutionRecord, error) {
	var item ExecutionRecord
	var approval, approved, queued, queuedExpires, started, finished sql.NullInt64
	var created int64
	dest := []any{&item.Mode, &item.ID, &item.OwnerUserID, &item.DeviceID, &item.ToolName, &item.TargetSummary,
		&item.GrantID, &item.ClientID, &item.ErrorCode, &item.Status, &created, &item.ExitCode,
		&item.ApprovalSource, &item.ApprovedBy, &approval, &approved, &queued, &queuedExpires,
		&started, &finished, &item.TimeoutSeconds, &item.ExecMS,
		&item.AuthType, &item.RequestID, &item.OutcomeSource, &item.OutcomeReason,
		&item.IsError, &item.Truncated, &item.Redacted, &item.DurationMS}
	if err := row.Scan(append(dest, extra...)...); err != nil {
		return ExecutionRecord{}, err
	}
	item.CreatedAt = time.Unix(0, created).UTC()
	item.ApprovalExpiresAt, item.ApprovedAt = optionalTime(approval), optionalTime(approved)
	item.QueuedAt, item.QueuedExpiresAt = optionalTime(queued), optionalTime(queuedExpires)
	item.StartedAt, item.FinishedAt = optionalTime(started), optionalTime(finished)
	return item, nil
}

const byCreatedDesc = "created_at DESC, id DESC"

// Jobs without an execution sample use the interval shown in the console, never queue time.
const executionDuration = `CASE WHEN mode = 'sync' THEN duration_ms
	WHEN exec_ms IS NOT NULL THEN exec_ms
	WHEN finished_at >= started_at THEN finished_at / 1000000 - started_at / 1000000 END`

// ListExecutions scopes both sources before counting, locating or returning records.
func (s *Store) ListExecutions(ctx context.Context, f ExecutionFilter) (ExecutionPage, error) {
	if !f.Audit && f.OwnerUserID == "" || f.Page < 0 {
		return ExecutionPage{}, ErrInvalid
	}
	if f.Page == 0 {
		if f.Limit < 1 || f.Limit > 100 || f.Sort != "" || f.Anchor != "" || f.Query != "" {
			return ExecutionPage{}, ErrInvalid
		}
	} else if f.Cursor != "" || f.Limit != 20 && f.Limit != 50 && f.Limit != 100 {
		return ExecutionPage{}, ErrInvalid
	}
	if !utf8.ValidString(f.Query) || strings.ContainsRune(f.Query, 0) || utf8.RuneCountInString(f.Query) > 128 {
		return ExecutionPage{}, ErrInvalid
	}
	if f.Anchor != "" && !ValidCallID(f.Anchor) &&
		(!ValidJobID(f.Anchor) || !utf8.ValidString(f.Anchor) || strings.ContainsRune(f.Anchor, 0)) {
		return ExecutionPage{}, ErrInvalid
	}
	if window := f.Finished; window != nil {
		if !f.Audit || f.Mode != ExecutionAsync || f.Page == 0 || f.IncludeHub || !window.From.Before(window.To) {
			return ExecutionPage{}, ErrInvalid
		}
		for _, status := range f.Statuses {
			if !status.Terminal() {
				return ExecutionPage{}, ErrInvalid
			}
		}
	}
	if f.Generation != "" && (f.Finished == nil || f.OwnerUserID == "" || f.DeviceID == "") {
		return ExecutionPage{}, ErrInvalid
	}
	if f.Page > 0 {
		return readSnapshot(ctx, s, func(tx readTx) (ExecutionPage, error) {
			return listExecutions(ctx, tx, f)
		})
	}
	return listExecutions(ctx, s.db, f)
}

func listExecutions(ctx context.Context, tx readTx, f ExecutionFilter) (ExecutionPage, error) {
	where, args, err := jobWhere(JobFilter{OwnerUserID: f.OwnerUserID, DeviceID: f.DeviceID, Statuses: f.Statuses}, false, nil)
	if err != nil {
		return ExecutionPage{}, err
	}
	if f.Generation != "" {
		// Bind the registration and the jobs to the same snapshot, even when the page is empty.
		var registeredAt int64
		err := tx.QueryRowContext(ctx, `SELECT created_at FROM devices
			WHERE id = $1 AND owner_user_id = $2 AND generation = $3`,
			f.DeviceID, f.OwnerUserID, f.Generation).Scan(&registeredAt)
		if err != nil {
			return ExecutionPage{}, onNoRows(err, ErrDeviceChanged)
		}
		args = append(args, registeredAt)
		where += fmt.Sprintf(" AND created_at >= $%d", len(args))
	}
	target := "target_summary"
	if f.Audit {
		// Even the search predicate and anchor rank must see only the audit projection.
		target = "'' AS target_summary"
	}
	var source string
	now := time.Now().UnixNano()
	switch f.Mode {
	case ExecutionAsync, ExecutionAll:
		source = asyncRecordsSQL(target)
		if window := f.Finished; window != nil {
			// Opening an old snapshot must not revive jobs that have expired since sampling.
			from, to := window.From.UnixNano(), window.To.UnixNano()
			args = append(args, from, to, max(to, now))
			source += fmt.Sprintf(` WHERE finished_at BETWEEN $%d AND $%d AND expires_at > $%d
				AND status IN (`+terminalJobStatuses+`)`, len(args)-2, len(args)-1, len(args))
		} else if f.Audit {
			// Active jobs receive their retention deadline only when they finish.
			args = append(args, now)
			source += fmt.Sprintf(` WHERE status IN (`+activeJobStatuses+`) OR expires_at > $%d`, len(args))
		}
	case ExecutionSync:
	default:
		return ExecutionPage{}, ErrInvalid
	}
	if f.Mode != ExecutionAsync {
		if f.Mode == ExecutionAll {
			source += " UNION ALL "
		}
		args = append(args, now)
		source += syncRecordsSQL(target) + fmt.Sprintf(" WHERE expires_at > $%d", len(args))
		if !f.IncludeHub {
			source += " AND device_id <> ''"
		}
	}
	if f.Cursor != "" {
		stamp, id, _ := strings.Cut(f.Cursor, ":")
		created, err := strconv.ParseInt(stamp, 10, 64)
		valid := f.Mode != ExecutionSync && ValidJobID(id) || f.Mode != ExecutionAsync && ValidCallID(id)
		if err != nil || !valid || !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
			return ExecutionPage{}, ErrInvalid
		}
		// call_ and job_ are disjoint, so the ID also breaks ties across modes.
		args = append(args, created, id)
		where += fmt.Sprintf(" AND (created_at, id) < ($%d, $%d)", len(args)-1, len(args))
	}
	filtered := "SELECT * FROM (" + source + ") records WHERE " + where
	if f.Query != "" {
		args = append(args, f.Query)
		filtered = fmt.Sprintf(`SELECT r.* FROM (%s) r
			JOIN users u ON u.user_id = r.owner_user_id
			LEFT JOIN oauth_clients c ON c.client_id = r.client_id AND NOT starts_with(r.client_id, 'pat:')
			LEFT JOIN access_tokens p ON starts_with(r.client_id, 'pat:') AND p.token_id = substr(r.client_id, 5)
				AND p.owner_user_id = r.owner_user_id
			WHERE strpos(lower(concat_ws(chr(31), r.id, r.device_id, r.tool_name, r.target_summary,
				r.client_id, c.client_name, p.name, r.grant_id, r.owner_user_id, u.display_name,
				r.error_code, r.request_id, r.outcome_source, r.outcome_reason)), lower($%d)) > 0`, filtered, len(args))
	}
	// Only bounded async audits guarantee a completion time for every row.
	if f.Finished != nil && f.Sort == "" {
		f.Sort = ExecutionFinishedDesc
	}
	order := byCreatedDesc
	switch f.Sort {
	case "", ExecutionCreatedDesc:
	case ExecutionCreatedAsc:
		order = "created_at ASC, id ASC"
	case ExecutionFinishedDesc, ExecutionFinishedAsc:
		if f.Finished == nil {
			return ExecutionPage{}, ErrInvalid
		}
		order = "finished_at DESC, id DESC"
		if f.Sort == ExecutionFinishedAsc {
			order = "finished_at ASC, id ASC"
		}
	case ExecutionDurationDesc:
		order = executionDuration + " DESC NULLS LAST, " + byCreatedDesc
	case ExecutionDurationAsc:
		order = executionDuration + " ASC NULLS LAST, " + byCreatedDesc
	default:
		return ExecutionPage{}, ErrInvalid
	}
	query := "SELECT " + executionListColumns + " FROM (" + filtered + ") matches ORDER BY " + order +
		fmt.Sprintf(" LIMIT $%d", len(args)+1)
	scan := func(row scanner) (ExecutionRecord, error) {
		return scanExecution(row)
	}
	if f.Page > 0 {
		page := ExecutionPage{Page: f.Page, Records: []ExecutionRecord{}}
		if f.Anchor == "" {
			err := tx.QueryRowContext(ctx, "SELECT count(*) FROM ("+filtered+") matches", args...).Scan(&page.Total)
			if err != nil {
				return ExecutionPage{}, err
			}
		} else {
			// The anchor is a hint, never an independent lookup outside the filtered scope.
			rank := `SELECT id, row_number() OVER (ORDER BY ` + order + `) AS pos FROM (` + filtered + `) matches`
			bounds := fmt.Sprintf("SELECT count(*), max(pos) FILTER (WHERE id = $%d) FROM (%s) ranked", len(args)+1, rank)
			var pos sql.NullInt64
			if err := tx.QueryRowContext(ctx, bounds, append(args, f.Anchor)...).Scan(&page.Total, &pos); err != nil {
				return ExecutionPage{}, err
			}
			if pos.Valid {
				page.Page = (int(pos.Int64)-1)/f.Limit + 1
			}
		}
		if page.Total == 0 {
			page.Page = 1
			return page, nil
		}
		page.Page = min(page.Page, (page.Total-1)/f.Limit+1)
		rows, err := appendRows(ctx, tx, page.Records, scan, query+fmt.Sprintf(" OFFSET $%d", len(args)+2),
			append(args, f.Limit, (page.Page-1)*f.Limit)...)
		page.Records = rows
		return page, err
	}
	records, err := appendRows(ctx, tx, []ExecutionRecord{}, scan, query, append(args, f.Limit+1)...)
	if err != nil {
		return ExecutionPage{}, err
	}
	page := ExecutionPage{Records: records}
	if len(records) > f.Limit {
		page.Records = records[:f.Limit]
		last := page.Records[f.Limit-1]
		page.NextCursor = fmt.Sprintf("%d:%s", last.CreatedAt.UnixNano(), last.ID)
	}
	return page, nil
}
