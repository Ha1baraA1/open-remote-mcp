package console

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/jobs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
)

// JobService exposes personal job operations and post-commit reconciliation.
type JobService interface {
	UserGet(context.Context, string, string, jobs.ProgressCursor, bool) (jobs.View, error)
	UserCancelForActor(context.Context, store.Actor, string) (store.Job, error)
	Invalidate(context.Context, string, string) error
	InvalidateGrantDevices(context.Context, string, func(string) bool) error
	InvalidateSnapshots(context.Context, []store.Job) error
	RecheckPolicies(context.Context, string, map[string]string) error
	Wake()
}

type jobListResponse struct {
	Jobs       []jobRow `json:"jobs"`
	NextCursor string   `json:"nextCursor,omitempty"`
}

type numberedJobListResponse struct {
	Jobs         []jobRow `json:"jobs"`
	Total        int      `json:"total"`
	Page         int      `json:"page"`
	FinishedFrom string   `json:"finishedFrom,omitempty"`
	FinishedTo   string   `json:"finishedTo,omitempty"`
	Generation   string   `json:"generation,omitempty"`
}

// jobRow intentionally omits raw arguments, token bindings and trace context.
type jobRow struct {
	Mode              store.ExecutionMode      `json:"mode"`
	ID                string                   `json:"id"`
	DeviceID          string                   `json:"deviceId"`
	ToolName          string                   `json:"toolName"`
	TargetSummary     string                   `json:"targetSummary,omitempty"`
	Status            store.JobStatus          `json:"status"`
	GrantID           string                   `json:"grantId"`
	ClientID          string                   `json:"clientId"`
	ClientName        string                   `json:"clientName"`
	OwnerUserID       string                   `json:"ownerUserId"`
	OwnerDisplayName  string                   `json:"ownerDisplayName"`
	ApprovalSource    device.ApprovalSource    `json:"approvalSource,omitempty"`
	Approval          *store.ExecutionApproval `json:"approval,omitempty"`
	CreatedAt         time.Time                `json:"createdAt"`
	ApprovalExpiresAt *time.Time               `json:"approvalExpiresAt,omitempty"`
	ApprovedBy        string                   `json:"approvedBy,omitempty"`
	ApprovedAt        *time.Time               `json:"approvedAt,omitempty"`
	QueuedAt          *time.Time               `json:"queuedAt,omitempty"`
	QueuedExpiresAt   *time.Time               `json:"queuedExpiresAt,omitempty"`
	StartedAt         *time.Time               `json:"startedAt,omitempty"`
	FinishedAt        *time.Time               `json:"finishedAt,omitempty"`
	TimeoutSeconds    int                      `json:"timeoutSeconds,omitempty"`
	ExecMS            *int64                   `json:"execMs,omitempty"`
	ErrorCode         string                   `json:"errorCode,omitempty"`
	ExitCode          *int                     `json:"exitCode,omitempty"`
	*syncMetadata
}

type syncMetadata struct {
	AuthType      string `json:"authType"`
	RequestID     string `json:"requestId"`
	OutcomeSource string `json:"outcomeSource"`
	OutcomeReason string `json:"outcomeReason"`
	IsError       bool   `json:"isError"`
	Truncated     bool   `json:"truncated"`
	Redacted      bool   `json:"redacted"`
	DurationMS    int64  `json:"durationMs"`
}

func jobExecution(j store.Job) store.ExecutionRecord {
	return store.ExecutionRecord{
		Mode: store.ExecutionAsync, ID: j.ID, OwnerUserID: j.OwnerUserID, DeviceID: j.DeviceID, ToolName: j.ToolName,
		TargetSummary: j.TargetSummary,
		Status:        j.Status, GrantID: j.GrantID, ClientID: j.ClientID, CreatedAt: j.CreatedAt, ApprovalSource: j.ApprovalSource,
		ApprovalExpiresAt: j.ApprovalExpiresAt, ApprovedBy: j.ApprovedBy, ApprovedAt: j.ApprovedAt,
		QueuedAt: j.QueuedAt, QueuedExpiresAt: j.QueuedExpiresAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt,
		TimeoutSeconds: j.TimeoutSeconds, ExecMS: j.ExecMS, ErrorCode: j.ErrorCode, ExitCode: j.ExitCode,
	}
}

func consoleExecution(j store.ExecutionRecord, ownerDisplayName, clientName string) jobRow {
	row := jobRow{
		Mode: j.Mode, ID: j.ID, DeviceID: j.DeviceID, ToolName: j.ToolName, TargetSummary: j.TargetSummary, Status: j.Status,
		GrantID: j.GrantID, ClientID: j.ClientID, ClientName: cmp.Or(clientName, j.ClientID),
		OwnerUserID: j.OwnerUserID, OwnerDisplayName: ownerDisplayName,
		ApprovalSource: j.ApprovalSource, CreatedAt: j.CreatedAt,
		ApprovalExpiresAt: j.ApprovalExpiresAt, ApprovedBy: j.ApprovedBy, ApprovedAt: j.ApprovedAt,
		QueuedAt: j.QueuedAt, QueuedExpiresAt: j.QueuedExpiresAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt,
		TimeoutSeconds: j.TimeoutSeconds, ExecMS: j.ExecMS, ErrorCode: j.ErrorCode, ExitCode: j.ExitCode,
	}
	if j.Mode == store.ExecutionSync {
		row.syncMetadata = &syncMetadata{
			AuthType: j.AuthType, RequestID: j.RequestID, OutcomeSource: j.OutcomeSource, OutcomeReason: j.OutcomeReason,
			IsError: j.IsError, Truncated: j.Truncated, Redacted: j.Redacted, DurationMS: j.DurationMS,
		}
	}
	return row
}

func queryValues(r *http.Request, allowed ...string) (url.Values, bool) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, false
	}
	for key, entries := range values {
		if !slices.Contains(allowed, key) || len(entries) != 1 || entries[0] == "" {
			return nil, false
		}
	}
	return values, true
}

// time.Parse accepts extra fractional digits and silently discards sub-nanosecond precision.
var auditTimestamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$`)
var dashboardScopeID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func parseAuditTimestamp(raw string) (time.Time, bool) {
	if !auditTimestamp.MatchString(raw) {
		return time.Time{}, false
	}
	value, err := time.Parse(time.RFC3339Nano, raw)
	return value, err == nil && time.Unix(0, value.UnixNano()).Equal(value)
}

func jobListFilter(query url.Values) (store.ExecutionFilter, bool) {
	filter := store.ExecutionFilter{
		Mode:     cmp.Or(store.ExecutionMode(query.Get("mode")), store.ExecutionAsync),
		DeviceID: query.Get("device"), Limit: 100, Cursor: query.Get("cursor"),
		Query: query.Get("q"), Sort: store.ExecutionSort(query.Get("sort")), Anchor: query.Get("anchor"),
	}
	if raw := query.Get("page"); raw != "" {
		page, err := strconv.Atoi(raw)
		if err != nil || page < 1 {
			return store.ExecutionFilter{}, false
		}
		filter.Page, filter.Limit = page, 20
	}
	if query.Has("finishedFrom") || query.Has("finishedTo") {
		from, fromOK := parseAuditTimestamp(query.Get("finishedFrom"))
		to, toOK := parseAuditTimestamp(query.Get("finishedTo"))
		if !fromOK || !toOK || !query.Has("mode") {
			return store.ExecutionFilter{}, false
		}
		filter.Finished = &store.ExecutionFinishWindow{From: from, To: to}
	}
	switch query.Get("includeHub") {
	case "", "false":
	case "true":
		filter.IncludeHub = true
	default:
		return store.ExecutionFilter{}, false
	}
	if filter.DeviceID != "" && !store.ValidDeviceID(filter.DeviceID) {
		return store.ExecutionFilter{}, false
	}
	if raw := query.Get("status"); raw != "" {
		seen := make(map[store.JobStatus]bool)
		for value := range strings.SplitSeq(raw, ",") {
			status := store.JobStatus(value)
			if seen[status] {
				return store.ExecutionFilter{}, false
			}
			seen[status] = true
			filter.Statuses = append(filter.Statuses, status)
		}
	}
	if raw := query.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil {
			return store.ExecutionFilter{}, false
		}
		filter.Limit = limit
	}
	return filter, true
}

func (s *Server) jobsData(w http.ResponseWriter, r *http.Request) {
	s.executionRecords(w, r, false)
}

func (s *Server) executionRecords(w http.ResponseWriter, r *http.Request, audit bool) {
	keys := []string{"status", "device", "limit", "cursor", "mode", "includeHub", "page", "sort", "q", "anchor"}
	if audit {
		keys = append(keys, "userId", "finishedFrom", "finishedTo", "generation")
	}
	query, queryOK := queryValues(r, keys...)
	filter, filterOK := jobListFilter(query)
	if !queryOK || !filterOK {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if !audit && s.jobs == nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	filter.Audit, filter.OwnerUserID = audit, info.userID
	if audit {
		filter.OwnerUserID = query.Get("userId")
		filter.Generation = query.Get("generation")
		if filter.Generation != "" && (!dashboardScopeID.MatchString(filter.Generation) || !dashboardScopeID.MatchString(filter.OwnerUserID)) {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
	}
	page, err := s.db.ListExecutions(r.Context(), filter)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrInvalid):
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		case errors.Is(err, store.ErrDeviceChanged):
			writeError(w, r, http.StatusConflict, codeDeviceChanged)
		default:
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	clients, err := loadClientNames(r.Context(), s.db, page.Records, func(item store.ExecutionRecord) string { return item.ClientID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	var users map[string]store.User
	if audit {
		users, err = loadUsers(r.Context(), s.db, page.Records, func(item store.ExecutionRecord) string { return item.OwnerUserID })
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
			return
		}
		if filter.OwnerUserID != "" && len(page.Records) != 0 {
			s.audit(r, "audit.jobs", "ok", "owner_user_id", filter.OwnerUserID)
		} else {
			s.audit(r, "audit.jobs", "ok")
		}
	}
	rows := mapRows(page.Records, func(item store.ExecutionRecord) jobRow {
		owner := info.user
		if audit {
			owner = users[item.OwnerUserID].DisplayName
		}
		return consoleExecution(item, owner, clients[item.ClientID])
	})
	if page.Page > 0 {
		writeJSON(w, http.StatusOK, numberedJobListResponse{
			Jobs: rows, Total: page.Total, Page: page.Page,
			FinishedFrom: query.Get("finishedFrom"), FinishedTo: query.Get("finishedTo"),
			Generation: filter.Generation,
		})
		return
	}
	writeJSON(w, http.StatusOK, jobListResponse{Jobs: rows, NextCursor: page.NextCursor})
}

func (s *Server) callData(w http.ResponseWriter, r *http.Request) {
	if _, ok := queryValues(r); !ok {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	id := r.PathValue("id")
	if !store.ValidCallID(id) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if s.jobs == nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	detail, err := s.db.GetToolCall(r.Context(), info.userID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, codeNotFound)
		} else {
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	clients, err := loadClientNames(r.Context(), s.db, []store.ExecutionRecord{detail.Record}, func(item store.ExecutionRecord) string { return item.ClientID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	row := consoleExecution(detail.Record, info.user, clients[detail.Record.ClientID])
	row.Approval, err = s.db.ApprovalForExecution(r.Context(), detail.Record)
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Call   jobRow          `json:"call"`
		Result json.RawMessage `json:"result,omitempty"`
	}{
		Call:   row,
		Result: detail.ResultJSON,
	})
}

func (s *Server) jobData(w http.ResponseWriter, r *http.Request) {
	query, ok := queryValues(r, "since_seq", "stream_generation")
	id := r.PathValue("id")
	cursor := jobs.ProgressCursor{Generation: query.Get("stream_generation")}
	if !ok || !store.ValidJobID(id) || len(cursor.Generation) > 128 {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if raw := query.Get("since_seq"); raw != "" {
		var err error
		cursor.Seq, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || cursor.Seq < 0 {
			writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
			return
		}
	}
	if s.jobs == nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	view, err := s.jobs.UserGet(r.Context(), info.userID, id, cursor, true)
	if err != nil {
		if errors.Is(err, store.ErrConflict) || errors.Is(err, jobs.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, codeNotFound)
		} else {
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	clients, err := loadClientNames(r.Context(), s.db, []store.Job{view.Job}, func(item store.Job) string { return item.ClientID })
	if err != nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	record := jobExecution(view.Job)
	row := consoleExecution(record, info.user, clients[view.Job.ClientID])
	if record.Status.Terminal() || record.ApprovalSource != device.ApprovalNone {
		row.Approval, err = s.db.ApprovalForExecution(r.Context(), record)
		if err != nil {
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
			return
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Job              jobRow          `json:"job"`
		Events           []jobs.Event    `json:"events"`
		EventsTruncated  bool            `json:"eventsTruncated"`
		LastSeq          int64           `json:"lastSeq"`
		StreamGeneration string          `json:"streamGeneration"`
		Result           json.RawMessage `json:"result,omitempty"`
	}{
		Job: row, Events: nonNil(view.Events), EventsTruncated: view.EventsTruncated,
		LastSeq: view.LastSeq, StreamGeneration: view.StreamGeneration, Result: view.Job.ResultJSON,
	})
}

func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request) {
	if !readJSON(w, r, &struct{}{}) {
		return
	}
	id := r.PathValue("id")
	if !store.ValidJobID(id) {
		writeError(w, r, http.StatusBadRequest, codeInvalidRequest)
		return
	}
	if s.jobs == nil {
		writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		return
	}
	info := r.Context().Value(requestKey{}).(requestInfo)
	job, err := s.jobs.UserCancelForActor(r.Context(), s.actor(r), id)
	if err != nil {
		if s.writeActorError(w, r, err) {
			return
		}
		switch {
		case errors.Is(err, jobs.ErrNotFound), errors.Is(err, store.ErrNotFound):
			writeError(w, r, http.StatusNotFound, codeNotFound)
		case errors.Is(err, store.ErrConflict):
			writeError(w, r, http.StatusConflict, codeConflict)
		case errors.Is(err, store.ErrInvalid):
			writeError(w, r, http.StatusForbidden, codeForbidden)
		default:
			writeError(w, r, http.StatusServiceUnavailable, codeActionUnconfirmed)
		}
		return
	}
	s.audit(r, "job.cancel", "ok", "owner_user_id", job.OwnerUserID, "job_id", job.ID, "grant_id", job.GrantID,
		"client_id", job.ClientID, "request_id", job.RequestID, "device_id", job.DeviceID, "tool_name", job.ToolName)
	notice := "job_cancel_unconfirmed"
	if job.Status == store.JobCancelled {
		notice = "job_cancelled"
	} else if job.Status.Terminal() {
		notice = "job_already_finished"
	}
	// Cancellation is already committed; if display-name lookup fails, consoleExecution falls back to ClientID.
	clients, _ := loadClientNames(r.Context(), s.db, []store.Job{job}, func(item store.Job) string { return item.ClientID })
	writeJSON(w, http.StatusOK, struct {
		Job        jobRow `json:"job"`
		NoticeCode string `json:"noticeCode"`
	}{consoleExecution(jobExecution(job), info.user, clients[job.ClientID]), notice})
}
