package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/targetsummary"
)

// UnresolvedCallDevice is outside the device ID alphabet. Empty IDs identify Hub tools.
const UnresolvedCallDevice = "—"

// ToolCall contains the audit metadata, redacted target summary, and bounded result JSON of a completed MCP request.
type ToolCall struct {
	ID, OwnerUserID, DeviceID, ToolName     string
	TargetSummary                           string
	AuthType, GrantID, ClientID, RequestID  string
	OutcomeSource, OutcomeReason, ErrorCode string
	ExitCode                                *int
	IsError, Truncated, Redacted            bool
	DurationMS                              int64
	ResultJSON                              json.RawMessage
	CreatedAt, ExpiresAt                    time.Time
}

type ToolCallDetail struct {
	Record     ExecutionRecord
	ResultJSON json.RawMessage
}

func (s *Store) InsertToolCall(ctx context.Context, call ToolCall) error {
	var result any
	var resultBytes int64
	if raw := call.ResultJSON; len(raw) > 0 {
		if !utf8.Valid(raw) {
			raw = bytes.ToValidUTF8(raw, []byte("\uFFFD"))
		}
		if len(raw) > limits.SyncCallResultBytes || !json.Valid(raw) {
			return ErrInvalid
		}
		result = string(raw)
		resultBytes = int64(len(raw))
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tool_call_history (
		call_id, owner_user_id, device_id, tool_name, target_summary, auth_type, grant_id, client_id, request_id,
		outcome_source, outcome_reason, error_code, exit_code, is_error, truncated, redacted,
		duration_ms, result_json, result_bytes, created_at, expires_at
	) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		call.ID, call.OwnerUserID, call.DeviceID, call.ToolName, targetsummary.Clamp(call.TargetSummary),
		call.AuthType, call.GrantID, call.ClientID, call.RequestID,
		call.OutcomeSource, call.OutcomeReason, call.ErrorCode, call.ExitCode, call.IsError, call.Truncated, call.Redacted,
		call.DurationMS, result, resultBytes, call.CreatedAt.UnixNano(), call.ExpiresAt.UnixNano())
	return err
}

// GetToolCall loads one unexpired owner-scoped sync call with its full target summary and result payload.
func (s *Store) GetToolCall(ctx context.Context, ownerUserID, callID string) (ToolCallDetail, error) {
	if ownerUserID == "" || !ValidCallID(callID) {
		return ToolCallDetail{}, ErrInvalid
	}
	var rawResult sql.NullString
	query := `SELECT 'sync', call_id AS id, owner_user_id, device_id, tool_name, target_summary,
		grant_id, client_id, error_code, ` + syncStatus + ` AS status, created_at, exit_code,
		'', '', NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL,
		auth_type, request_id, outcome_source, outcome_reason, is_error, truncated, redacted, duration_ms,
		result_json
		FROM tool_call_history c
		WHERE call_id = $1 AND owner_user_id = $2 AND expires_at > $3`
	record, err := scanExecution(s.db.QueryRowContext(ctx, query, callID, ownerUserID, time.Now().UnixNano()), &rawResult)
	if err != nil {
		return ToolCallDetail{}, onNoRows(err, ErrNotFound)
	}
	detail := ToolCallDetail{Record: record}
	if rawResult.Valid {
		detail.ResultJSON = json.RawMessage(rawResult.String)
	}
	return detail, nil
}
