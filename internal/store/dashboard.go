package store

import (
	"context"
	"slices"
	"time"
)

type DashboardDeviceScope struct {
	DeviceID    string `json:"deviceId"`
	OwnerUserID string `json:"ownerUserId"`
	Generation  string `json:"generation"`
}

type DashboardFilter struct {
	Mode       ExecutionMode
	IncludeHub bool
	Devices    bool
	Selected   *DashboardDeviceScope
	From, To   time.Time
	Step       time.Duration // Zero for process metrics with no historical query.
}

type DashboardRegistration struct {
	Device
	OwnerDisplayName string
}

type DashboardSnapshot struct {
	Devices       []DashboardRegistration
	RetentionDays int
	Outcomes      []DashboardOutcome
}

// DashboardOutcome aggregates one result class, either per tool, auth type and
// bucket (Registration == nil) or across the whole window for a device. An empty
// registration denotes a Hub call or a record with no current owner binding.
type DashboardOutcome struct {
	Registration   *string
	Bucket         int
	ToolName       string
	AuthType       string
	Hub            bool
	Status         JobStatus
	Source, Reason string
	ErrorCode      string
	Calls          int64
	Truncated      int64
	ToolP95MS      *float64
	AuthP95MS      *float64
	StatusP95MS    *float64
	ScopeP95MS     *float64
}

// Dashboard reads the device roster, current generation and history under one
// repeatable-read snapshot so a replacement cannot inherit an earlier device's calls.
func (s *Store) Dashboard(ctx context.Context, f DashboardFilter) (DashboardSnapshot, error) {
	return readSnapshot(ctx, s, func(tx readTx) (DashboardSnapshot, error) {
		retention, err := s.executionRetention(ctx, tx)
		if err != nil {
			return DashboardSnapshot{}, err
		}
		devices, err := appendRows(ctx, tx, nil, func(row scanner) (DashboardRegistration, error) {
			var d DashboardRegistration
			var created int64
			err := row.Scan(&d.ID, &d.OwnerUserID, &d.TokenHash, &d.Enabled, &d.Generation, &created, &d.OwnerDisplayName)
			d.CreatedAt = time.Unix(0, created).UTC()
			return d, err
		}, `SELECT d.id, d.owner_user_id, d.token_hash, d.enabled, d.generation, d.created_at, u.display_name
			FROM devices d JOIN users u ON u.user_id = d.owner_user_id ORDER BY d.id`)
		if err != nil {
			return DashboardSnapshot{}, err
		}
		result := DashboardSnapshot{Devices: devices, RetentionDays: retention.RetentionDays}
		var registeredAt int64
		if scope := f.Selected; scope != nil {
			i := slices.IndexFunc(devices, func(d DashboardRegistration) bool {
				return d.ID == scope.DeviceID && d.OwnerUserID == scope.OwnerUserID && d.Generation == scope.Generation
			})
			if i < 0 {
				return DashboardSnapshot{}, ErrDeviceChanged
			}
			registeredAt = devices[i].CreatedAt.UnixNano()
		}
		if f.Step != 0 {
			result.Outcomes, err = dashboardHistory(ctx, tx, f, registeredAt)
		}
		return result, err
	})
}

// dashboardHistory counts sync calls by start time and async jobs by the
// same closed finish interval as the admin job drill-down.
// The final bucket includes the upper endpoint; all other buckets are half open.
func dashboardHistory(ctx context.Context, tx readTx, f DashboardFilter, registeredAt int64) ([]DashboardOutcome, error) {
	args := []any{f.From.UnixNano(), f.To.UnixNano(), f.Mode != ExecutionAsync, f.Mode != ExecutionSync,
		f.IncludeHub, f.Step.Nanoseconds(), int(f.To.Sub(f.From) / f.Step)}
	var scope string
	if selected := f.Selected; selected != nil {
		scope = " AND device_id = $8 AND owner_user_id = $9 AND created_at >= $10"
		args = append(args, selected.DeviceID, selected.OwnerUserID, registeredAt)
	}
	// A command may emit escaped NULs, which PostgreSQL's JSON path extraction
	// cannot decode as text. Only the top-level truncation flag leaves the DB.
	query := `WITH executions AS (
		SELECT tool_name, auth_type, device_id = '' AS hub, '' AS status, outcome_source AS source,
			outcome_reason AS reason, '' AS error_code, truncated,
			duration_ms, created_at AS observed_at, device_id, owner_user_id, created_at
		FROM tool_call_history
		WHERE $3 AND created_at BETWEEN $1 AND $2 AND expires_at > $2 AND ($5 OR device_id <> '')` + scope + `
		UNION ALL
		SELECT tool_name, auth_type, FALSE, status, '', '', error_code,
			replace(result_json, '\u0000', '\uFFFD')::json #>> '{meta,truncated}' = 'true',
			exec_ms, finished_at, device_id, owner_user_id, created_at
		FROM tool_jobs
		WHERE $4 AND finished_at BETWEEN $1 AND $2 AND expires_at > $2 AND status IN (` + terminalJobStatuses + `)` + scope + `
	), outcomes AS (
		SELECT tool_name, auth_type, hub, status, source, reason, error_code,
			least((observed_at - $1) / $6::bigint, $7::bigint - 1) AS bucket,
			count(*) AS calls, count(*) FILTER (WHERE truncated) AS truncated
		FROM executions
		GROUP BY tool_name, auth_type, hub, status, source, reason, error_code, bucket
	), timings AS (
		SELECT tool_name, auth_type, status, percentile_disc(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95
		FROM executions WHERE duration_ms IS NOT NULL
		GROUP BY GROUPING SETS ((tool_name), (auth_type), (status), ())
	)
	SELECT o.bucket, o.tool_name, o.auth_type, o.hub, o.status, o.source, o.reason, o.error_code, o.calls, o.truncated,
		t.p95, a.p95, j.p95, overall.p95, NULL::text AS registration
	FROM outcomes o
	LEFT JOIN timings t ON t.tool_name = o.tool_name
	LEFT JOIN timings a ON a.auth_type = o.auth_type
	LEFT JOIN timings j ON o.status <> '' AND j.status = o.status
	JOIN timings overall ON overall.tool_name IS NULL AND overall.auth_type IS NULL AND overall.status IS NULL`
	if f.Devices && f.Selected == nil {
		// Aggregate independently of tool and time so row counts do not grow
		// with the product of devices, tools and buckets.
		query += ` UNION ALL (
			WITH assigned AS (
				SELECT d.id AS registration, e.hub, e.status, e.source, e.reason, e.error_code, e.truncated, e.duration_ms
				FROM executions e LEFT JOIN devices d ON d.id = e.device_id
					AND d.owner_user_id = e.owner_user_id AND e.created_at >= d.created_at
			), device_timings AS (
				SELECT registration, percentile_disc(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95
				FROM assigned WHERE registration IS NOT NULL AND duration_ms IS NOT NULL GROUP BY registration
			)
			SELECT 0, '', '', hub, status, source, reason, error_code, count(*), count(*) FILTER (WHERE truncated),
				NULL, NULL, NULL, p95, coalesce(registration, '')
			FROM assigned LEFT JOIN device_timings USING (registration)
			GROUP BY registration, hub, status, source, reason, error_code, p95
		)`
	}
	return appendRows(ctx, tx, nil, func(row scanner) (DashboardOutcome, error) {
		var item DashboardOutcome
		err := row.Scan(&item.Bucket, &item.ToolName, &item.AuthType, &item.Hub, &item.Status, &item.Source, &item.Reason,
			&item.ErrorCode, &item.Calls, &item.Truncated, &item.ToolP95MS, &item.AuthP95MS, &item.StatusP95MS, &item.ScopeP95MS, &item.Registration)
		return item, err
	}, query, args...)
}
