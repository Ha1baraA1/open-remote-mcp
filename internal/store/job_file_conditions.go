package store

import (
	"context"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
)

// InvalidFileWriteJobs finds unstarted writes accepted before conditions were
// mandatory. Inspect the original arguments, never the bounded approval preview.
func (s *Store) InvalidFileWriteJobs(ctx context.Context) ([]Job, error) {
	return readSnapshot(ctx, s, func(tx readTx) ([]Job, error) {
		rows, err := tx.QueryContext(ctx, `SELECT `+jobSummaryColumns+`, args_json FROM tool_jobs
			WHERE status IN ('pending_approval', 'queued') AND tool_name IN ($1, $2)`,
			device.ToolWriteFile, device.ToolEditFile)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var invalid []Job
		for rows.Next() {
			var args []byte
			job, err := scanJob(rows, &args)
			if err != nil {
				return nil, err
			}
			if !device.ValidFileWriteCondition(job.ToolName, args) {
				invalid = append(invalid, job)
			}
		}
		return invalid, rows.Err()
	})
}
