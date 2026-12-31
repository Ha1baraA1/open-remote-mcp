package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestFileJobBindsRevisionAcrossApprovalAndRetry(t *testing.T) {
	db := postgresTestStore(t)
	input := prepareJobTestStore(t, db)
	input.ToolName = device.ToolWriteFile
	testutil.NoError(t, db.SetToolPolicies(t.Context(), "*", map[string]string{input.ToolName: "ask"}))
	const original = `{"path":"a","if_revision":"r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","content":"x=2"}`
	input.ArgsJSON = json.RawMessage(original)
	opt := jobOptions()
	opt.IdempotencyKey = "retry-file-write"
	job := mustCreateJob(t, db, input, opt)
	if retry := mustCreateJob(t, db, input, opt); retry.ID != job.ID {
		t.Fatal("retry created a second approval")
	}
	input.ArgsJSON = json.RawMessage(strings.Replace(original, "r1.A", "r1.B", 1))
	if _, _, err := db.CreateJob(t.Context(), input, opt); !errors.Is(err, ErrSubmissionConflict) {
		t.Fatalf("changed file revision reused a submission key: %v", err)
	}
	previews, err := db.PendingJobPreviewsOwned(t.Context(), 1024, input.OwnerUserID)
	testutil.NoError(t, err)
	if len(previews) != 1 || previews[0].ArgsTruncated ||
		string(previews[0].ArgsJSON) != `{"condition":"if_revision","content":"x=2","path":"a"}` {
		t.Fatal("approval should show the condition without the revision")
	}
	mustApproveJob(t, db, job)
	started, err := db.StartJob(t.Context(), job.ID, job.DeviceID, 1)
	testutil.NoError(t, err)
	if string(started.ArgsJSON) != original {
		t.Fatal("dispatch did not preserve the approved file revision")
	}
}

func TestFileJobPreviewFitsAfterProjectingRevision(t *testing.T) {
	db := postgresTestStore(t)
	input := prepareJobTestStore(t, db)
	input.ToolName = device.ToolEditFile
	testutil.NoError(t, db.SetToolPolicies(t.Context(), "*", map[string]string{input.ToolName: "ask"}))
	const prefix = `{"condition":"if_revision","edits":[{"old_text":"a","new_text":"`
	const suffix = `"}],"path":"a"}`
	want := prefix + strings.Repeat("<", jobPreviewBytes-len(prefix)-len(suffix)) + suffix
	original := strings.Replace(want, `"condition":"if_revision"`, `"if_revision":"r1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`, 1)
	input.ArgsJSON = json.RawMessage(original)
	job := mustCreateJob(t, db, input, jobOptions())
	for _, budget := range []int{jobPreviewBytes, jobPreviewBytes - 1} {
		rows, err := db.PendingJobPreviewsOwned(t.Context(), budget, input.OwnerUserID)
		testutil.NoError(t, err)
		testutil.Require(t, len(rows) == 1, "missing file approval")
		row := rows[0]
		if budget == jobPreviewBytes {
			testutil.Require(t, !row.ArgsTruncated && string(row.ArgsJSON) == want, "complete file preview should fit exactly")
		} else {
			testutil.Require(t, row.ArgsTruncated && len(row.ArgsJSON) <= budget && !strings.Contains(string(row.ArgsJSON), "r1."), "invalid bounded file preview")
		}
	}
	mustApproveJob(t, db, job)
	started, err := db.StartJob(t.Context(), job.ID, job.DeviceID, 1)
	testutil.NoError(t, err)
	testutil.Require(t, string(started.ArgsJSON) == original, "preview changed the approved edits")
}
