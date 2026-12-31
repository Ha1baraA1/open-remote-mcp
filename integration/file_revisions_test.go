package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func (f *productJobFixture) checkFileRevisions(t *testing.T) {
	const path = "revision.txt"
	file := filepath.Join(f.workspace, path)
	testutil.NoError(t, os.WriteFile(file, []byte("x=1\n"), 0600))
	a := assertContent(t, f.client, f.base, f.access, "agent1", path, "x=1\n")
	b := assertContent(t, f.client, f.base, f.otherAccess, "agent1", path, "x=1\n")
	testutil.Require(t, a != b, "two grants received the same file revision")
	expectToolFailure(t, f.client, f.base, f.access, 40, "write_file", map[string]any{
		"device": "agent1", "path": path, "content": "blind",
	}, "invalid")
	expectToolFailure(t, f.client, f.base, f.access, 41, "submit_job", map[string]any{
		"device": "agent1", "tool": "edit_file", "arguments": map[string]any{"path": path, "old_text": "x=1", "new_text": "x=2"},
	}, "invalid")
	expectToolFailure(t, f.client, f.base, f.access, 42, "write_file", map[string]any{
		"device": "agent1", "path": path, "content": "foreign", "if_revision": b,
	}, "file_changed")

	// Both approval paths must keep the version that was reviewed.
	putConsolePolicy(t, f.client, f.consoleBase, "agent1", "edit_file", "ask", proxyConsoleHeaders(false))
	defer putConsolePolicy(t, f.client, f.consoleBase, "agent1", "edit_file", "", proxyConsoleHeaders(true))
	syncEdit := startToolCall(t.Context(), f.client, f.base, f.otherAccess, 43, "edit_file", map[string]any{
		"device": "agent1", "path": path, "old_text": "x=1", "new_text": "x=3", "if_revision": b,
	})
	var queue approvalQueue
	waitFor(t, f.hub, func() bool {
		readConsoleJSON(t, f.client, f.consoleBase, "/api/approvals", &queue)
		return len(queue.Approvals) == 1 && queue.Approvals[0].ToolName == "edit_file"
	})
	syncID := queue.Approvals[0].ID
	edit := map[string]any{"path": path, "old_text": "x=1", "new_text": "x=2", "if_revision": a}
	submission := map[string]any{"device": "agent1", "tool": "edit_file", "arguments": edit, "idempotency_key": "edit-baseline"}
	id := submitPendingJob(t, f.client, f.base, f.access, 44, submission)
	winner, err := callTool(t.Context(), f.client, f.base, f.access, 45, "write_file", map[string]any{
		"device": "agent1", "path": path, "if_revision": a, "content": "x=10\n",
	})
	testutil.NoError(t, err)
	var committed struct {
		FileRevision string `json:"file_revision"`
	}
	testutil.NoError(t, json.Unmarshal(winner.Structured, &committed))
	testutil.Requiref(t, !winner.IsError && committed.FileRevision != "" && committed.FileRevision != a, "overwrite: %s", winner.Structured)
	testutil.Require(t, submitPendingJob(t, f.client, f.base, f.access, 46, submission) == id, "retry duplicated the approval")
	edit["if_revision"] = committed.FileRevision
	expectToolFailure(t, f.client, f.base, f.access, 47, "submit_job", submission, "conflict")

	fileDispatched := func(access string) bool {
		t.Helper()
		result, err := callTool(t.Context(), f.client, f.base, access, 48, "get_device_context", map[string]any{"device": "agent1"})
		testutil.NoError(t, err)
		testutil.Requiref(t, !result.IsError, "get_device_context: %s", result.Structured)
		var context struct {
			Activity struct {
				File time.Time `json:"last_file_dispatch_at"`
			}
		}
		testutil.NoError(t, json.Unmarshal(result.Structured, &context))
		return !context.Activity.File.IsZero()
	}
	testutil.Require(t, fileDispatched(f.access) && !fileDispatched(f.otherAccess), "a pending edit or another grant counted as file activity")
	for _, approvalID := range []string{syncID, id} {
		expectConsoleJSON(t, f.client, http.MethodPost, f.consoleBase, "/api/approvals/"+approvalID+"/resolve",
			map[string]string{"decision": "approve"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	}
	outcome := <-syncEdit
	testutil.NoError(t, outcome.err)
	var failure toolFailure
	testutil.NoError(t, json.Unmarshal(outcome.result.Structured, &failure))
	testutil.Requiref(t, outcome.result.IsError && failure.Status == "file_changed" &&
		!bytes.Contains(outcome.result.Structured, []byte("file_revision")), "stale sync edit: %s", outcome.result.Structured)
	testutil.Require(t, fileDispatched(f.otherAccess), "a dispatched edit that failed at the Host was not counted")
	job := f.waitStatus(t, id, store.JobFailed).Job
	var stale struct {
		IsError bool `json:"is_error"`
		Value   toolFailure
	}
	testutil.NoError(t, json.Unmarshal(job.ResultJSON, &stale))
	if !job.IsError || job.ErrorCode != "file_changed" || job.ApprovalSource != device.ApprovalHuman ||
		!stale.IsError || stale.Value.Status != "file_changed" || bytes.Contains(job.ResultJSON, []byte("file_revision")) {
		t.Fatalf("stale approved job: %+v, result %s", job, job.ResultJSON)
	}
	summary := callJob(t, f.client, f.base, f.access, 49, "get_job", map[string]any{"job_id": id, "include_result": false}).Job
	testutil.Requiref(t, summary.IsError && summary.ErrorCode == "file_changed" && len(summary.ResultJSON) == 0, "conflict summary: %+v", summary)
	disk, err := os.ReadFile(file)
	testutil.NoError(t, err)
	testutil.Requiref(t, string(disk) == "x=10\n", "a stale draft overwrote the winner: %q", disk)

	// Re-read and submit a new draft under a new key.
	edit["if_revision"] = assertContent(t, f.client, f.base, f.access, "agent1", path, "x=10\n")
	edit["old_text"], edit["new_text"] = "x=10", "x=11"
	submission["idempotency_key"] = "edit-reviewed"
	nextID := submitPendingJob(t, f.client, f.base, f.access, 50, submission)
	expectConsoleJSON(t, f.client, http.MethodPost, f.consoleBase, "/api/approvals/"+nextID+"/resolve",
		map[string]string{"decision": "approve"}, proxyConsoleHeaders(false), http.StatusOK, nil)
	f.waitStatus(t, nextID, store.JobSucceeded)
	var success struct {
		Value struct {
			FileRevision string `json:"file_revision"`
		}
	}
	testutil.NoError(t, json.Unmarshal(f.get(t, nextID, 0).Job.ResultJSON, &success))
	actual := assertContent(t, f.client, f.base, f.access, "agent1", path, "x=11\n")
	testutil.Require(t, success.Value.FileRevision == actual && actual != committed.FileRevision, "persisted edit revision does not identify the committed file")
	create := callJob(t, f.client, f.base, f.access, 51, "submit_job", map[string]any{
		"device": "agent1", "tool": "write_file", "arguments": map[string]any{"path": path, "content": "duplicate", "if_absent": true},
	})
	exists := f.waitStatus(t, create.Job.ID, store.JobFailed).Job
	testutil.Requiref(t, exists.IsError && exists.ErrorCode == "file_exists", "duplicate creation: %+v", exists)
	f.checkRevisionRedaction(t, nextID, path, actual)
}

func (f *productJobFixture) checkRevisionRedaction(t *testing.T, id, path, revision string) {
	const settings = "/api/admin/settings"
	var initial, saved struct {
		Config   config.OutputRedactionConfig `json:"outputRedaction"`
		Revision string                       `json:"outputRedactionRevision"`
	}
	readConsoleJSON(t, f.client, f.consoleBase, settings, &initial)
	cfg := initial.Config
	cfg.Enabled = true
	cfg.Rules = append(cfg.Rules, config.OutputRule{Pattern: `r1\.`, Exceptions: []string{}})
	expectConsoleJSON(t, f.client, http.MethodPatch, f.consoleBase, settings, map[string]any{
		"outputRedaction": cfg, "expectedRevision": initial.Revision,
	}, proxyConsoleHeaders(true), http.StatusOK, &saved)
	defer expectConsoleJSON(t, f.client, http.MethodPatch, f.consoleBase, settings, map[string]any{
		"outputRedaction": initial.Config, "expectedRevision": saved.Revision,
	}, proxyConsoleHeaders(true), http.StatusOK, nil)

	stored := f.get(t, id, 0).Job
	testutil.Require(t, stored.Status == store.JobSucceeded && !stored.IsError, "redaction changed a successful job")
	written, err := callTool(t.Context(), f.client, f.base, f.access, 52, "write_file", map[string]any{
		"device": "agent1", "path": path, "if_revision": revision, "content": "x=12\n",
	})
	testutil.NoError(t, err)
	testutil.Requiref(t, !written.IsError, "redaction changed a successful write: %s", written.Structured)
	for _, raw := range []json.RawMessage{stored.ResultJSON, written.Structured} {
		if bytes.Contains(raw, []byte(`"file_revision"`)) || !bytes.Contains(raw, []byte(`"revision_unavailable":true`)) {
			t.Fatalf("a redaction rule altered the version: %s", raw)
		}
	}
	disk, err := os.ReadFile(filepath.Join(f.workspace, path))
	testutil.NoError(t, err)
	testutil.Requiref(t, string(disk) == "x=12\n", "redacted write changed file content: %q", disk)
}
