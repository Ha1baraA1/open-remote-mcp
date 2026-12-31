package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func testCapabilityManifest(name, hash string) device.CapabilityManifest {
	return device.CapabilityManifest{
		Name:              name,
		Summary:           "Read logs from pod",
		ParamsSummary:     []string{"pod"},
		InputSchema:       json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":128}},"required":["pod"],"additionalProperties":false}`),
		MaxTimeoutSeconds: 60,
		ContractHash:      hash,
	}
}

func seedDeviceCapabilities(t *testing.T, db *Store, deviceID string, caps []device.CapabilityManifest) {
	t.Helper()
	raw, err := json.Marshal(caps)
	testutil.NoError(t, err)
	mustExec(t, db.db, `UPDATE devices SET capabilities_json = $1 WHERE id = $2`, string(raw), deviceID)
}

func TestCapabilityJobPreviewBindsDefaultsAndTruncatesOnlyFields(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, input Job) {
		ctx := t.Context()
		m := testCapabilityManifest("logs", strings.Repeat("1", 64))
		m.ParamsSummary = []string{"pod", "token?", "limit?"}
		m.InputSchema = json.RawMessage(`{"type":"object","properties":{"pod":{"type":"string","minLength":1,"maxLength":4096},"token":{"type":"integer","minimum":1,"maximum":900,"default":825},"limit":{"type":"integer","minimum":1,"maximum":9223372036854775807,"default":9223372036854775807}},"required":["pod"],"additionalProperties":false}`)
		seedDeviceCapabilities(t, db, input.DeviceID, []device.CapabilityManifest{m})
		input.ToolName = "cap.logs"
		testutil.NoError(t, db.SetToolPolicies(ctx, input.DeviceID, map[string]string{input.ToolName: "ask"}))
		input.ArgsJSON = json.RawMessage(`{"contract_hash":"` + m.ContractHash + `","arguments":{"pod":"` + strings.Repeat("x", 2048) + `"},"timeout_seconds":10}`)
		job := mustCreateJob(t, db, input, jobOptions())
		for _, budget := range []int{jobPreviewBytes, 255, 64} {
			rows, err := db.PendingJobPreviewsOwned(ctx, budget, input.OwnerUserID)
			testutil.NoError(t, err)
			testutil.Require(t, len(rows) == 1, "missing approval")
			got := rows[0]
			body := string(got.ArgsJSON)
			if got.ArgsTruncated != (budget < 2048) || len(body) > budget || !json.Valid(got.ArgsJSON) || !strings.Contains(body, `"arguments":{`) ||
				!strings.Contains(body, `"timeout_seconds":10`) || strings.Contains(body, "contract_hash") || strings.Contains(body, "825") {
				t.Fatalf("budget=%d truncated=%t preview=%s", budget, got.ArgsTruncated, body)
			}
			if budget > 64 && (!strings.Contains(body, `"limit":9223372036854775807`) || !strings.Contains(body, `"token":"[redacted]"`)) {
				t.Fatalf("missing defaults at budget=%d: %s", budget, body)
			}
		}
		var stored string
		testutil.NoError(t, db.db.QueryRowContext(ctx, "SELECT args_json FROM tool_jobs WHERE job_id = $1", job.ID).Scan(&stored))
		testutil.Require(t, stored == string(input.ArgsJSON), "preview altered execution arguments")
	})
}

func TestCapabilityJobPreviewPersistsTruncation(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, input Job) {
		ctx := t.Context()
		m := testCapabilityManifest("logs", strings.Repeat("1", 64))
		properties := make(map[string]json.RawMessage)
		values := make(map[string]string)
		m.ParamsSummary = nil
		for i := range device.MaxCapabilityParams {
			key := string(rune('a' + i))
			m.ParamsSummary = append(m.ParamsSummary, key+"?")
			properties[key] = json.RawMessage(`{"type":"string","minLength":1,"maxLength":4096}`)
			values[key] = strings.Repeat(key, 4096)
		}
		var err error
		m.InputSchema, err = json.Marshal(map[string]any{"type": "object", "properties": properties, "additionalProperties": false})
		testutil.NoError(t, err)
		seedDeviceCapabilities(t, db, input.DeviceID, []device.CapabilityManifest{m})
		input.ToolName = "cap.logs"
		testutil.NoError(t, db.SetToolPolicies(ctx, input.DeviceID, map[string]string{input.ToolName: "ask"}))
		input.ArgsJSON, err = json.Marshal(map[string]any{"contract_hash": m.ContractHash, "arguments": values})
		testutil.NoError(t, err)
		job := mustCreateJob(t, db, input, jobOptions())
		var stored string
		testutil.NoError(t, db.db.QueryRowContext(ctx, "SELECT args_preview_json FROM tool_jobs WHERE job_id = $1", job.ID).Scan(&stored))
		if len(stored) > jobPreviewBytes || strings.Contains(stored, m.ContractHash) || strings.Contains(stored, "contract_hash") {
			t.Fatalf("unsafe stored preview of %d bytes", len(stored))
		}
		rows, err := db.PendingJobPreviewsOwned(ctx, jobPreviewBytes, input.OwnerUserID)
		testutil.NoError(t, err)
		testutil.Require(t, len(rows) == 1 && rows[0].ArgsTruncated, "lost precomputed truncation marker")
		var view struct {
			Arguments map[string]string `json:"arguments"`
		}
		testutil.NoError(t, json.Unmarshal(rows[0].ArgsJSON, &view))
		if view.Arguments["a"] != values["a"] || strings.Contains(string(rows[0].ArgsJSON), `"truncated":`) {
			t.Fatal("truncated preview lost the argument map or leaked storage metadata")
		}
	})
}

func TestCreateJobRejectsStaleCapabilityContractHash(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		hashV1 := strings.Repeat("1", 64)
		hashV2 := strings.Repeat("2", 64)
		capV1 := testCapabilityManifest("k3s_logs", hashV1)
		capV2 := testCapabilityManifest("k3s_logs", hashV2)
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{capV1})
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{"cap.k3s_logs": "allow"}))

		makeInput := func(args string) Job {
			j := base
			j.ToolName = "cap.k3s_logs"
			j.ArgsJSON = json.RawMessage(args)
			return j
		}

		// Offline submissions with missing, malformed, or stale contract_hash must fail closed before insert.
		for _, tc := range []struct {
			name string
			args string
		}{
			{"missing hash", `{"arguments":{"pod":"api-0"}}`},
			{"malformed hash", `{"contract_hash":"not-a-sha256","arguments":{"pod":"api-0"}}`},
			{"stale hash", `{"contract_hash":"` + hashV2 + `","arguments":{"pod":"api-0"}}`},
		} {
			t.Run("offline/"+tc.name, func(t *testing.T) {
				_, decision, err := db.CreateJob(ctx, makeInput(tc.args), jobOptions())
				if !errors.Is(err, ErrDenied) || decision.Mode != device.ModeDeny || decision.DenyReason != device.ApprovalContextChanged {
					t.Fatalf("CreateJob = (%+v, %v), want ErrDenied/%s", decision, err, device.ApprovalContextChanged)
				}
			})
		}

		// Online submission where live capability manifest drifted from DB manifest must also fail closed.
		onlineStaleOpt := jobOptions()
		onlineStaleOpt.TargetInfo = device.Info{
			ID:                  base.DeviceID,
			Online:              true,
			CapabilityManifests: []device.CapabilityManifest{capV2},
		}
		_, decision, err := db.CreateJob(ctx, makeInput(`{"contract_hash":"`+hashV1+`","arguments":{"pod":"api-0"}}`), onlineStaleOpt)
		if !errors.Is(err, ErrDenied) || decision.Mode != device.ModeDeny || decision.DenyReason != device.ApprovalContextChanged {
			t.Fatalf("online drifted CreateJob = (%+v, %v), want ErrDenied/%s", decision, err, device.ApprovalContextChanged)
		}

		// No rejected submission may persist a job row.
		var count int
		testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tool_jobs`).Scan(&count))
		testutil.Requiref(t, count == 0, "rejected capability jobs persisted %d rows", count)

		// Matching offline and online hashes succeed.
		validArgs := `{"contract_hash":"` + hashV1 + `","arguments":{"pod":"api-0"}}`
		offlineJob := mustCreateJob(t, db, makeInput(validArgs), jobOptions())
		testutil.Requiref(t, offlineJob.Status == JobQueued && offlineJob.CapabilityContractHash == hashV1, "offline job = %+v", offlineJob)

		onlineOpt := jobOptions()
		onlineOpt.TargetInfo = device.Info{
			ID:                  base.DeviceID,
			Online:              true,
			CapabilityManifests: []device.CapabilityManifest{capV1},
		}
		onlineJob := mustCreateJob(t, db, makeInput(validArgs), onlineOpt)
		testutil.Requiref(t, onlineJob.Status == JobQueued && onlineJob.CapabilityContractHash == hashV1, "online job = %+v", onlineJob)
	})
}

func TestCompleteJobPreservesAllowModeCapabilityApprovalContextChanged(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		hashV1 := strings.Repeat("a", 64)
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{testCapabilityManifest("k3s_logs", hashV1)})
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{"cap.k3s_logs": "allow"}))

		capInput := base
		capInput.ToolName = "cap.k3s_logs"
		capInput.ArgsJSON = json.RawMessage(`{"contract_hash":"` + hashV1 + `","arguments":{"pod":"api-0"}}`)
		capJob := mustCreateJob(t, db, capInput, jobOptions())
		startedCap, err := db.StartJob(ctx, capJob.ID, capJob.DeviceID, 2)
		testutil.NoError(t, err)
		testutil.Requiref(t, startedCap.ApprovalSource == device.ApprovalNone, "expected allow-mode approval source, got %q", startedCap.ApprovalSource)

		capCompletion := completionForJob(startedCap, JobDenied, json.RawMessage(`{"error":"binary changed","status":"approval_context_changed"}`))
		capCompletion.IsError = true
		capCompletion.ErrorCode = device.ApprovalContextChanged
		finishedCap, changed, err := db.CompleteJob(ctx, startedCap.ID, capCompletion)
		testutil.Requiref(t, err == nil && changed, "CompleteJob cap changed=%v err=%v", changed, err)
		if finishedCap.Status != JobDenied || finishedCap.ErrorCode != device.ApprovalContextChanged {
			t.Fatalf("allow-mode capability completion = (%s, %q), want (%s, %q)", finishedCap.Status, finishedCap.ErrorCode, JobDenied, device.ApprovalContextChanged)
		}

		// Built-in allow-mode tool without approval still downgrades ApprovalContextChanged to tool_error.
		builtinJob := mustCreateJob(t, db, base, jobOptions())
		startedBuiltin, err := db.StartJob(ctx, builtinJob.ID, builtinJob.DeviceID, 2)
		testutil.NoError(t, err)
		builtinCompletion := completionForJob(startedBuiltin, JobDenied, json.RawMessage(`{"error":"unexpected","status":"approval_context_changed"}`))
		builtinCompletion.IsError = true
		builtinCompletion.ErrorCode = device.ApprovalContextChanged
		finishedBuiltin, changed, err := db.CompleteJob(ctx, startedBuiltin.ID, builtinCompletion)
		testutil.Requiref(t, err == nil && changed, "CompleteJob builtin changed=%v err=%v", changed, err)
		if finishedBuiltin.Status != JobFailed || finishedBuiltin.ErrorCode != device.StatusToolError {
			t.Fatalf("allow-mode builtin completion = (%s, %q), want (%s, %q)", finishedBuiltin.Status, finishedBuiltin.ErrorCode, JobFailed, device.StatusToolError)
		}
	})
}

func TestTerminateUnsentJobAcceptsApprovalContextChanged(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		hashV1 := strings.Repeat("b", 64)
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{testCapabilityManifest("k3s_logs", hashV1)})
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{"cap.k3s_logs": "allow"}))

		capInput := base
		capInput.ToolName = "cap.k3s_logs"
		capInput.ArgsJSON = json.RawMessage(`{"contract_hash":"` + hashV1 + `","arguments":{"pod":"api-0"}}`)
		capJob := mustCreateJob(t, db, capInput, jobOptions())
		started, err := db.StartJob(ctx, capJob.ID, capJob.DeviceID, 1)
		testutil.NoError(t, err)

		term := terminationForJob(started, JobDenied, device.ApprovalContextChanged)
		term.Unsent = true
		finished, changed, err := db.TerminateJob(ctx, started.ID, term)
		testutil.Requiref(t, err == nil && changed, "TerminateJob unsent changed=%v err=%v", changed, err)
		if finished.Status != JobDenied || finished.ErrorCode != device.ApprovalContextChanged || finished.StartedAt != nil || finished.FinishedAt == nil {
			t.Fatalf("unsent approval_context_changed termination = %+v", finished)
		}
	})
}

func TestCreateJobCapabilityIdempotencyAcrossContractRecompileAndRemoval(t *testing.T) {
	withJobFixtures(t, func(t *testing.T, db *Store, base Job) {
		ctx := t.Context()
		hashV1 := strings.Repeat("1", 64)
		hashV2 := strings.Repeat("2", 64)
		capV1 := testCapabilityManifest("k3s_logs", hashV1)
		capV2 := testCapabilityManifest("k3s_logs", hashV2)
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{capV1})
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{"cap.k3s_logs": "allow"}))

		opt := jobOptions()
		opt.IdempotencyKey = "cap-retry-1"
		opt.TargetInfo = device.Info{
			ID:                  base.DeviceID,
			Online:              true,
			CapabilityManifests: []device.CapabilityManifest{capV1},
		}
		makeCapJob := func(hash, inner string, timeout int) Job {
			j := base
			j.ToolName = "cap.k3s_logs"
			j.TimeoutSeconds = timeout
			j.ArgsJSON = json.RawMessage(`{"contract_hash":"` + hash + `",` + inner + `}`)
			return j
		}

		const args = `"arguments":{"pod":"api-0"}`
		original := makeCapJob(hashV1, args, 60)
		first := mustCreateJob(t, db, original, opt)
		if retry := mustCreateJob(t, db, original, opt); retry.ID != first.ID {
			t.Fatalf("retry = %q, want %q", retry.ID, first.ID)
		}
		for name, changed := range map[string]Job{
			"arguments":     makeCapJob(hashV1, `"arguments":{"pod":"api-1"}`, 60),
			"inner timeout": makeCapJob(hashV1, args+`,"timeout_seconds":15`, 60),
			"outer timeout": makeCapJob(hashV1, args, 45),
		} {
			if _, _, err := db.CreateJob(ctx, changed, opt); !errors.Is(err, ErrSubmissionConflict) {
				t.Fatalf("retry with changed %s = %v, want ErrSubmissionConflict", name, err)
			}
		}

		testutil.NoError(t, db.SetPaused(ctx, true))
		if _, _, err := db.CreateJob(ctx, original, opt); !errors.Is(err, ErrPaused) {
			t.Fatalf("paused idempotent retry = %v, want ErrPaused", err)
		}
		testutil.NoError(t, db.SetPaused(ctx, false))
		staleCaller := original
		staleCaller.UserEpoch++
		if _, _, err := db.CreateJob(ctx, staleCaller, opt); !errors.Is(err, ErrDenied) {
			t.Fatalf("stale caller idempotent retry = %v, want ErrDenied", err)
		}
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{"cap.k3s_logs": "deny"}))
		if _, decision, err := db.CreateJob(ctx, original, opt); !errors.Is(err, ErrDenied) || decision.DenyReason != "policy_deny" {
			t.Fatalf("retry under deny = (%+v, %v), want policy_deny", decision, err)
		}
		testutil.NoError(t, db.SetToolPolicies(ctx, base.DeviceID, map[string]string{"cap.k3s_logs": "allow"}))

		// A changed contract alone must conflict. Replaying the old hash must fail at the device gate.
		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{capV2})
		opt.TargetInfo.CapabilityManifests = []device.CapabilityManifest{capV2}
		if _, _, err := db.CreateJob(ctx, makeCapJob(hashV2, args, 60), opt); !errors.Is(err, ErrSubmissionConflict) {
			t.Fatalf("retry with changed contract_hash = %v, want ErrSubmissionConflict", err)
		}
		if _, decision, err := db.CreateJob(ctx, original, opt); !errors.Is(err, ErrDenied) || decision.DenyReason != device.ApprovalContextChanged {
			t.Fatalf("stale contract retry = (%+v, %v), want approval_context_changed", decision, err)
		}

		seedDeviceCapabilities(t, db, base.DeviceID, []device.CapabilityManifest{})
		opt.TargetInfo.CapabilityManifests = nil
		for _, key := range []string{opt.IdempotencyKey, "cap-fresh-after-removal"} {
			opt.IdempotencyKey = key
			if _, _, err := db.CreateJob(ctx, original, opt); !errors.Is(err, ErrDenied) {
				t.Fatalf("submission after removal with key %q = %v, want ErrDenied", key, err)
			}
		}
		var count int
		testutil.NoError(t, db.db.QueryRowContext(ctx, `SELECT count(*) FROM tool_jobs`).Scan(&count))
		if count != 1 {
			t.Fatalf("job count = %d, want 1", count)
		}
	})
}
