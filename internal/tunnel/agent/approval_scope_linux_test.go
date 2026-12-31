package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/tunneltest"
)

func TestApprovalScopeUsesInstalledSnapshotBeforeConfigAcknowledgement(t *testing.T) {
	oldWorkspace, newWorkspace := t.TempDir(), t.TempDir()
	for _, workspace := range []string{oldWorkspace, newWorkspace} {
		testutil.NoError(t, os.WriteFile(filepath.Join(workspace, "fixture.txt"), []byte("test fixture"), 0600))
	}
	files, err := executor.New(executor.Config{Workspace: oldWorkspace}, nil)
	testutil.NoError(t, err)
	t.Cleanup(func() { _ = files.Close() })
	cfg := config.ManagedConfig{Workspace: newWorkspace}.Normalize()
	prepared, err := files.Prepare(executor.Config{Workspace: newWorkspace}, false)
	testutil.NoError(t, err)
	t.Cleanup(prepared.Discard)
	installed, allowAck := make(chan error, 1), make(chan struct{})
	managed := tunneltest.NewManaged(oldWorkspace)
	hooks := testUpdateHooks("pc")
	hooks.Config = &AgentConfigHooks{Current: managed.Current, Apply: func(ctx context.Context, publish proto.ConfigPublish) proto.ConfigAck {
		installed <- prepared.Install()
		select {
		case <-allowAck:
		case <-ctx.Done():
		}
		return managed.Apply(ctx, publish)
	}}
	h := startPipeAgent(t, hooks, files, jobTestLogger(), RunOptions{})
	h.accept()
	h.ack(1)
	h.write(proto.KindConfigSet, "change-workspace", proto.ConfigPublish{
		ConfigVersion: 1, BaseHash: managed.Current().State.ContentHash, ConfigSchema: config.ManagedSchema, ContentHash: cfg.Hash(), Content: cfg,
	})
	testutil.NoError(t, waitSignal(t, h.ctx, installed))

	oldFingerprint := device.CaptureApprovalScope(runtime.GOOS, oldWorkspace, nil).Fingerprint()
	newFingerprint := device.CaptureApprovalScope(runtime.GOOS, newWorkspace, nil).Fingerprint()
	args := json.RawMessage(`{"path":"fixture.txt"}`)
	trace := proto.CallTrace{RequestID: "approval-bound-call", GrantID: "test-grant"}
	h.write(proto.KindToolCall, "stale-tool", proto.ToolCall{
		Name: "read_file", Args: args, Trace: trace, ApprovalFingerprint: oldFingerprint,
	})
	requireApprovalScopeDenied(t, h, proto.KindToolResult, "stale-tool")
	h.write(proto.KindJobStart, "job_stale", proto.JobStart{
		Name: "read_file", Args: args, TimeoutSeconds: 10, Trace: trace, ApprovalFingerprint: oldFingerprint,
	})
	requireApprovalScopeDenied(t, h, proto.KindJobResult, "job_stale")
	h.write(proto.KindJobResultAck, "job_stale", nil)

	close(allowAck)
	if ack := h.read(proto.KindConfigAck, "change-workspace").(*proto.ConfigAck); ack.Result != proto.ConfigOK {
		t.Fatalf("workspace acknowledgement: %+v", ack)
	}
	h.write(proto.KindToolCall, "fresh-tool", proto.ToolCall{
		Name: "read_file", Args: args, Trace: trace, ApprovalFingerprint: newFingerprint,
	})
	if result := h.read(proto.KindToolResult, "fresh-tool").(*proto.ToolResult); result.Result.IsError {
		t.Fatalf("fresh approval failed: %+v", result)
	}
}

func requireApprovalScopeDenied(t *testing.T, h *testHub, kind proto.Kind, id string) {
	t.Helper()
	result := h.read(kind, id).(*proto.ToolResult).Result
	if !result.IsError || result.Meta == nil || result.Meta.Status != device.ApprovalContextChanged {
		t.Fatalf("stale approval: %s %q %+v", kind, id, result)
	}
}
