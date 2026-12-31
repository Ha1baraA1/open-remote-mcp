//go:build linux || windows || darwin

package mcpserver

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/executor"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/oauth"
	"github.com/Ha1baraA1/open-remote-mcp/internal/store/storetest"
	"github.com/Ha1baraA1/open-remote-mcp/internal/terminal"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
)

func TestToolsListDeduplicatedDeviceParamAndCleanDescriptions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	db := storetest.Open(t)
	router := &testRouter{}
	auth := testAuthenticator{identity: oauth.Identity{
		UserID: "user-1", UserEpoch: 1, ClientID: "client-1", GrantID: "grant-1", AuthType: "oauth",
		DeviceScope: device.AllDevicesScope(),
	}}
	tools := append(executor.Tools(), terminal.Tools()...)
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, tools, slog.New(slog.DiscardHandler), nil)
	testutil.NoError(t, err)

	session := newHTTPTestMCP(t, handler, "token", "2025-11-25")
	listed, err := session.ListTools(ctx, nil)
	testutil.NoError(t, err)
	raw, err := json.Marshal(listed.Tools)
	testutil.NoError(t, err)
	body := string(raw)

	if strings.Contains(body, "Requires an updated Agent.") {
		t.Fatalf("stale Agent compatibility suffix leaked into tools/list: %s", body)
	}
	if strings.Contains(body, "conversation or its summary") {
		t.Fatalf("handshake deviceContextGuidance should not be repeated inside tools/list: %s", body)
	}
	// New registers run_capability alongside the caller-supplied device tools.
	if count := strings.Count(body, RoutedDeviceParamDescription); count != len(tools)+1 {
		t.Fatalf("RoutedDeviceParamDescription occurrences = %d, want %d", count, len(tools)+1)
	}
	// Before deduplication, each routed tool repeated a 341-byte device description
	// (~4,200 bytes extra across 16 routed tools). Keep a ceiling covering the
	// anchored line-range edit_file, exclude glob, list_devices.include_global,
	// and MCP tool annotations.
	const legacyDeviceDescBytes = 341
	saved := len(tools) * (legacyDeviceDescBytes - len(RoutedDeviceParamDescription))
	if saved < 3500 || len(raw) >= 22000 {
		t.Fatalf("tools/list payload = %d bytes (saved %d bytes vs legacy)", len(raw), saved)
	}
}

func TestHandshakeInstructionsBudgetAndJobGuidance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	baseWithHeading := utf8.RuneCountInString(BaseInstructions(true) + GlobalInstructionsHeading)
	if baseWithHeading+limits.RecommendedGlobalInstructionsChars > limits.ClientInitializeInstructionsChars {
		t.Fatalf("handshake base (%d chars) + recommended global (%d chars) exceeds %d-char client budget",
			baseWithHeading, limits.RecommendedGlobalInstructionsChars, limits.ClientInitializeInstructionsChars)
	}

	db := storetest.Open(t)
	router := &testRouter{}
	auth := testAuthenticator{identity: oauth.Identity{
		UserID: "user-1", UserEpoch: 1, ClientID: "client-1", GrantID: "grant-1", AuthType: "oauth",
		DeviceScope: device.AllDevicesScope(),
	}}
	tools := append(executor.Tools(), terminal.Tools()...)
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, tools, slog.New(slog.DiscardHandler), nil, WithJobs(&fakeJobs{maxBytes: 1 << 20}))
	testutil.NoError(t, err)

	session := newHTTPTestMCP(t, handler, "token", "2025-11-25")
	listed, err := session.ListTools(ctx, nil)
	testutil.NoError(t, err)

	descs := make(map[string]string, len(listed.Tools))
	for _, tool := range listed.Tools {
		descs[tool.Name] = tool.Description
	}
	for _, term := range []string{"pending_approval", "approval_expires_at", "get_job", "stop polling", "process groups", "session_start"} {
		if !strings.Contains(descs["submit_job"], term) {
			t.Errorf("submit_job description missing %q: %q", term, descs["submit_job"])
		}
	}
	for _, term := range []string{"process group", "session_start"} {
		if !strings.Contains(descs["run_command"], term) {
			t.Errorf("run_command description missing %q: %q", term, descs["run_command"])
		}
	}
	for _, term := range []string{"wait_seconds", "since_seq", "pending_approval", "approval_expires_at", "stop polling"} {
		if !strings.Contains(descs["get_job"], term) {
			t.Errorf("get_job description missing %q: %q", term, descs["get_job"])
		}
	}
}

func TestToolsListAnnotationsContract(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	db := storetest.Open(t)
	router := &testRouter{}
	auth := testAuthenticator{identity: oauth.Identity{
		UserID: "user-1", UserEpoch: 1, ClientID: "client-1", GrantID: "grant-1", AuthType: "oauth",
		DeviceScope: device.AllDevicesScope(),
	}}
	tools := append(executor.Tools(), terminal.Tools()...)
	handler, err := New("https://mcp.example.test", nil, auth, db, router, router, tools, slog.New(slog.DiscardHandler), nil, WithJobs(&fakeJobs{maxBytes: 1 << 20}))
	testutil.NoError(t, err)

	session := newHTTPTestMCP(t, handler, "token", "2025-11-25")
	listed, err := session.ListTools(ctx, nil)
	testutil.NoError(t, err)

	readOnly := device.ToolAnnotations{ReadOnly: true, Idempotent: true}
	destructiveLocal := device.ToolAnnotations{Destructive: true}
	openWorldAction := device.ToolAnnotations{Destructive: true, OpenWorld: true}
	want := map[string]device.ToolAnnotations{
		"ping":               readOnly,
		"list_devices":       readOnly,
		"get_device_context": readOnly,
		"get_job":            readOnly,
		"list_jobs":          readOnly,
		"read_file":          readOnly,
		"read_image":         readOnly,
		"list_directory":     readOnly,
		"get_file_info":      readOnly,
		"search_files":       readOnly,
		"search_content":     readOnly,
		"session_read":       readOnly,
		"session_list":       readOnly,
		"session_start":      {},
		"write_file":         destructiveLocal,
		"edit_file":          destructiveLocal,
		"move_file":          destructiveLocal,
		"session_kill":       destructiveLocal,
		"cancel_job":         destructiveLocal,
		"run_command":        openWorldAction,
		"session_send":       openWorldAction,
		"run_capability":     openWorldAction,
		"submit_job":         openWorldAction,
	}

	if len(listed.Tools) != len(want) {
		t.Fatalf("tools/list count = %d, want %d", len(listed.Tools), len(want))
	}
	for _, tool := range listed.Tools {
		expected, ok := want[tool.Name]
		if !ok {
			t.Fatalf("unexpected tool %q in tools/list", tool.Name)
		}
		a := tool.Annotations
		if a == nil || a.DestructiveHint == nil || a.OpenWorldHint == nil {
			t.Fatalf("%s missing explicit MCP tool annotations: %+v", tool.Name, a)
		}
		if a.ReadOnlyHint != expected.ReadOnly || *a.DestructiveHint != expected.Destructive ||
			a.IdempotentHint != expected.Idempotent || *a.OpenWorldHint != expected.OpenWorld {
			t.Errorf("%s annotations = {readOnly:%v destructive:%v idempotent:%v openWorld:%v}, want %+v",
				tool.Name, a.ReadOnlyHint, *a.DestructiveHint, a.IdempotentHint, *a.OpenWorldHint, expected)
		}
	}
}
