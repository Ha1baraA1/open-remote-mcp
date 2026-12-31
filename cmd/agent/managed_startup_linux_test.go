//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/config"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
	"github.com/coder/websocket"
)

func TestManagedStartupUsesSavedWorkspace(t *testing.T) {
	if os.Getenv("TEST_MANAGED_STARTUP_CHILD") == "1" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		args := []string{"-config", os.Getenv("TEST_MANAGED_STARTUP_CONFIG")}
		if os.Getenv("TEST_MANAGED_STARTUP_IGNORE") == "1" {
			args = append(args, "-ignore-managed")
		}
		os.Exit(run(ctx, args, os.Stdout, os.Stderr))
	}
	if os.Geteuid() == 0 {
		t.Skip("Agent rejects root")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	registrations := make(chan *proto.Register, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		kind, frame, err := conn.Read(ctx)
		if err != nil || kind != websocket.MessageText {
			return
		}
		envelope, payload, err := proto.Decode(frame, proto.SideAgent)
		if err == nil && envelope.Type == proto.KindRegister {
			registrations <- payload.(*proto.Register)
		}
		<-ctx.Done()
	}))
	defer func() { cancel(); server.Close() }()

	old := t.TempDir()
	current := t.TempDir()
	startup := config.ManagedConfig{Workspace: old}
	managed := config.ManagedConfig{Workspace: current}.Normalize()
	c := config.AgentConfig{
		DeviceID: "pc", TokenEnv: "AGENT_TOKEN", HubWSURL: "ws" + strings.TrimPrefix(server.URL, "http") + "/agent/connect",
		ManagedConfig: startup,
	}
	data, err := json.Marshal(c)
	testutil.NoError(t, err)
	path, statePath := localConfig(t, string(data))
	raw, err := json.Marshal(map[string]any{
		"version": 1, "device_id": "pc", "config_schema": config.ManagedSchema, "config_version": 1,
		"content_hash": managed.Hash(), "startup_hash": startup.Hash(), "applied_at": time.Now(), "config": managed,
	})
	testutil.NoError(t, err)
	store := testConfigStore(t, statePath)
	testutil.NoError(t, store.Write(t.Context(), nil, raw))
	testutil.NoError(t, os.Remove(old))

	child := func(path string, ignore bool) *exec.Cmd {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestManagedStartupUsesSavedWorkspace$")
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			if strings.HasPrefix(name, "REMOTE_MCP_") || strings.HasPrefix(name, "AGENT_RELEASE_SIGNING_") ||
				name == "AGENT_TOKEN" || strings.HasPrefix(name, "TEST_MANAGED_STARTUP_") {
				continue
			}
			cmd.Env = append(cmd.Env, entry)
		}
		cmd.Env = append(cmd.Env, "TEST_MANAGED_STARTUP_CHILD=1", "TEST_MANAGED_STARTUP_CONFIG="+path,
			"AGENT_TOKEN=abcdefghijklmnopqrstuvwxyz0123456789")
		if ignore {
			cmd.Env = append(cmd.Env, "TEST_MANAGED_STARTUP_IGNORE=1")
		}
		return cmd
	}
	cmd := child(path, false)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	testutil.NoError(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var registration *proto.Register
	select {
	case registration = <-registrations:
	case err := <-done:
		t.Fatalf("Agent exited before registration: %v\n%s", err, &output)
	case <-ctx.Done():
		err := <-done
		t.Fatalf("Agent did not register: %v\n%s", err, &output)
	}
	if registration.Facts.Workspace != current || registration.Config.State.ManagedState != proto.ManagedOK {
		t.Errorf("registration = workspace %q, managed state %q", registration.Facts.Workspace, registration.Config.State.ManagedState)
	}
	status, err := readStatus(path)
	if err != nil || !status.Running || status.Status == nil || status.Status.DeviceID != "pc" {
		t.Errorf("status while running = %+v, %v", status, err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Error(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Agent exit: %v\n%s", err, &output)
	}
	if saved, err := store.Read(); err != nil || !bytes.Equal(saved, raw) {
		t.Fatalf("startup changed saved record: %q, %v", saved, err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"config", "check", "-config", path, "--json", "--skip-token"}, &stdout, &stderr); code != 1 || !strings.Contains(stdout.String(), "no such file or directory") {
		t.Fatalf("config check must still validate startup: %d, stdout %s, stderr %s", code, &stdout, &stderr)
	}
	withoutRecord, _ := localConfig(t, string(data))
	for _, tc := range []struct {
		name, path string
		ignore     bool
	}{
		{"no record", withoutRecord, false},
		{"ignore managed", path, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := child(tc.path, tc.ignore).CombinedOutput()
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 || !bytes.Contains(out, []byte("workspace")) {
				t.Fatalf("expected startup workspace validation failure, got %v: %s", err, out)
			}
		})
	}
}
