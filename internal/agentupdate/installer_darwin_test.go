//go:build darwin

package agentupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func init() {
	if len(os.Args) == 2 && os.Args[1] == "-build-info" {
		if os.Getenv("AGENT_VERSION_TEST_SECRET") != "" {
			os.Exit(2)
		}
		_, _ = fmt.Fprintf(os.Stdout,
			`{"version":"v0.3.1","os":%q,"arch":%q,"variant":%q,"tunnel_proto":1}`+"\n",
			runtime.GOOS, runtime.GOARCH, agentrelease.DefaultVariant)
		os.Exit(0)
	}
}

func testInstallerAt(t *testing.T, dir string) *Installer {
	t.Helper()
	return &Installer{path: filepath.Join(dir, "agent"), statePath: filepath.Join(dir, ".agent.update")}
}

func testWrite(t *testing.T, path, data string) fileID {
	t.Helper()
	testutil.NoError(t, os.WriteFile(path, []byte(data), 0o700))
	var st unix.Stat_t
	testutil.NoError(t, unix.Stat(path, &st))
	return identity(st)
}

func serveDarwinOffer(t *testing.T, inst *Installer, payload []byte, version string, proto int) agentrelease.Offer {
	t.Helper()
	offer := agentrelease.Offer{
		Version: version, TunnelProto: proto, OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: agentrelease.DefaultVariant,
	}
	path := "/" + version + "/" + agentrelease.AssetRelPath(offer.OS, offer.Arch, offer.Variant)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)
	inst.client = server.Client()
	offer.URL = server.URL + path
	offer.SHA256 = fmt.Sprintf("%x", sha256.Sum256(payload))
	offer.Size = int64(len(payload))
	return offer
}

func withEnvOverride(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		if !strings.HasPrefix(entry, prefix) {
			out = append(out, entry)
		}
	}
	return append(out, prefix+value)
}

func TestDarwinSelfUpdateExecAndRollback(t *testing.T) {
	switch os.Getenv("AGENTUPDATE_DARWIN_HELPER_MODE") {
	case "rollback":
		inst, err := New(Options{
			Version:     "v0.3.0",
			Variant:     agentrelease.DefaultVariant,
			TunnelProto: 1,
			// NUL in argv forces syscall.Exec to return EINVAL after atomic rename,
			// exercising full Darwin rollback to the hard-linked previous Mach-O.
			RestartArgs: []string{"agent\x00invalid"},
		})
		testutil.NoError(t, err)
		installed, err := os.Stat(inst.path)
		testutil.NoError(t, err)
		payload, err := os.ReadFile(inst.path)
		testutil.NoError(t, err)

		offer := serveDarwinOffer(t, inst, payload, "v0.3.1", 1)
		activate, discard, err := inst.Prepare(context.Background(), offer)
		testutil.NoError(t, err)
		defer discard()

		data, err := os.ReadFile(filepath.Join(inst.statePath, recordName))
		testutil.NoError(t, err)
		if _, err := readUpdateRecord(bytes.NewReader(data)); err != nil {
			t.Fatalf("readUpdateRecord: %v", err)
		}
		if err := activate(); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("activate() = %v, want EINVAL", err)
		}
		current, err := os.Stat(inst.path)
		if err != nil || !os.SameFile(installed, current) {
			t.Fatalf("rollback did not restore original inode: err=%v", err)
		}
		entries, err := os.ReadDir(inst.statePath)
		if err != nil || len(entries) != 0 {
			t.Fatalf("rollback left state entries: %v, %v", entries, err)
		}
		return

	case "exec-v1":
		exePath, err := os.Executable()
		testutil.NoError(t, err)
		resolvedExe, err := filepath.EvalSymlinks(exePath)
		testutil.NoError(t, err)
		payload, err := os.ReadFile(resolvedExe)
		testutil.NoError(t, err)

		inst, err := New(Options{
			Version:     "v0.3.0",
			Variant:     agentrelease.DefaultVariant,
			TunnelProto: 1,
			RestartArgs: []string{resolvedExe, "-test.run=^TestDarwinSelfUpdateExecAndRollback$", "-test.v"},
			RestartEnv:  withEnvOverride(os.Environ(), "AGENTUPDATE_DARWIN_HELPER_MODE", "exec-v2"),
		})
		testutil.NoError(t, err)
		offer := serveDarwinOffer(t, inst, payload, "v0.3.1", 1)
		activate, discard, err := inst.Prepare(context.Background(), offer)
		testutil.NoError(t, err)
		defer discard()
		t.Fatalf("activate returned instead of syscall.Exec: %v", activate())

	case "exec-v2":
		inst, err := New(Options{
			Version:     "v0.3.1",
			Variant:     agentrelease.DefaultVariant,
			TunnelProto: 1,
			RestartArgs: []string{"agent"},
		})
		testutil.NoError(t, err)
		testutil.NoError(t, inst.Confirm())
		entries, err := os.ReadDir(inst.statePath)
		if err != nil || len(entries) != 0 {
			t.Fatalf("Confirm left state entries: %v, %v", entries, err)
		}
		_, _ = os.Stdout.WriteString("DARWIN_SELF_UPDATE_CONFIRMED\n")
		return

	case "hardlink":
		exePath, err := os.Executable()
		testutil.NoError(t, err)
		resolvedExe, err := filepath.EvalSymlinks(exePath)
		testutil.NoError(t, err)
		testutil.NoError(t, os.Link(resolvedExe, filepath.Join(filepath.Dir(resolvedExe), "extra-link")))
		_, err = New(Options{
			Version:     "v0.3.0",
			Variant:     agentrelease.DefaultVariant,
			TunnelProto: 1,
			RestartArgs: []string{"agent"},
		})
		if !errors.Is(err, hostfs.ErrHardLink) {
			t.Fatalf("New on hard-linked running binary = %v, want ErrHardLink", err)
		}
		return
	}

	exe, err := os.Executable()
	testutil.NoError(t, err)
	binary, err := os.ReadFile(exe)
	testutil.NoError(t, err)

	runSubprocess := func(t *testing.T, mode string) string {
		t.Helper()
		base, err := filepath.EvalSymlinks(t.TempDir())
		testutil.NoError(t, err)
		dir := filepath.Join(base, "install")
		testutil.NoError(t, os.Mkdir(dir, 0o700))
		copyPath := filepath.Join(dir, "agent")
		testutil.NoError(t, os.WriteFile(copyPath, binary, 0o700))

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, copyPath, "-test.run=^TestDarwinSelfUpdateExecAndRollback$", "-test.v")
		cmd.Env = withEnvOverride(os.Environ(), "AGENTUPDATE_DARWIN_HELPER_MODE", mode)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("darwin self-update helper (%s) failed: %v\n%s", mode, err, out)
		}
		return string(out)
	}

	t.Run("rollback restores previous Mach-O on exec failure", func(t *testing.T) {
		_ = runSubprocess(t, "rollback")
	})

	t.Run("in-place Mach-O replacement and syscall.Exec without SIGKILL", func(t *testing.T) {
		out := runSubprocess(t, "exec-v1")
		if !strings.Contains(out, "DARWIN_SELF_UPDATE_CONFIRMED") {
			t.Fatalf("expected DARWIN_SELF_UPDATE_CONFIRMED after syscall.Exec, got:\n%s", out)
		}
	})

	t.Run("hard-linked installed binary is rejected", func(t *testing.T) {
		_ = runSubprocess(t, "hardlink")
	})
}
