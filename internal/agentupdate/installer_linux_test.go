//go:build linux

package agentupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/unix"
)

func TestPrepareActivateRollbackOnExecFailure(t *testing.T) {
	const helperDirEnv = "AGENTUPDATE_ROLLBACK_TEST_DIR"
	if dir := os.Getenv(helperDirEnv); dir != "" {
		executable, err := os.Executable()
		testutil.Requiref(t, err == nil && filepath.Clean(executable) == filepath.Join(dir, "agent"), "unexpected helper executable %q: %v", executable, err)
		testPrepareActivateRollback(t)
		return
	}
	runLinuxInstallerHelper(t, helperDirEnv)
}

func runLinuxInstallerHelper(t *testing.T, env string, phases ...string) {
	t.Helper()
	executable, err := os.Executable()
	testutil.NoError(t, err)
	binary, err := os.ReadFile(executable)
	testutil.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "install")
	testutil.NoError(t, os.Mkdir(dir, 0700))
	copyPath := filepath.Join(dir, "agent")
	testutil.NoError(t, os.WriteFile(copyPath, binary, 0700))
	testutil.NoError(t, os.Chmod(copyPath, 0700))
	timeout := 20 * time.Second
	if len(phases) == 0 {
		timeout = 30 * time.Second
		phases = []string{dir}
	}
	for _, phase := range phases {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		cmd := exec.CommandContext(ctx, copyPath, "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), env+"="+phase)
		output, err := cmd.CombinedOutput()
		cancel()
		testutil.Requiref(t, err == nil, "installer helper (%s) failed: %v\n%s", phase, err, output)
	}
}

func TestInstallationProbeRejectsUntrackedHardLink(t *testing.T) {
	const env = "AGENTUPDATE_HARDLINK_TEST_DIR"
	dir := os.Getenv(env)
	if dir == "" {
		runLinuxInstallerHelper(t, env)
		return
	}
	opts := Options{Version: "v0.3.0", Variant: agentrelease.DefaultVariant, TunnelProto: 1, RestartArgs: []string{"agent"}}
	inst, err := New(opts)
	testutil.NoError(t, err)
	alias := filepath.Join(dir, "second-name")
	testutil.NoError(t, os.Link(filepath.Join(dir, "agent"), alias))
	if _, err := New(opts); !errors.Is(err, hostfs.ErrHardLink) {
		t.Errorf("probe with a second installed name = %v, want hard-link error", err)
	}
	if _, err := os.Stat(inst.statePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("capability probe created update state: %v", err)
	}
	offer, downloads := serveLinuxOffer(t, inst, "v1.2.3", 2)
	activate, discard, err := inst.Prepare(t.Context(), offer)
	if discard != nil {
		discard()
	}
	if activate != nil || !errors.Is(err, hostfs.ErrHardLink) {
		t.Errorf("prepare after the installation gained a second name = %v, want hard-link error", err)
	}
	if downloads.Load() != 0 {
		t.Error("offer was downloaded for a hard-linked installation")
	}
	testutil.NoError(t, os.Remove(alias))
	if _, err := New(opts); err != nil {
		t.Fatalf("probe after removing the second name: %v", err)
	}
}

func TestInstallationProbeAllowsRecordedBackupLink(t *testing.T) {
	const env = "AGENTUPDATE_PREVIOUS_LINK_TEST_DIR"
	dir := os.Getenv(env)
	if dir == "" {
		runLinuxInstallerHelper(t, env)
		return
	}
	opts := Options{Version: "v0.3.0", Variant: agentrelease.DefaultVariant, TunnelProto: 1, RestartArgs: []string{"agent"}}
	inst, err := New(opts)
	testutil.NoError(t, err)
	state, err := inst.openLockedState(true)
	testutil.NoError(t, err)
	func() {
		defer state.close()
		record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
		record.Old, err = state.runningIdentity()
		testutil.NoError(t, err)
		record.New = testWrite(t, filepath.Join(inst.statePath, record.candidate()), "new")
		testutil.NoError(t, os.Link(inst.path, filepath.Join(inst.statePath, record.previous())))
		testutil.NoError(t, state.writeRecord(record))
	}()
	reopened, err := New(opts)
	testutil.Requiref(t, err == nil, "probe with a registered previous link: %v", err)
	if err := reopened.Confirm(); err != nil {
		t.Fatalf("confirm interrupted replacement: %v", err)
	}
	if entries, err := os.ReadDir(inst.statePath); err != nil || len(entries) != 0 {
		t.Fatalf("update state after confirmation = %v, %v", entries, err)
	}
}

func serveLinuxOffer(t *testing.T, inst *Installer, version string, proto int) (agentrelease.Offer, *atomic.Int32) {
	t.Helper()
	offer := agentrelease.Offer{
		Version: version, TunnelProto: proto, OS: runtime.GOOS, Arch: runtime.GOARCH, Variant: agentrelease.DefaultVariant,
	}
	payload := []byte(linuxBuildInfoScript(offer))
	path := "/" + version + "/" + agentrelease.AssetRelPath(offer.OS, offer.Arch, offer.Variant)
	var downloads atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		downloads.Add(1)
		_, _ = w.Write(payload)
	}))
	t.Cleanup(server.Close)
	inst.client = server.Client()
	offer.URL = server.URL + path
	offer.SHA256 = fmt.Sprintf("%x", sha256.Sum256(payload))
	offer.Size = int64(len(payload))
	return offer, &downloads
}

func testPrepareActivateRollback(t *testing.T) {
	t.Helper()
	// A NUL in argv makes syscall.Exec fail before replacing the test process.
	inst, err := New(Options{
		Version: "v0.3.0", Variant: agentrelease.DefaultVariant, TunnelProto: 1,
		RestartArgs: []string{"agent\x00invalid"},
	})
	testutil.NoError(t, err)
	installed, err := os.Stat(inst.path)
	testutil.NoError(t, err)
	offer, _ := serveLinuxOffer(t, inst, "v0.3.1", 1)
	activate, discard, err := inst.Prepare(context.Background(), offer)
	testutil.NoError(t, err)
	defer discard()
	if current, err := os.Stat(inst.path); err != nil || !os.SameFile(installed, current) {
		t.Fatalf("Prepare changed the installed executable: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(inst.statePath, recordName))
	testutil.NoError(t, err)
	record, err := readUpdateRecord(bytes.NewReader(data))
	testutil.NoError(t, err)
	if data, err := os.ReadFile(filepath.Join(inst.statePath, record.candidate())); err != nil || string(data) != linuxBuildInfoScript(offer) {
		t.Fatalf("staged release = %q, %v", data, err)
	}
	if state, err := inst.openLockedState(false); err == nil {
		state.close()
		t.Fatal("prepared update did not hold its lock")
	} else if !errors.Is(err, unix.EWOULDBLOCK) {
		t.Fatalf("unexpected error checking the update lock: %v", err)
	}
	if err := activate(); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("activation error = %v, want exec failure", err)
	}
	if current, err := os.Stat(inst.path); err != nil || !os.SameFile(installed, current) {
		t.Fatalf("activation did not restore the original executable: %v", err)
	}
	if entries, err := os.ReadDir(inst.statePath); err != nil || len(entries) != 0 {
		t.Fatalf("rollback left update files: %v, %v", entries, err)
	}
	testutil.Require(t, activate() != nil, "reused a consumed update preparation")
	for range 2 {
		if err := inst.Confirm(); err != nil {
			t.Fatalf("Confirm after rollback: %v", err)
		}
	}
}

func linuxBuildInfoScript(offer agentrelease.Offer) string {
	return "#!/bin/sh\n" +
		"test -z \"$AGENT_VERSION_TEST_SECRET\" || exit 1\n" +
		"test \"$1\" = -build-info || exit 1\n" +
		fmt.Sprintf("printf '%%s\\n' '{\"version\":%q,\"os\":%q,\"arch\":%q,\"variant\":%q,\"tunnel_proto\":%d}'\n",
			offer.Version, offer.OS, offer.Arch, offer.Variant, offer.TunnelProto)
}

func TestBuildInfoDoesNotInheritAgentCredentials(t *testing.T) {
	t.Setenv("AGENT_VERSION_TEST_SECRET", "sensitive")
	path := filepath.Join(t.TempDir(), "candidate")
	offer := agentrelease.Offer{
		Version: "v0.3.1", TunnelProto: 1, OS: runtime.GOOS, Arch: runtime.GOARCH,
		Variant: agentrelease.DefaultVariant,
	}
	testutil.NoError(t, os.WriteFile(path, []byte(linuxBuildInfoScript(offer)), 0700))
	testutil.NoError(t, checkBuildInfo(t.Context(), path, offer, nil, fileID{}))
}

func TestUpdateDirectoryCannotBeSymlink(t *testing.T) {
	inst := testInstaller(t)
	testutil.NoError(t, os.Symlink(t.TempDir(), inst.statePath))
	if state, err := inst.openLockedState(true); err == nil {
		state.close()
		t.Fatal("opened a symlink as update state")
	}
}

func TestCleanPreviousMatchesConfirmedReplacement(t *testing.T) {
	state, inst, record := testReplacement(t)
	inst.version = "v0.3.0"
	testutil.Require(t, inst.cleanPrevious(state, record.New) != nil, "cleaned replacement record with mismatched version")
	inst.version = record.Version
	if err := inst.cleanPrevious(state, record.New); err != nil {
		t.Fatalf("cleanPrevious for matching replacement: %v", err)
	}
	assertRecord(t, state, nil)
}

func TestCleanupAcceptsInterruptedBackupLink(t *testing.T) {
	state, inst := testState(t)
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	record.Old = testWrite(t, inst.path, "old")
	record.New = testWrite(t, filepath.Join(inst.statePath, record.candidate()), "new")
	testutil.NoError(t, os.Link(inst.path, filepath.Join(inst.statePath, record.previous())))
	testutil.NoError(t, state.writeRecord(record))
	if err := inst.cleanPrevious(state, record.Old); err != nil {
		t.Fatalf("clean interrupted activation: %v", err)
	}
	installed, err := verifyAt(state.dir, filepath.Base(inst.path), record.Old)
	testutil.Requiref(t, err == nil && installed.Nlink == 1, "old executable changed after cleanup: %v", err)
	assertRecord(t, state, nil)
}

func TestOrphanCleanupPreflightsBothRecordedFiles(t *testing.T) {
	for _, change := range []string{"none", "candidate", "previous"} {
		t.Run(change, func(t *testing.T) {
			state, inst := testState(t)
			var log bytes.Buffer
			inst.log = slog.New(slog.NewTextHandler(&log, nil))
			record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
			candidate := filepath.Join(inst.statePath, record.candidate())
			previous := filepath.Join(inst.statePath, record.previous())
			record.New = testWrite(t, candidate, "candidate")
			record.Old = testWrite(t, previous, "previous")
			current := testWrite(t, inst.path, "externally reinstalled")
			testutil.NoError(t, state.writeRecord(record))
			for label, filename := range map[string]string{"candidate": candidate, "previous": previous} {
				if change == label {
					testutil.NoError(t, os.Rename(filename, filename+".moved"))
					testWrite(t, filename, "different "+label)
				}
			}
			err := inst.cleanPrevious(state, current)
			if change == "none" {
				if err != nil || !strings.Contains(log.String(), "retired stale Agent update transaction") {
					t.Fatalf("orphan cleanup error = %v, log = %q", err, log.String())
				}
				for _, filename := range []string{candidate, previous, filepath.Join(inst.statePath, recordName)} {
					if _, err := os.Lstat(filename); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("orphan file %s was not removed: %v", filepath.Base(filename), err)
					}
				}
			} else {
				testutil.Require(t, err != nil, "cleaned an orphan with a replaced file")
				for label, filename := range map[string]string{"candidate": candidate, "previous": previous} {
					want := label
					if change == label {
						want = "different " + label
					}
					if content, err := os.ReadFile(filename); err != nil || string(content) != want {
						t.Fatalf("%s content = %q, %v, want %q", label, content, err, want)
					}
				}
				assertRecord(t, state, &record)
			}
			if _, err := verifyAt(state.dir, filepath.Base(inst.path), current); err != nil {
				t.Fatalf("reinstalled executable changed: %v", err)
			}
		})
	}
}

func TestUpdateRecordRejectsHardLink(t *testing.T) {
	state, inst := testState(t)
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	record.Old = testWrite(t, inst.path, "old")
	record.New = testWrite(t, filepath.Join(inst.statePath, record.candidate()), "new")
	testutil.NoError(t, state.writeRecord(record))
	testutil.NoError(t, os.Link(filepath.Join(inst.statePath, recordName), filepath.Join(inst.statePath, "alias")))
	if _, err := state.readRecord(); err == nil {
		t.Fatal("read a hard-linked update record")
	}
}

func TestUpdateRecordPublicationPreservesExistingTransaction(t *testing.T) {
	state, inst := testState(t)
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	record.Old = testWrite(t, inst.path, "old")
	record.New = testWrite(t, filepath.Join(inst.statePath, record.candidate()), "new")
	testutil.NoError(t, state.writeRecord(record))
	next := record
	next.Nonce = "fedcba9876543210fedcba9876543210"
	next.Version = "v0.3.2"
	if err := state.writeRecord(next); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second publication = %v, want an existing transaction error", err)
	}
	assertRecord(t, state, &record)
	if _, err := os.Lstat(filepath.Join(inst.statePath, "record-"+next.Nonce)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed publication left a temporary record: %v", err)
	}
}

func TestRestorePreservesRecordWhenDirectorySyncFails(t *testing.T) {
	state, inst, record := testReplacement(t)

	fd, err := unix.Open(filepath.Dir(inst.path), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	testutil.NoError(t, err)
	pathOnly := os.NewFile(uintptr(fd), filepath.Dir(inst.path))
	if err := state.dir.Close(); err != nil {
		pathOnly.Close()
		t.Fatal(err)
	}
	state.dir = pathOnly
	if err := state.rollback(record); !errors.Is(err, unix.EBADF) {
		t.Fatalf("restore error = %v, want directory sync failure", err)
	}
	if _, err := verifyAt(state.dir, filepath.Base(inst.path), record.Old); err != nil {
		t.Fatalf("old executable not restored: %v", err)
	}
	assertRecord(t, state, &record)
}

func testInstallerAt(t *testing.T, dir string) *Installer {
	t.Helper()
	return &Installer{path: filepath.Join(dir, "agent"), statePath: filepath.Join(dir, ".agent.update")}
}

func testWrite(t *testing.T, path, data string) fileID {
	t.Helper()
	testutil.NoError(t, os.WriteFile(path, []byte(data), 0700))
	var st unix.Stat_t
	testutil.NoError(t, unix.Stat(path, &st))
	return identity(st)
}
