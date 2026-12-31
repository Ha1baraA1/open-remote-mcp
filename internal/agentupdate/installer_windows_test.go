//go:build windows

package agentupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "-build-info" {
		if os.Getenv("SYSTEMROOT") == "" {
			os.Exit(1)
		}
		for _, entry := range os.Environ() {
			name, _, ok := strings.Cut(entry, "=")
			if !ok || !strings.EqualFold(name, "SYSTEMROOT") {
				os.Exit(1)
			}
		}
		fmt.Printf("{\"version\":\"v0.3.1\",\"os\":\"windows\",\"arch\":%q,\"variant\":\"standard\",\"tunnel_proto\":2}\n", runtime.GOARCH)
		return
	}
	os.Exit(m.Run())
}

func TestBuildInfoHasSystemRootWithoutCredentials(t *testing.T) {
	if os.Getenv("SYSTEMROOT") == "" {
		t.Skip("parent process has no SYSTEMROOT")
	}
	t.Setenv("REMOTE_MCP_AGENT_TOKEN", "must not reach child")
	t.Setenv("AGENT_RELEASE_SIGNING_KEYS", "must not reach child")
	t.Setenv("AGENT_UPDATE_TEST_SECRET", "must not reach child")
	path, err := os.Executable()
	testutil.NoError(t, err)
	path, err = filepath.EvalSymlinks(path)
	testutil.NoError(t, err)
	id, err := winsec.StatPathNoFollow(path)
	testutil.NoError(t, err)
	offer := agentrelease.Offer{Version: "v0.3.1", OS: "windows", Arch: runtime.GOARCH, Variant: "standard", TunnelProto: 2}
	testutil.NoError(t, checkBuildInfo(context.Background(), path, offer, nil, windowsFileID(id)))
}

func TestPinBuildInfoPathRejectsADifferentFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	testutil.NoError(t, err)
	staged := filepath.Join(dir, "candidate.exe")
	testWrite(t, staged, "candidate")
	other := testWrite(t, filepath.Join(dir, "other.exe"), "other")
	release, err := pinBuildInfoPath(t.Context(), staged, other)
	if release != nil {
		release()
	}
	testutil.Requiref(t, errors.Is(err, winsec.ErrIdentityChanged), "pinning a path with a different identity: %v", err)
}

func testInstallerAt(t *testing.T, dir string) *Installer {
	t.Helper()
	user, err := winsec.CurrentUserSID()
	testutil.NoError(t, err)
	resolved, err := filepath.EvalSymlinks(dir)
	testutil.NoError(t, err)
	return &Installer{
		path: filepath.Join(resolved, "agent.exe"), statePath: filepath.Join(resolved, ".agent.exe.update"),
		platform: platformInstaller{user: user},
	}
}

func testWrite(t *testing.T, name string, data string) fileID {
	t.Helper()
	testutil.NoError(t, os.WriteFile(name, []byte(data), 0700))
	id, err := winsec.StatPathNoFollow(name)
	testutil.NoError(t, err)
	return windowsFileID(id)
}

func TestWriteRecordDoesNotReplace(t *testing.T) {
	state, inst := testState(t)
	first := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	first.Old = testWrite(t, inst.path, "installed version")
	first.New = testWrite(t, state.candidateExecPath(first.candidate()), "replacement")
	second := first
	second.Nonce = "fedcba9876543210fedcba9876543210"
	testutil.NoError(t, state.writeRecord(first))
	testutil.Require(t, state.writeRecord(second) != nil, "replaced a published update record")
	assertRecord(t, state, &first)
}

func TestUpdateDirectoryCannotBeReparsePoint(t *testing.T) {
	inst := testInstaller(t)
	target := t.TempDir()
	if err := os.Symlink(target, inst.statePath); err != nil {
		t.Skipf("directory symlink requires privileges: %v", err)
	}
	if state, err := inst.openLockedState(true); err == nil {
		state.close()
		t.Fatal("opened a symlink as update state")
	}
}

func TestUpdateCreatesObjectsWithProtectedDACL(t *testing.T) {
	state, inst := testState(t)
	assertProtected := func(file *os.File, directory bool) {
		t.Helper()
		sd, err := windows.GetSecurityInfo(windows.Handle(file.Fd()), windows.SE_FILE_OBJECT,
			windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		runtime.KeepAlive(file)
		testutil.NoError(t, err)
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("%s has no protected DACL: control=%x, error=%v", file.Name(), control, err)
		}
		err = winsec.VerifyDescriptor(sd, inst.platform.user, winsec.SecPrivate, directory, file.Name())
		testutil.NoError(t, err)
	}
	assertProtected(state.state, true)
	assertProtected(state.lock, false)
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1",
		Old: fileID{Dev: 1, Ino: 1}, New: fileID{Dev: 1, Ino: 2}}
	candidate, _, err := state.createCandidate(record.candidate())
	testutil.NoError(t, err)
	assertProtected(candidate, false)
	testutil.NoError(t, candidate.Close())
	testutil.NoError(t, state.writeRecord(record))
	file, _, _, err := winsec.OpenRelativeNoFollow(state.state, recordName,
		windows.GENERIC_READ|windows.SYNCHRONIZE, windows.FILE_NON_DIRECTORY_FILE)
	testutil.NoError(t, err)
	defer file.Close()
	assertProtected(file, false)
	assertRecord(t, state, &record)
	testutil.NoError(t, os.Link(state.candidateExecPath(recordName), filepath.Join(t.TempDir(), "record-link")))
	if _, err := state.readRecord(); err == nil {
		t.Fatal("accepted a hard-linked update record")
	}
}

func TestUpdateLockRejectsLinks(t *testing.T) {
	for _, link := range []string{"hard link", "symlink"} {
		t.Run(link, func(t *testing.T) {
			state, inst := testState(t)
			lock := state.candidateExecPath("lock")
			testutil.Require(t, os.Remove(lock) != nil, "removed a lock while the transaction was active")
			state.close()
			testutil.NoError(t, os.Remove(lock))
			target := filepath.Join(t.TempDir(), "target")
			testutil.NoError(t, os.WriteFile(target, []byte("keep"), 0600))
			var err error
			if link == "hard link" {
				err = os.Link(target, lock)
			} else {
				err = os.Symlink(target, lock)
			}
			if err != nil {
				if link == "symlink" {
					t.Skipf("symlink requires privileges: %v", err)
				}
				t.Fatal(err)
			}
			if opened, err := inst.openLockedState(true); err == nil {
				opened.close()
				t.Fatal("accepted a linked update lock")
			}
			if data, err := os.ReadFile(target); err != nil || string(data) != "keep" {
				t.Fatalf("linked target = %q, %v", data, err)
			}
		})
	}
}

func TestUpdateRejectsWritableExistingLock(t *testing.T) {
	state, inst := testState(t)
	testutil.NoError(t, state.lock.Close())
	lock, _, _, err := winsec.OpenRelativeNoFollow(state.state, "lock", windows.WRITE_DAC, windows.FILE_NON_DIRECTORY_FILE)
	testutil.NoError(t, err)
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + inst.platform.user.String() + ")(A;;GW;;;WD)")
	if err != nil {
		lock.Close()
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err == nil {
		err = windows.SetSecurityInfo(windows.Handle(lock.Fd()), windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
		runtime.KeepAlive(lock)
		runtime.KeepAlive(sd)
	}
	lock.Close()
	testutil.NoError(t, err)
	if opened, err := inst.openLockedState(true); err == nil {
		opened.close()
		t.Fatal("accepted a lock writable by other users")
	}
}

func TestCleanupAfterRegisteredReplacement(t *testing.T) {
	state, inst, record := testReplacement(t)
	inst.platform.initialID = record.New
	inst.version = "v0.2.0"
	testutil.Require(t, inst.cleanPrevious(state, record.New) != nil, "cleaned transaction for the wrong running version")
	if err := state.verifyFile(record.previous(), record.Old); err != nil {
		t.Fatalf("old image was not preserved: %v", err)
	}
	inst.version = record.Version
	testutil.NoError(t, inst.cleanPrevious(state, record.New))
	assertRecord(t, state, nil)
}

func TestUnsupportedDirectoryFlushWarnsOnceAndAllowsUpdates(t *testing.T) {
	inst := testInstaller(t)
	want := testWrite(t, inst.path, "installed")
	var logs bytes.Buffer
	inst.log = slog.New(slog.NewTextHandler(&logs, nil))
	inst.platform.flushDir = func(*os.File) error { return winsec.ErrDirSyncUnsupported }
	testutil.NoError(t, inst.initializePlatform())
	if inst.platform.initialID != want {
		t.Fatalf("initialized file ID = %v, want %v", inst.platform.initialID, want)
	}
	state, err := inst.openLockedState(true)
	testutil.NoError(t, err)
	defer state.close()
	testutil.NoError(t, state.syncAfterNoRecord())
	if got := strings.Count(logs.String(), "Agent update directory flush unavailable on Windows"); got != 1 {
		t.Fatalf("expected one warning, got %d in %s", got, logs.String())
	}
}

func TestCleanupWithoutRecordFlushesDirectory(t *testing.T) {
	state, inst := testState(t)
	assertRecord(t, state, nil)
	inst.platform.flushDir = func(f *os.File) error {
		if f == state.state {
			return windows.ERROR_IO_DEVICE
		}
		return winsec.SyncDir(f)
	}
	if err := inst.cleanPrevious(state, fileID{}); !errors.Is(err, windows.ERROR_IO_DEVICE) {
		t.Fatalf("cleanup error = %v, want directory flush failure", err)
	}
}

func holdFile(t *testing.T, path string) func() {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	testutil.NoError(t, err)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	testutil.NoError(t, err)
	return func() {
		testutil.NoError(t, windows.CloseHandle(h))
	}
}

func assertWaitsForRelease(t *testing.T, release func(), action func() error) {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- action() }()
	select {
	case err := <-result:
		release()
		t.Fatalf("update completed while the lock or file was held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	release()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestConfirmWaitsForStateLock(t *testing.T) {
	state, inst, record := testReplacement(t)
	inst.version = record.Version
	inst.platform.initialID = record.New
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	assertWaitsForRelease(t, state.close, func() error { return inst.ConfirmContext(ctx) })
}

func TestConfirmWaitsForPreviousFileToBeReleased(t *testing.T) {
	state, inst, record := testReplacement(t)
	inst.version = record.Version
	inst.platform.initialID = record.New
	previous := state.candidateExecPath(record.previous())
	state.close()
	release := holdFile(t, previous)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	assertWaitsForRelease(t, release, func() error { return inst.ConfirmContext(ctx) })
	if _, err := os.Stat(previous); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("previous file after confirmation: %v", err)
	}
}

func TestCleanupPreservesBackupWhenCandidateIdentityChanged(t *testing.T) {
	state, inst := testState(t)
	inst.version = "v0.3.1"
	record := updateRecord{Nonce: testNonce, Version: inst.version}
	record.Old = testWrite(t, state.candidateExecPath(record.previous()), "old")
	record.New = testWrite(t, state.candidateExecPath(record.candidate()), "expected candidate")
	testutil.NoError(t, state.writeRecord(record))
	testutil.NoError(t, os.Rename(state.candidateExecPath(record.candidate()), state.candidateExecPath("moved.exe")))
	testWrite(t, state.candidateExecPath(record.candidate()), "unexpected file")
	testutil.Require(t, state.removeRecord(record) != nil, "removed a transaction with a different candidate")
	if err := state.verifyFile(record.previous(), record.Old); err != nil {
		t.Fatalf("old image was not preserved: %v", err)
	}
	assertRecord(t, state, &record)
}

func TestVerifyReplacementRejectsWrongIdentity(t *testing.T) {
	state, inst := testState(t)
	installed := testWrite(t, inst.path, "installed")
	other := testWrite(t, state.candidateExecPath("other.exe"), "other")
	binary := filepath.Base(inst.path)
	file, err := state.openReplacement(binary, installed)
	testutil.NoError(t, err)
	file.Close()
	if file, err := state.openReplacement(binary, other); !errors.Is(err, winsec.ErrIdentityChanged) {
		if file != nil {
			file.Close()
		}
		t.Fatalf("open replacement with the wrong identity: %v", err)
	}
	inst.platform.flushDir = func(*os.File) error { return windows.ERROR_IO_DEVICE }
	if file, err := state.openReplacement(binary, installed); !errors.Is(err, windows.ERROR_IO_DEVICE) {
		if file != nil {
			file.Close()
		}
		t.Fatalf("open replacement after a failed flush: %v", err)
	}
}

func TestRollbackKeepsRecordWhenDirectoryFlushFails(t *testing.T) {
	state, inst, record := testReplacement(t)
	inst.platform.flushDir = func(f *os.File) error {
		if f == state.dir {
			return windows.ERROR_IO_DEVICE
		}
		return winsec.SyncDir(f)
	}
	if err := state.rollback(record); !errors.Is(err, windows.ERROR_IO_DEVICE) {
		t.Fatalf("rollback after a failed flush: %v", err)
	}
	if err := state.verifyIdentity(state.dir, filepath.Base(inst.path), record.Old); err != nil {
		t.Fatalf("old executable not restored: %v", err)
	}
	assertRecord(t, state, &record)
}

func TestRunningFileRejectsReplacementAfterInitialization(t *testing.T) {
	inst := testInstaller(t)
	dir := filepath.Dir(inst.path)
	inst.platform.initialID = testWrite(t, inst.path, "original")
	testutil.NoError(t, os.Rename(inst.path, filepath.Join(dir, "old.exe")))
	testWrite(t, inst.path, "replacement")
	installDir, err := inst.platform.openInstallDir(dir)
	testutil.NoError(t, err)
	defer installDir.Close()
	if _, err := inst.runningFile(installDir); err == nil {
		t.Fatal("accepted a different installed file for this process")
	}
}

func TestRunningFileUsesOpenedInstallationDirectory(t *testing.T) {
	inst := testInstaller(t)
	dir := filepath.Dir(inst.path)
	inst.platform.initialID = testWrite(t, inst.path, "original")
	installDir, err := inst.platform.openInstallDir(dir)
	testutil.NoError(t, err)
	defer installDir.Close()
	testutil.NoError(t, os.Rename(dir, dir+"-original"))
	testutil.NoError(t, os.Mkdir(dir, 0700))
	testWrite(t, inst.path, "different file")
	got, err := inst.runningFile(installDir)
	if err != nil || got != inst.platform.initialID {
		t.Fatalf("opened installation file = %v, %v; want %v", got, err, inst.platform.initialID)
	}
}

func TestRetryUpdateConflictStopsForPermanentFailure(t *testing.T) {
	permanent := errors.New("invalid update record")
	attempts := 0
	err := retryPlatformConflict(context.Background(), func() error {
		attempts++
		return permanent
	})
	testutil.Requiref(t, errors.Is(err, permanent) && attempts == 1, "attempts = %d, error = %v", attempts, err)
	ctx, cancel := context.WithCancel(context.Background())
	attempts = 0
	err = retryPlatformConflict(ctx, func() error {
		attempts++
		cancel()
		return windows.ERROR_SHARING_VIOLATION
	})
	if !errors.Is(err, context.Canceled) || !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || attempts != 1 {
		t.Fatalf("attempts = %d, error = %v", attempts, err)
	}
}

func TestRollbackWaitsForSharingConflict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		backup bool
	}{
		{name: "remove staged file"},
		{name: "restore backup", backup: true},
	} {
		t.Run(tc.name, func(t *testing.T) { testRollbackSharingConflict(t, tc.backup) })
	}
}

func testRollbackSharingConflict(t *testing.T, holdBackup bool) {
	t.Helper()
	state, inst, record := testReplacement(t)
	path := inst.path
	if holdBackup {
		path = state.candidateExecPath(record.previous())
	}
	assertWaitsForRelease(t, holdFile(t, path), func() error { return state.rollback(record) })
	if data, err := os.ReadFile(inst.path); err != nil || !bytes.Equal(data, []byte("old")) {
		t.Fatalf("restored executable = %q, %v", data, err)
	}
	assertRecord(t, state, nil)
}

func TestRollbackKeepsInstallationWhenBackupIsMissing(t *testing.T) {
	state, inst, record := testReplacement(t)
	previous := state.candidateExecPath(record.previous())
	testutil.NoError(t, os.Remove(previous))
	if err := state.rollback(record); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rollback without a backup: %v", err)
	}
	if err := state.verifyIdentity(state.dir, filepath.Base(inst.path), record.New); err != nil {
		t.Fatalf("installed candidate was lost: %v", err)
	}
	assertRecord(t, state, &record)
}

func TestRollbackPreservesAChangedInstallation(t *testing.T) {
	state, inst := testState(t)
	record := updateRecord{Nonce: testNonce, Version: "v0.3.1"}
	record.Old = testWrite(t, state.candidateExecPath(record.previous()), "old install")
	record.New = testWrite(t, state.candidateExecPath(record.candidate()), "staged install")
	testWrite(t, inst.path, "other install")
	testutil.NoError(t, state.writeRecord(record))
	if err := state.rollback(record); !errors.Is(err, winsec.ErrIdentityChanged) {
		t.Fatalf("rollback with a changed installation: %v", err)
	}
	if data, err := os.ReadFile(inst.path); err != nil || string(data) != "other install" {
		t.Fatalf("changed installation = %q, %v", data, err)
	}
	if err := state.verifyFile(record.previous(), record.Old); err != nil {
		t.Fatalf("previous executable after rejected rollback: %v", err)
	}
	assertRecord(t, state, &record)
}
