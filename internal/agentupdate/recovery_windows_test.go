package agentupdate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func setupInterruptedWindowsUpdate(t *testing.T, nonce string) (*Installer, func(), updateRecord) {
	t.Helper()
	inst := testInstallerAt(t, t.TempDir())
	binary := agentrelease.WindowsAgentExecutable
	dir := filepath.Dir(inst.path)
	inst.path = filepath.Join(dir, binary)
	inst.statePath = filepath.Join(dir, "."+binary+".update")
	state, err := inst.openLockedState(true)
	testutil.NoError(t, err)
	closeState := sync.OnceFunc(state.close)
	t.Cleanup(closeState)
	record := updateRecord{Nonce: nonce, Version: "v0.3.1"}
	record.Old = testWrite(t, inst.path, "previous Agent")
	record.New = testWrite(t, state.candidateExecPath(record.candidate()), "staged Agent")
	testutil.NoError(t, state.writeRecord(record))
	testutil.NoError(t, os.Rename(inst.path, state.candidateExecPath(record.previous())))
	return inst, closeState, record
}

func TestColdRecoveryRestoresPreviousAndConfirmsAfterRegistration(t *testing.T) {
	inst, closeState, record := setupInterruptedWindowsUpdate(t, "0123456789abcdef0123456789abcdef")
	closeState()
	dir := filepath.Dir(inst.path)
	testutil.NoError(t, RestoreInterruptedWindowsUpdate(t.Context(), dir))
	got, err := winsec.StatPathNoFollow(inst.path)
	if err != nil || windowsFileID(got) != record.Old {
		t.Fatalf("restored executable = %+v, %v; want %v", got, err, record.Old)
	}
	if got, err := os.ReadFile(inst.path); err != nil || string(got) != "previous Agent" {
		t.Fatalf("restored executable data = %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(inst.statePath, recordName)); err != nil {
		t.Fatalf("transaction was removed before Agent confirmation: %v", err)
	}
	testutil.NoError(t, inst.ConfirmContext(t.Context()))
	for _, name := range []string{recordName, record.candidate(), record.previous()} {
		if _, err := os.Stat(filepath.Join(inst.statePath, name)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s remained after confirmation: %v", name, err)
		}
	}
}

func TestColdRecoveryRefusesUnconfirmedBackupOrExistingExecutable(t *testing.T) {
	for _, tc := range []struct {
		name, expect string
		prepare      func(*testing.T, *Installer, string)
	}{
		{name: "uppercase nonce", expect: "invalid Agent update record"},
		{name: "different identity", expect: winsec.ErrIdentityChanged.Error(), prepare: func(t *testing.T, inst *Installer, previous string) {
			testutil.NoError(t, os.Rename(previous, filepath.Join(inst.statePath, "moved-backup.exe")))
			testWrite(t, previous, "another prepared Agent")
		}},
		{name: "another link", expect: winsec.ErrHardLink.Error(), prepare: func(t *testing.T, inst *Installer, previous string) {
			testutil.NoError(t, os.Link(previous, filepath.Join(inst.statePath, "backup-alias.exe")))
		}},
		{name: "missing lock", expect: "lock Agent update directory", prepare: func(t *testing.T, inst *Installer, _ string) {
			testutil.NoError(t, os.Remove(filepath.Join(inst.statePath, "lock")))
		}},
		{name: "writable backup", expect: "must not be writable", prepare: func(t *testing.T, inst *Installer, previous string) {
			sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + inst.platform.user.String() + ")(A;;GW;;;WD)")
			testutil.NoError(t, err)
			acl, _, err := sd.DACL()
			testutil.NoError(t, err)
			testutil.NoError(t, windows.SetNamedSecurityInfo(previous, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
		}},
		{name: "existing executable", expect: "Agent executable already exists", prepare: func(t *testing.T, inst *Installer, _ string) {
			testWrite(t, inst.path, "another installed Agent")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nonce := "0123456789abcdef0123456789abcdef"
			if tc.name == "uppercase nonce" {
				nonce = strings.ToUpper(nonce)
			}
			inst, closeState, record := setupInterruptedWindowsUpdate(t, nonce)
			closeState()
			previous := filepath.Join(inst.statePath, record.previous())
			if tc.prepare != nil {
				tc.prepare(t, inst, previous)
			}
			before, err := os.ReadFile(previous)
			testutil.NoError(t, err)
			err = RestoreInterruptedWindowsUpdate(t.Context(), filepath.Dir(inst.path))
			if err == nil || !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("recovery error = %v, want %q", err, tc.expect)
			}
			if got, err := os.ReadFile(previous); err != nil || string(got) != string(before) {
				t.Errorf("backup changed: %q, %v", got, err)
			}
			if _, err := os.Stat(filepath.Join(inst.statePath, recordName)); err != nil {
				t.Errorf("transaction record removed: %v", err)
			}
			if tc.name == "missing lock" {
				if _, err := os.Stat(filepath.Join(inst.statePath, "lock")); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("recovery recreated the missing transaction lock: %v", err)
				}
			}
			if got, err := os.ReadFile(inst.path); tc.name == "existing executable" {
				if err != nil || string(got) != "another installed Agent" {
					t.Errorf("existing executable changed: %q, %v", got, err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				t.Errorf("unexpected executable after recovery failed: %q, %v", got, err)
			}
		})
	}
}

func TestColdRecoveryWaitsForExistingUpdateTransaction(t *testing.T) {
	inst, closeState, _ := setupInterruptedWindowsUpdate(t, "0123456789abcdef0123456789abcdef")
	dir := filepath.Dir(inst.path)
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	err := RestoreInterruptedWindowsUpdate(ctx, dir)
	closeState()
	testutil.Requiref(t, errors.Is(err, context.DeadlineExceeded), "recovery while the transaction lock was held = %v", err)
	if err := RestoreInterruptedWindowsUpdate(t.Context(), dir); err != nil {
		t.Fatalf("recovery after the transaction lock was released: %v", err)
	}
}
