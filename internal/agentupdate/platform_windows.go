//go:build windows

package agentupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

const (
	supportsUpdates       = true
	updateConflictTimeout = 8 * time.Second
	fileMetadataAccess    = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL
)

type platformInstaller struct {
	user      *windows.SID
	initialID fileID
	flushDir  func(*os.File) error
	flushWarn sync.Once
}

type lockedState struct {
	installer *Installer
	dir       *os.File
	state     *os.File
	lock      *os.File
	recordID  fileID
}

func (i *Installer) initializePlatform() error {
	user, err := winsec.CurrentUserSID()
	if err != nil {
		return err
	}
	i.platform.user = user
	dir, err := i.platform.openInstallDir(filepath.Dir(i.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	current, err := i.runningFile(dir)
	if err != nil {
		return err
	}
	i.platform.initialID = current
	return i.syncWindowsDir(dir)
}

func (p *platformInstaller) openInstallDir(path string) (*os.File, error) {
	if err := winsec.ValidateRawPath(path); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("Agent installation directory must be an absolute local path")
	}
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, winsec.ShareAll,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open Agent installation directory: %w", err)
	}
	if err := p.checkInstallDir(h, path); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}

func (p *platformInstaller) checkInstallDir(h windows.Handle, path string) error {
	id, err := winsec.StatHandle(h)
	if err != nil {
		return err
	}
	if !id.IsDir() || id.IsReparsePoint() {
		return errors.New("Agent installation path is not a real directory")
	}
	canonical, err := winsec.FinalPathByHandle(h)
	if err != nil {
		return err
	}
	if !strings.EqualFold(canonical, path) {
		return errors.New("Agent installation directory does not match the resolved path")
	}
	if err := winsec.VerifyHandleSecurity(h, p.user, winsec.SecRestricted, true, "Agent installation directory"); err != nil {
		return err
	}
	return winsec.CheckPersistentACLs(h)
}

func (i *Installer) openLockedState(create bool) (*lockedState, error) {
	disposition := uint32(windows.FILE_OPEN)
	if create {
		disposition = windows.FILE_OPEN_IF
	}
	return i.openStateWithLock(disposition, windows.FILE_OPEN_IF)
}

func (i *Installer) openStateWithLock(stateDisposition, lockDisposition uint32) (_ *lockedState, err error) {
	dir, err := i.platform.openInstallDir(filepath.Dir(i.path))
	if err != nil {
		return nil, err
	}
	s := &lockedState{dir: dir, installer: i}
	defer func() {
		if err != nil {
			s.close()
		}
	}()

	s.state, err = winsec.CreatePrivateRelative(dir, filepath.Base(i.statePath), i.platform.user,
		windows.GENERIC_READ|windows.GENERIC_WRITE, winsec.ShareAll, stateDisposition,
		windows.FILE_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_HIDDEN)
	if err != nil {
		return nil, fmt.Errorf("open private Agent update directory: %w", err)
	}
	if stateDisposition == windows.FILE_OPEN_IF {
		if err := i.syncWindowsDir(dir); err != nil {
			return nil, err
		}
	}

	// Zero sharing prevents a second transaction and protects the lock name.
	s.lock, err = winsec.CreatePrivateRelative(s.state, "lock", i.platform.user,
		windows.GENERIC_READ|windows.GENERIC_WRITE, 0, lockDisposition,
		windows.FILE_NON_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return nil, fmt.Errorf("lock Agent update directory: %w", err)
	}
	id, err := winsec.StatFile(s.lock)
	if err != nil {
		return nil, err
	}
	if id.Nlink != 1 {
		return nil, errors.New("Agent update lock must be a singly linked regular file")
	}
	return s, nil
}

func (s *lockedState) close() {
	if s.lock != nil {
		_ = s.lock.Close()
	}
	if s.state != nil {
		_ = s.state.Close()
	}
	_ = s.dir.Close()
}

func (i *Installer) syncWindowsDir(dir *os.File) error {
	flush := i.platform.flushDir
	if flush == nil {
		flush = winsec.SyncDir
	}
	err := flush(dir)
	if !errors.Is(err, winsec.ErrDirSyncUnsupported) {
		return err
	}
	if i.log != nil {
		i.platform.flushWarn.Do(func() {
			i.log.Warn("Agent update directory flush unavailable on Windows", "error", err)
		})
	}
	return nil
}

func (s *lockedState) syncAfterNoRecord() error { return s.installer.syncWindowsDir(s.state) }

// Windows can compare the on-disk installation with its initialization identity.
// The file identity of the already mapped image is not available through this open.
func (i *Installer) runningFile(dir *os.File) (fileID, error) {
	f, id, _, err := i.openCheckedFile(dir, filepath.Base(i.path), fileMetadataAccess, winsec.SecRestricted)
	if err != nil {
		return fileID{}, fmt.Errorf("inspect installed Agent: %w", err)
	}
	defer f.Close()
	current := windowsFileID(id)
	if i.platform.initialID.valid() && current != i.platform.initialID {
		return fileID{}, errors.New("installed Agent changed since this process started")
	}
	return current, nil
}

func (s *lockedState) runningIdentity() (fileID, error) { return s.installer.runningFile(s.dir) }

func (i *Installer) openCheckedFile(parent *os.File, name string, access uint32, level winsec.TrustLevel) (*os.File, winsec.FileIdentity, string, error) {
	f, id, canonical, err := winsec.OpenRelativeNoFollow(parent, name, access, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return nil, winsec.FileIdentity{}, "", err
	}
	switch {
	case id.Nlink != 1:
		err = winsec.ErrHardLink
	case id.Index == 0:
		err = errors.New("filesystem did not provide an Agent update file identity")
	default:
		err = winsec.VerifyHandleSecurity(windows.Handle(f.Fd()), i.platform.user, level, false, "Agent update file")
		runtime.KeepAlive(f)
	}
	if err != nil {
		_ = f.Close()
		return nil, winsec.FileIdentity{}, "", err
	}
	return f, id, canonical, nil
}

func windowsFileID(id winsec.FileIdentity) fileID {
	return fileID{Dev: uint64(id.Volume), Ino: id.Index}
}

func (s *lockedState) openPrivateRecord(name string) (*os.File, fileID, error) {
	f, id, _, err := s.installer.openCheckedFile(s.state, name, windows.GENERIC_READ, winsec.SecPrivate)
	if err != nil {
		return nil, fileID{}, err
	}
	if id.Size > maxRecordBytes {
		return nil, fileID{}, errors.Join(errors.New("Agent update record is too large"), f.Close())
	}
	return f, windowsFileID(id), nil
}

func (s *lockedState) createPrivateFile(name string) (*os.File, winsec.FileIdentity, error) {
	f, err := winsec.CreatePrivateRelative(s.state, name, s.installer.platform.user,
		windows.GENERIC_READ|windows.GENERIC_WRITE, winsec.ShareAll, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL)
	if err != nil {
		return nil, winsec.FileIdentity{}, err
	}
	id, err := winsec.StatFile(f)
	if err != nil {
		return nil, winsec.FileIdentity{}, errors.Join(err, f.Close(), winsec.DeleteRelativeNoFollow(s.state, name))
	}
	if id.Nlink != 1 || id.Index == 0 {
		return nil, winsec.FileIdentity{}, errors.Join(errors.New("new Agent update file must have a singly linked identity"), f.Close(), winsec.DeleteRelativeNoFollow(s.state, name))
	}
	return f, id, nil
}

func (s *lockedState) createCandidate(name string) (*os.File, fileID, error) {
	f, id, err := s.createPrivateFile(name)
	return f, windowsFileID(id), err
}

func (s *lockedState) candidateExecPath(name string) string {
	return filepath.Join(s.state.Name(), name)
}

func pinBuildInfoPath(ctx context.Context, path string, expected fileID) (func(), error) {
	pins, release, err := winsec.PinPath(ctx, path, nil, winsec.PinOpts{})
	if err != nil {
		return nil, err
	}
	id, err := winsec.StatFile(pins[len(pins)-1])
	if err == nil && windowsFileID(id) != expected {
		err = winsec.ErrIdentityChanged
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

func (s *lockedState) writePrivateRecord(stage, name string, record updateRecord) error {
	f, id, err := s.createPrivateFile(stage)
	if err != nil {
		return err
	}
	defer winsec.DeleteRelativeVerified(s.state, stage, id)
	if err := writeUpdateRecord(f, record); err != nil {
		return err
	}
	if err := winsec.RenameRelativeNoFollow(s.state, stage, s.state, name, false); err != nil {
		return err
	}
	return s.installer.syncWindowsDir(s.state)
}

func (s *lockedState) verifyFile(name string, expected fileID) error {
	return s.verifyIdentity(s.state, name, expected)
}

func (s *lockedState) verifyIdentity(dir *os.File, name string, expected fileID) error {
	f, id, _, err := s.installer.openCheckedFile(dir, name, fileMetadataAccess, winsec.SecRestricted)
	if err != nil {
		return err
	}
	if windowsFileID(id) != expected {
		err = winsec.ErrIdentityChanged
	}
	return errors.Join(err, f.Close())
}

func (s *lockedState) removeFile(name string, expected fileID) error {
	return deleteVerifiedFile(s.state, name, expected)
}

func deleteVerifiedFile(dir *os.File, name string, expected fileID) error {
	if !expected.valid() || uint64(uint32(expected.Dev)) != expected.Dev {
		return winsec.ErrIdentityChanged
	}
	return winsec.DeleteRelativeVerified(dir, name, winsec.FileIdentity{Volume: uint32(expected.Dev), Index: expected.Ino})
}

func (s *lockedState) removePrivateRecord(name string, expected fileID) error {
	if expected.valid() {
		if err := deleteVerifiedFile(s.state, name, expected); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove Agent update record: %w", err)
		}
	}
	return s.installer.syncWindowsDir(s.state)
}

func (s *lockedState) verifyCandidate(name string, expected fileID, offer agentrelease.Offer) (*os.File, error) {
	f, id, _, err := s.installer.openCheckedFile(s.state, name, windows.GENERIC_READ, winsec.SecRestricted)
	if err != nil {
		return nil, err
	}
	if windowsFileID(id) != expected {
		err = winsec.ErrIdentityChanged
	} else if id.Size != offer.Size {
		err = &Error{Reason: ReasonChecksumMismatch, Err: errors.New("staged Agent size changed")}
	} else {
		err = copyVerified(io.Discard, f, offer)
	}
	// The Windows rename and rollback require the staging handle to be closed.
	return nil, errors.Join(err, f.Close())
}

func (s *lockedState) activate(_ *os.File, record updateRecord) error {
	binary := filepath.Base(s.installer.path)
	if err := winsec.RenameRelativeNoFollow(s.dir, binary, s.state, record.previous(), false); err != nil {
		return errors.Join(fmt.Errorf("retain previous Agent: %w", err), s.removeRecord(record))
	}
	if err := s.verifyFile(record.previous(), record.Old); err != nil {
		return errors.Join(err, s.rollback(record))
	}
	if err := s.installer.syncWindowsDir(s.state); err != nil {
		return errors.Join(err, s.rollback(record))
	}
	if err := winsec.RenameRelativeNoFollow(s.state, record.candidate(), s.dir, binary, false); err != nil {
		return errors.Join(fmt.Errorf("replace Agent executable: %w", err), s.rollback(record))
	}
	if err := s.startReplacement(binary, record.New); err != nil {
		return errors.Join(fmt.Errorf("restart Agent: %w", err), s.rollback(record))
	}
	// The supervisor already owns both processes in the same Job Object.
	os.Exit(0)
	return nil
}

func (s *lockedState) openReplacement(binary string, expected fileID) (*os.File, error) {
	i := s.installer
	if err := errors.Join(i.syncWindowsDir(s.dir), i.syncWindowsDir(s.state)); err != nil {
		return nil, err
	}
	f, id, canonical, err := i.openCheckedFile(s.dir, binary, fileMetadataAccess, winsec.SecRestricted)
	if err != nil {
		return nil, err
	}
	if windowsFileID(id) != expected || !strings.EqualFold(canonical, i.path) {
		_ = f.Close()
		return nil, winsec.ErrIdentityChanged
	}
	return f, nil
}

func (s *lockedState) startReplacement(binary string, expected fileID) error {
	i := s.installer
	f, err := s.openReplacement(binary, expected)
	if err != nil {
		return err
	}
	defer f.Close()
	// CreateProcess consumes a path. Keep its checked object and parents pinned
	// until the new process has opened the verified executable.
	_, release, err := winsec.PinPath(context.Background(), i.path, i.platform.user, winsec.PinOpts{Checked: f})
	if err != nil {
		return err
	}
	defer release()
	cmd := &exec.Cmd{
		Path: i.path, Args: i.args, Env: i.restartEnv, Dir: filepath.Dir(i.path),
		Stdout: os.Stdout, Stderr: os.Stderr,
	}
	return cmd.Start()
}

func (s *lockedState) rollback(record updateRecord) error {
	binary := filepath.Base(s.installer.path)
	ctx, cancel := context.WithTimeout(context.Background(), updateConflictTimeout)
	defer cancel()
	if err := retryPlatformConflict(ctx, func() error {
		previous, err := s.openPrevious(record)
		if err != nil {
			return err
		}
		defer previous.Close()
		if err := deleteVerifiedFile(s.dir, binary, record.New); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove staged Agent for rollback: %w", err)
		}
		if err := winsec.RenameOpenFile(previous, s.dir, binary, false); err != nil {
			return fmt.Errorf("restore previous Agent: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	if err := s.verifyIdentity(s.dir, binary, record.Old); err != nil {
		return err
	}
	if err := s.installer.syncWindowsDir(s.dir); err != nil {
		return err
	}
	return retryPlatformConflict(ctx, func() error { return s.removeRecord(record) })
}

func (s *lockedState) openPrevious(record updateRecord) (*os.File, error) {
	f, id, _, err := s.installer.openCheckedFile(s.state, record.previous(), windows.DELETE|fileMetadataAccess, winsec.SecRestricted)
	if err != nil {
		return nil, fmt.Errorf("open recorded previous Agent: %w", err)
	}
	if windowsFileID(id) != record.Old {
		_ = f.Close()
		return nil, fmt.Errorf("recorded previous Agent: %w", winsec.ErrIdentityChanged)
	}
	return f, nil
}

// A mapped image or a held lock may outlive the successful process handoff.
func retryPlatformConflict(ctx context.Context, action func() error) error {
	ctx, cancel := context.WithTimeout(ctx, updateConflictTimeout)
	defer cancel()
	return retryTransient(ctx, 100*time.Millisecond, func(err error) bool {
		return errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
			errors.Is(err, windows.ERROR_LOCK_VIOLATION) ||
			errors.Is(err, windows.ERROR_USER_MAPPED_FILE) ||
			errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}, action)
}
