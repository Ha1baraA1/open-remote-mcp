//go:build linux || darwin

package agentupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"golang.org/x/sys/unix"
)

const supportsUpdates = true

type platformInstaller struct{}

type lockedState struct {
	installer     *Installer
	dir           *os.File
	state         *os.File
	installedMode os.FileMode
	recordID      fileID
}

func (i *Installer) initializePlatform() error {
	dir, err := i.platform.openInstallDir(filepath.Dir(i.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	installed, err := i.runningFile(dir)
	if err != nil {
		return err
	}
	if installed.Nlink != 1 {
		stateDir, err := openUpdateDirectory(dir, filepath.Base(i.statePath), false)
		if err != nil {
			return errors.Join(hostfs.ErrHardLink, err)
		}
		defer stateDir.Close()
		state := lockedState{installer: i, dir: dir, state: stateDir}
		if err := state.checkInstalledLinks(installed); err != nil {
			return err
		}
	}
	if err := unix.Faccessat(int(dir.Fd()), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS); err != nil {
		return fmt.Errorf("Agent installation directory is not writable: %w", err)
	}
	runtime.KeepAlive(dir)
	return nil
}

func (platformInstaller) openInstallDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open Agent installation directory: %w", err)
	}
	dir := os.NewFile(uintptr(fd), path)
	if err := hostfs.VerifySecurity(dir, hostfs.SecRestricted, true, "Agent installation directory"); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

func (i *Installer) openLockedState(create bool) (*lockedState, error) {
	dir, err := i.platform.openInstallDir(filepath.Dir(i.path))
	if err != nil {
		return nil, err
	}
	state, err := openUpdateDirectory(dir, filepath.Base(i.statePath), create)
	if err != nil {
		_ = dir.Close()
		return nil, err
	}
	return &lockedState{installer: i, dir: dir, state: state}, nil
}

func openUpdateDirectory(dir *os.File, name string, create bool) (*os.File, error) {
	if create {
		err := unix.Mkdirat(int(dir.Fd()), name, 0700)
		runtime.KeepAlive(dir)
		switch {
		case err == nil:
			if err := dir.Sync(); err != nil {
				return nil, fmt.Errorf("sync Agent installation directory: %w", err)
			}
		case !errors.Is(err, os.ErrExist):
			return nil, fmt.Errorf("create private Agent update directory: %w", err)
		}
	}
	state, err := openAt(dir, name, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, fmt.Errorf("open private Agent update directory: %w", err)
	}
	info, err := statFile(state)
	if err == nil && (info.Uid != uint32(os.Geteuid()) || info.Mode&0777 != 0700) {
		err = errors.New("Agent update directory must be private and owned by the user")
	}
	if err == nil {
		err = unix.Flock(int(state.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err != nil {
			err = fmt.Errorf("lock Agent update directory: %w", err)
		}
	}
	if err != nil {
		_ = state.Close()
		return nil, err
	}
	return state, nil
}

func (s *lockedState) close() {
	_ = s.state.Close()
	_ = s.dir.Close()
}

func retryPlatformConflict(ctx context.Context, action func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return action()
}

func openAt(dir *os.File, name string, flags int, mode uint32) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, mode)
	runtime.KeepAlive(dir)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func statAt(dir *os.File, name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(dir)
	return st, err
}

func statFile(file *os.File) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstat(int(file.Fd()), &st)
	runtime.KeepAlive(file)
	return st, err
}

func identity(st unix.Stat_t) fileID { return fileID{Dev: uint64(st.Dev), Ino: st.Ino} }

func ownedRegular(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == uint32(os.Geteuid())
}

func secureExecutable(st unix.Stat_t) bool {
	return ownedRegular(st) && st.Mode&(unix.S_ISUID|unix.S_ISGID|0022) == 0 && st.Mode&0500 == 0500
}

func (i *Installer) runningFile(dir *os.File) (unix.Stat_t, error) {
	installed, err := statAt(dir, filepath.Base(i.path))
	if err != nil {
		return installed, fmt.Errorf("inspect installed Agent: %w", err)
	}
	if !secureExecutable(installed) {
		return installed, errors.New("installed Agent must be executable, readable and owned by the user without group or other write permission")
	}
	running, err := runningExecutableStat()
	if err != nil {
		return installed, fmt.Errorf("inspect running Agent: %w", err)
	}
	if id := identity(installed); !id.valid() || id != identity(running) {
		return installed, errors.New("installed Agent does not match the running executable")
	}
	return installed, nil
}

func (s *lockedState) runningIdentity() (fileID, error) {
	st, err := s.installer.runningFile(s.dir)
	if err != nil {
		return fileID{}, err
	}
	if err := s.checkInstalledLinks(st); err != nil {
		return fileID{}, err
	}
	s.installedMode = os.FileMode(st.Mode & 0777)
	return identity(st), nil
}

// A crash between retaining the previous inode and replacing the installed
// name leaves both names in place. The recorded backup is recoverable.
func (s *lockedState) checkInstalledLinks(installed unix.Stat_t) error {
	if installed.Nlink == 1 {
		return nil
	}
	if installed.Nlink != 2 {
		return hostfs.ErrHardLink
	}
	record, err := s.readRecord()
	if err != nil {
		return errors.Join(hostfs.ErrHardLink, err)
	}
	if record == nil || record.Old != identity(installed) {
		return hostfs.ErrHardLink
	}
	if err := s.verifyFile(record.previous(), record.Old); err != nil {
		return errors.Join(hostfs.ErrHardLink, err)
	}
	return nil
}

func (s *lockedState) createCandidate(name string) (*os.File, fileID, error) {
	f, err := openAt(s.state, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return nil, fileID{}, err
	}
	st, err := statFile(f)
	if err == nil && !identity(st).valid() {
		err = errors.New("filesystem did not provide a staged Agent file identity")
	}
	if err == nil {
		err = f.Chmod(s.installedMode)
	}
	if err != nil {
		return nil, fileID{}, errors.Join(err, f.Close(), unlinkAt(s.state, name))
	}
	return f, identity(st), nil
}

func (s *lockedState) candidateExecPath(name string) string {
	return filepath.Join(s.installer.statePath, name)
}

func (s *lockedState) verifyCandidate(name string, expected fileID, offer agentrelease.Offer) (*os.File, error) {
	f, err := openAt(s.state, name, unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	st, err := statFile(f)
	if err == nil && (!secureExecutable(st) || st.Nlink != 1 || identity(st) != expected || st.Size != offer.Size) {
		err = errors.New("staged Agent identity, permissions or size changed")
	}
	if err == nil {
		err = copyVerified(io.Discard, f, offer)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

func privateRecord(st unix.Stat_t) bool {
	return ownedRegular(st) && st.Mode&(unix.S_ISUID|unix.S_ISGID|0077) == 0 &&
		st.Nlink == 1 && st.Size <= maxRecordBytes && identity(st).valid()
}

func (s *lockedState) openPrivateRecord(name string) (*os.File, fileID, error) {
	f, err := openAt(s.state, name, unix.O_RDONLY, 0)
	if err != nil {
		return nil, fileID{}, err
	}
	st, err := statFile(f)
	if err == nil && !privateRecord(st) {
		err = errors.New("Agent update record is not a private singly linked regular file")
	}
	if err != nil {
		return nil, fileID{}, errors.Join(err, f.Close())
	}
	return f, identity(st), nil
}

func (s *lockedState) writePrivateRecord(stage, name string, record updateRecord) error {
	f, err := openAt(s.state, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := writeUpdateRecord(f, record); err != nil {
		return errors.Join(err, unlinkAt(s.state, stage))
	}
	fd := int(s.state.Fd())
	err = renameNoReplaceUpdate(fd, stage, name)
	runtime.KeepAlive(s.state)
	if err != nil {
		if isUnsupportedNoReplaceErr(err) {
			err = errors.Join(hostfs.ErrUnsupportedFilesystem, err)
		}
		return errors.Join(fmt.Errorf("publish Agent update record: %w", err), unlinkAt(s.state, stage))
	}
	return s.state.Sync()
}

func (s *lockedState) verifyFile(name string, expected fileID) error {
	st, err := statAt(s.state, name)
	if err != nil {
		return err
	}
	if !ownedRegular(st) || st.Mode&(unix.S_ISUID|unix.S_ISGID|0022) != 0 || identity(st) != expected {
		return errors.New("Agent update file identity or permissions changed")
	}
	if st.Nlink == 1 {
		return nil
	}
	// Before the replacement, the backup and the installed executable are
	// two names for the same old inode. Other extra links are unexpected.
	if st.Nlink == 2 && strings.HasPrefix(name, "previous-") {
		if _, err := verifyAt(s.dir, filepath.Base(s.installer.path), expected); err == nil {
			return nil
		}
	}
	return hostfs.ErrHardLink
}

func verifyAt(dir *os.File, name string, expected fileID) (unix.Stat_t, error) {
	st, err := statAt(dir, name)
	if err != nil {
		return st, err
	}
	if !secureExecutable(st) || identity(st) != expected {
		return st, errors.New("Agent update executable identity or permissions changed")
	}
	return st, nil
}

func unlinkAt(dir *os.File, name string) error {
	err := unix.Unlinkat(int(dir.Fd()), name, 0)
	runtime.KeepAlive(dir)
	return err
}

func (s *lockedState) removeFile(name string, expected fileID) error {
	err := s.verifyFile(name, expected)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return unlinkAt(s.state, name)
}

func (s *lockedState) removePrivateRecord(name string, expected fileID) error {
	st, err := statAt(s.state, name)
	if !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		if !privateRecord(st) || identity(st) != expected {
			return errors.New("Agent update record identity or permissions changed")
		}
		if err := unlinkAt(s.state, name); err != nil {
			return fmt.Errorf("remove Agent update record: %w", err)
		}
	}
	return s.state.Sync()
}

func (s *lockedState) syncAfterNoRecord() error { return s.state.Sync() }

func (s *lockedState) activate(stage *os.File, record updateRecord) error {
	binary := filepath.Base(s.installer.path)
	cleanup := func(err error) error { return errors.Join(err, s.removeRecord(record)) }
	old, err := verifyAt(s.dir, binary, record.Old)
	if err != nil {
		return cleanup(err)
	}
	if old.Nlink != 1 {
		return cleanup(hostfs.ErrHardLink)
	}
	err = unix.Linkat(int(s.dir.Fd()), binary, int(s.state.Fd()), record.previous(), 0)
	runtime.KeepAlive(s.dir)
	runtime.KeepAlive(s.state)
	if err != nil {
		return cleanup(fmt.Errorf("retain previous Agent: %w", err))
	}
	if err := s.verifyFile(record.previous(), record.Old); err != nil {
		return cleanup(err)
	}
	if err := s.state.Sync(); err != nil {
		return cleanup(err)
	}
	_, err = verifyAt(s.dir, binary, record.Old)
	if err := errors.Join(err, s.verifyFile(record.candidate(), record.New)); err != nil {
		return cleanup(err)
	}
	if err := renameAt(s.state, record.candidate(), s.dir, binary); err != nil {
		return cleanup(fmt.Errorf("replace Agent executable: %w", err))
	}

	err = errors.Join(s.dir.Sync(), s.state.Sync())
	if err == nil {
		_, err = verifyAt(s.dir, binary, record.New)
	}
	if err == nil {
		err = execActivatedBinary(s, stage)
	}
	return errors.Join(fmt.Errorf("restart Agent: %w", err), s.rollback(record))
}

func renameAt(from *os.File, old string, to *os.File, name string) error {
	err := unix.Renameat(int(from.Fd()), old, int(to.Fd()), name)
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	return err
}

func (s *lockedState) rollback(record updateRecord) error {
	binary := filepath.Base(s.installer.path)
	_, err := verifyAt(s.dir, binary, record.New)
	if err := errors.Join(err, s.verifyFile(record.previous(), record.Old)); err != nil {
		return fmt.Errorf("cannot safely restore the previous Agent: %w", err)
	}
	if err := renameAt(s.state, record.previous(), s.dir, binary); err != nil {
		return fmt.Errorf("restore previous Agent: %w", err)
	}
	if err := errors.Join(s.dir.Sync(), s.state.Sync()); err != nil {
		return err
	}
	return s.removeRecord(record)
}
