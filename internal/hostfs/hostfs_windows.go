//go:build windows

package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/device"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

// OpenDirNoFollow opens a local directory and checks the full canonical DOS
// path to reject redirection through an ancestor.
func OpenDirNoFollow(path string) (*Dir, error) {
	f, _, err := winsec.OpenDirNoFollow(path)
	if err != nil {
		return nil, hostWindowsError(err)
	}
	if !SamePath(f.Name(), filepath.Clean(path)) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: directory does not have the requested canonical path", ErrReparsePoint)
	}
	return &Dir{file: f, path: f.Name()}, nil
}

// OpenDirResolved opens a directory through any local aliases and takes the
// canonical path from the opened handle.
func OpenDirResolved(path string) (*Dir, error) {
	if err := ValidateRawPath(path); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := ValidateRawPath(abs); err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(abs))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, winsec.DirReadAccess, winsec.ShareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: hostWindowsError(err)}
	}
	d, _, err := checkedWindowsDir(h)
	return d, err
}

// CurrentPath returns the path reported by the kernel for the open directory.
func (d *Dir) CurrentPath() (string, error) {
	var path string
	err := controlWindowsFile(d.file, func(h windows.Handle) error {
		var err error
		path, err = winsec.FinalPathByHandle(h)
		return err
	})
	return path, err
}

func checkedWindowsDir(h windows.Handle) (*Dir, FileMeta, error) {
	id, err := winsec.StatHandle(h)
	if err == nil {
		err = checkWindowsObjectType(id, true)
	}
	var path string
	if err == nil {
		path, err = winsec.FinalPathByHandle(h)
	}
	if err == nil {
		err = ValidateRawPath(path)
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, FileMeta{}, err
	}
	return &Dir{file: os.NewFile(uintptr(h), path), path: path}, windowsMeta(id), nil
}

// Reopen starts an independent read cursor on the same directory object.
func (d *Dir) Reopen() (*Dir, FileMeta, error) {
	h, err := d.reopenWithAccess(winsec.DirReadAccess)
	if err != nil {
		return nil, FileMeta{}, err
	}
	return checkedWindowsDir(h)
}

func (d *Dir) reopenWithAccess(access uint32) (windows.Handle, error) {
	var h windows.Handle
	err := controlWindowsFile(d.file, func(parent windows.Handle) error {
		id, err := winsec.StatHandle(parent)
		if err != nil {
			return err
		}
		h, err = reopenWindowsDirectory(parent, id, access)
		return err
	})
	return h, err
}

func reopenWindowsDirectory(h windows.Handle, expected winsec.FileIdentity, access uint32) (windows.Handle, error) {
	// ReOpenFile can deny access to ordinary directory handles on Windows.
	// Open the handle's current path and check that it still names the same object.
	path, err := winsec.FinalPathByHandle(h)
	if err != nil {
		return 0, err
	}
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	if err != nil {
		return 0, err
	}
	reopened, err := windows.CreateFile(name, access|windows.FILE_READ_ATTRIBUTES, winsec.ShareAll, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, err
	}
	id, err := winsec.StatHandle(reopened)
	if err == nil {
		err = checkWindowsObjectType(id, true)
	}
	if err == nil && !expected.SameFile(id) {
		err = ErrIdentityChanged
	}
	if err != nil {
		_ = windows.CloseHandle(reopened)
		return 0, err
	}
	return reopened, nil
}

// StatNoFollow inspects the final object, including NTFS junctions.
func StatNoFollow(path string) (FileMeta, error) {
	id, err := winsec.StatPathNoFollow(path)
	if err != nil {
		return FileMeta{}, hostWindowsError(err)
	}
	return windowsMeta(id), nil
}

func StatFile(f *os.File) (FileMeta, error) {
	id, err := windowsIdentity(f)
	if err != nil {
		return FileMeta{}, err
	}
	return windowsMeta(id), nil
}

func CaptureVersion(f *os.File) (FileVersion, error) {
	id, err := windowsIdentity(f)
	if err != nil {
		return FileVersion{}, err
	}
	return FileVersion{
		ID:       windowsFileID(id),
		Size:     id.Size,
		ModTime:  windowsModTime(id.LastWrite),
		AttrMode: id.Attributes,
		Nlink:    id.Nlink,
	}, nil
}

func windowsIdentity(f *os.File) (winsec.FileIdentity, error) {
	var id winsec.FileIdentity
	err := controlWindowsFile(f, func(h windows.Handle) error {
		var err error
		id, err = winsec.StatHandle(h)
		return err
	})
	return id, err
}

func windowsFileID(id winsec.FileIdentity) FileID {
	return FileID{Dev: uint64(id.Volume), Ino: id.Index}
}

func windowsModTime(t windows.Filetime) time.Time {
	const (
		ticksPerSecond = 10_000_000
		unixEpoch      = 11_644_473_600 // Seconds from the Windows epoch to the Unix epoch.
	)
	ticks := uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime)
	return time.Unix(int64(ticks/ticksPerSecond)-unixEpoch, int64(ticks%ticksPerSecond)*100)
}

func windowsMeta(id winsec.FileIdentity) FileMeta {
	mode := fs.FileMode(0666)
	if id.Attributes&windows.FILE_ATTRIBUTE_READONLY != 0 {
		mode = 0444
	}
	switch {
	case id.IsReparsePoint():
		mode |= fs.ModeSymlink
	case id.IsDir():
		mode |= fs.ModeDir | 0111
	case !id.IsRegular():
		mode |= fs.ModeDevice
	}
	return FileMeta{
		ID:        windowsFileID(id),
		Size:      id.Size,
		ModTime:   windowsModTime(id.LastWrite),
		Mode:      mode,
		Nlink:     id.Nlink,
		IsDir:     mode.IsDir(),
		IsRegular: id.IsRegular(),
		IsReparse: id.IsReparsePoint(),
	}
}

func (d *Dir) OpenDirNoFollow(name string) (*Dir, FileMeta, error) {
	f, meta, path, err := d.openRelative(name, winsec.DirReadAccess, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return nil, FileMeta{}, err
	}
	return &Dir{file: f, path: path}, meta, nil
}

func (d *Dir) OpenFileReadNoFollow(name string) (*os.File, FileMeta, string, error) {
	return d.openRelative(name, windows.FILE_GENERIC_READ, windows.FILE_NON_DIRECTORY_FILE)
}

func (d *Dir) OpenEntryNoFollow(name string) (*os.File, FileMeta, string, error) {
	return d.openRelative(name, windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, 0)
}

func (d *Dir) openRelative(name string, access, options uint32) (*os.File, FileMeta, string, error) {
	var f *os.File
	var id winsec.FileIdentity
	var path string
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		var err error
		f, id, path, err = winsec.OpenRelativeNoFollow(d.file, name, access, options)
		return err
	})
	if err != nil {
		return nil, FileMeta{}, "", hostWindowsError(err)
	}
	return f, windowsMeta(id), path, nil
}

func (d *Dir) CreateDirNoFollow(name string, sec SecurityLevel) (*Dir, error) {
	var f *os.File
	var created bool
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		switch sec {
		case SecPrivate:
			user, err := winsec.CurrentUserSID()
			if err != nil {
				return err
			}
			f, err = winsec.CreatePrivateRelative(d.file, name, user, winsec.DirReadAccess, winsec.ShareAll,
				windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL)
			return err
		case SecDefault, SecRestricted:
			var err error
			f, created, err = winsec.CreateDirRelativeNoFollow(d.file, name)
			return err
		default:
			return fmt.Errorf("%w: invalid security level for directory creation", fs.ErrInvalid)
		}
	})
	if err != nil {
		err = hostWindowsError(err)
		if created {
			err = &DirCreatedError{err}
		}
		return nil, err
	}
	child := &Dir{file: f, path: f.Name()}
	if sec == SecRestricted {
		if err := child.VerifySecurity(sec, "directory"); err != nil {
			_ = child.Close()
			return nil, &DirCreatedError{err}
		}
	}
	return child, nil
}

func (d *Dir) CreateFileNoFollow(name string, sec SecurityLevel, mode CreateMode) (*os.File, error) {
	return d.createFileNoFollow(name, sec, mode, winsec.ShareAll)
}

// CreatePrivateLogFile keeps the log readable while denying deletion for the
// lifetime of its writer handle.
func (d *Dir) CreatePrivateLogFile(name string) (*os.File, error) {
	const share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	return d.createFileNoFollow(name, SecPrivate, CreateExclusive, share)
}

func (d *Dir) createFileNoFollow(name string, sec SecurityLevel, mode CreateMode, privateShare uint32) (*os.File, error) {
	var disposition uint32
	switch mode {
	case CreateExclusive:
		disposition = windows.FILE_CREATE
	case CreateOrOpen:
		disposition = windows.FILE_OPEN_IF
	default:
		return nil, fmt.Errorf("%w: invalid file create mode", fs.ErrInvalid)
	}

	var f *os.File
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		switch sec {
		case SecPrivate:
			user, err := winsec.CurrentUserSID()
			if err != nil {
				return err
			}
			f, err = winsec.CreatePrivateRelative(d.file, name, user, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE,
				privateShare, disposition, windows.FILE_NON_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL)
			return err
		case SecDefault, SecRestricted:
			var err error
			f, err = winsec.CreateFileRelativeNoFollow(d.file, name, disposition)
			return err
		default:
			return fmt.Errorf("%w: invalid security level for file creation", fs.ErrInvalid)
		}
	})
	if err != nil {
		return nil, hostWindowsError(err)
	}
	if err := checkWritableWindowsFile(f, sec); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkWritableWindowsFile(f *os.File, sec SecurityLevel) error {
	return controlWindowsFile(f, func(h windows.Handle) error {
		id, err := winsec.StatHandle(h)
		if err != nil {
			return err
		}
		if err := checkWindowsObjectType(id, false); err != nil {
			return err
		}
		if id.Nlink != 1 {
			return ErrHardLink
		}
		if sec == SecRestricted {
			return verifyWindowsACL(h, winsec.SecRestricted, false, "file")
		}
		return nil
	})
}

func (d *Dir) RenameNoFollow(src string, dstDir *Dir, dst string, replace bool) error {
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		return controlWindowsFile(dstDir.file, func(_ windows.Handle) error {
			return winsec.RenameRelativeNoFollow(d.file, src, dstDir.file, dst, replace)
		})
	})
	return hostWindowsError(err)
}

// RenameDirNoFollow uses the same DELETE handle for validation and rename.
// It owns the destination parent returned by prepare.
func (d *Dir) RenameDirNoFollow(src string, prepare func(FileMeta, string) (*Dir, string, error)) error {
	source, meta, path, err := d.openRelative(src, windows.DELETE, windows.FILE_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer source.Close()
	dstDir, dst, err := prepare(meta, path)
	if err != nil {
		return err
	}
	defer dstDir.Close()
	current, err := winsec.FinalPathByFile(source)
	if err != nil {
		return err
	}
	if !SamePath(path, current) {
		return ErrIdentityChanged
	}
	return hostWindowsError(winsec.RenameOpenFile(source, dstDir.file, dst, false))
}

func (d *Dir) DeleteNoFollow(name string) error {
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		return winsec.DeleteRelativeNoFollow(d.file, name)
	})
	return hostWindowsError(err)
}

func (d *Dir) DeleteVerified(name string, expected FileID) error {
	if !expected.Valid() || uint64(uint32(expected.Dev)) != expected.Dev {
		return ErrIdentityChanged
	}
	id := winsec.FileIdentity{Volume: uint32(expected.Dev), Index: expected.Ino}
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		return winsec.DeleteRelativeVerified(d.file, name, id)
	})
	return hostWindowsError(err)
}

// LockFile takes an exclusive, nonblocking private lock until the file closes.
func (d *Dir) LockFile(name string, sec SecurityLevel) (*os.File, error) {
	if sec != SecDefault && sec != SecPrivate && sec != SecRestricted {
		return nil, fmt.Errorf("%w: invalid security level for file lock", fs.ErrInvalid)
	}
	f, err := d.CreateFileNoFollow(name, SecPrivate, CreateOrOpen)
	if err != nil {
		return nil, err
	}
	err = controlWindowsFile(f, func(h windows.Handle) error {
		var overlapped windows.Overlapped
		return windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
	})
	if err != nil {
		_ = f.Close()
		return nil, hostWindowsError(err)
	}
	return f, nil
}

func (d *Dir) Sync() error {
	// FlushFileBuffers requires GENERIC_WRITE. Request it on the same pinned
	// directory only for the flush, so readers can retain their narrower access.
	h, err := d.reopenWithAccess(windows.GENERIC_WRITE)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
			return errors.Join(ErrDirSyncUnsupported, err)
		}
		return err
	}
	f := os.NewFile(uintptr(h), d.path)
	defer f.Close()
	return hostWindowsError(winsec.SyncDir(f))
}

func VerifySecurity(f *os.File, sec SecurityLevel, isDir bool, object string) error {
	return controlWindowsFile(f, func(h windows.Handle) error {
		id, err := winsec.StatHandle(h)
		if err != nil {
			return err
		}
		if err := checkWindowsObjectType(id, isDir); err != nil {
			return err
		}
		var level winsec.TrustLevel
		switch sec {
		case SecDefault:
			return nil
		case SecPrivate:
			level = winsec.SecPrivate
		case SecRestricted:
			level = winsec.SecRestricted
		case SecExecutable:
			level = winsec.SecExecutable
		default:
			return fmt.Errorf("%w: invalid security level", fs.ErrInvalid)
		}
		if isDir {
			h, err = reopenWindowsDirectory(h, id, windows.READ_CONTROL)
			if err != nil {
				return fmt.Errorf("inspect %s permissions: %w", object, err)
			}
			defer windows.CloseHandle(h)
		}
		return verifyWindowsACL(h, level, isDir, object)
	})
}

func checkWindowsObjectType(id winsec.FileIdentity, isDir bool) error {
	switch {
	case id.IsReparsePoint():
		return ErrReparsePoint
	case isDir && !id.IsDir():
		return ErrNotDir
	case !isDir && !id.IsRegular():
		return ErrNotRegular
	default:
		return nil
	}
}

func verifyWindowsACL(h windows.Handle, level winsec.TrustLevel, isDir bool, object string) error {
	user, err := winsec.CurrentUserSID()
	if err != nil {
		return err
	}
	return winsec.VerifyHandleSecurity(h, user, level, isDir, object)
}

func VerifyPersistentSecurity(f *os.File) error {
	return controlWindowsFile(f, winsec.CheckPersistentACLs)
}

func CanonicalKey(path string) string { return device.FoldKey(path) }

func SamePath(a, b string) bool { return strings.EqualFold(a, b) }

func ValidateRawPath(path string) error { return winsec.ValidateRawPath(path) }

func DefaultLogDir(appName string) string {
	base := os.Getenv("LOCALAPPDATA")
	if !filepath.IsAbs(base) || ValidateRawPath(base) != nil || winsec.ValidateComponent(appName) != nil {
		return ""
	}
	return filepath.Join(base, appName, "logs")
}

func controlWindowsFile(f *os.File, fn func(windows.Handle) error) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var callErr error
	err = conn.Control(func(fd uintptr) {
		callErr = fn(windows.Handle(fd))
	})
	if err != nil {
		return err
	}
	return callErr
}

func hostWindowsError(err error) error {
	var kind error
	switch {
	case errors.Is(err, winsec.ErrReparsePoint):
		kind = ErrReparsePoint
	case errors.Is(err, winsec.ErrHardLink):
		kind = ErrHardLink
	case errors.Is(err, winsec.ErrNotRegular):
		kind = ErrNotRegular
	case errors.Is(err, winsec.ErrNotDir), errors.Is(err, windows.ERROR_DIRECTORY):
		kind = ErrNotDir
	case errors.Is(err, winsec.ErrIdentityChanged):
		kind = ErrIdentityChanged
	case errors.Is(err, winsec.ErrDirSyncUnsupported):
		kind = ErrDirSyncUnsupported
	case errors.Is(err, windows.ERROR_LOCK_VIOLATION):
		kind = ErrBusy
	case errors.Is(err, windows.ERROR_NOT_SAME_DEVICE):
		kind = ErrCrossDevice
	default:
		return err
	}
	return fmt.Errorf("%w: %w", kind, err)
}
