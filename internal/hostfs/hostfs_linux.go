package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const dirReadFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK

func ValidateRawPath(path string) error {
	if path == "" || strings.ContainsRune(path, 0) {
		return fmt.Errorf("%w: path must be nonempty and contain no NUL", fs.ErrInvalid)
	}
	return nil
}

func validateComponent(name string) error {
	if name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return fmt.Errorf("%w: expected a single path component", fs.ErrInvalid)
	}
	return ValidateRawPath(name)
}

func CanonicalKey(path string) string { return path }

func SamePath(a, b string) bool { return a == b }

// OpenDirNoFollow opens an absolute directory path without following any
// symbolic links. Only search access is required on its ancestors.
func OpenDirNoFollow(cleanAbs string) (*Dir, error) {
	if err := ValidateRawPath(cleanAbs); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(cleanAbs) {
		return nil, fmt.Errorf("%w: expected an absolute path", fs.ErrInvalid)
	}
	cleanAbs = filepath.Clean(cleanAbs)
	root := string(os.PathSeparator)
	const ancestorFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	flags := ancestorFlags
	if cleanAbs == root {
		flags = dirReadFlags
	}
	fd, err := unix.Open(root, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: root, Err: err}
	}
	for path := strings.TrimPrefix(cleanAbs, root); path != ""; {
		name, rest, more := strings.Cut(path, root)
		flags := dirReadFlags
		if more {
			flags = ancestorFlags
		}
		next, err := openAt(fd, name, flags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: cleanAbs, Err: err}
		}
		fd, path = next, rest
	}
	return &Dir{file: os.NewFile(uintptr(fd), cleanAbs), path: cleanAbs}, nil
}

// OpenDirResolved opens a directory and obtains the resolved path of that
// same handle. The caller can check the path against its policy.
func OpenDirResolved(path string) (*Dir, error) {
	if err := ValidateRawPath(path); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOTDIR) {
			err = errors.Join(ErrNotDir, err)
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	resolved, err := dirPathByFD(fd)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	return &Dir{file: os.NewFile(uintptr(fd), resolved), path: resolved}, nil
}

// CurrentPath returns the path reported by the kernel for the open directory.
func (d *Dir) CurrentPath() (string, error) {
	var path string
	err := d.WithFD(func(fd int) error {
		var err error
		path, err = dirPathByFD(fd)
		return err
	})
	return path, err
}

func dirPathByFD(fd int) (string, error) {
	resolved, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(resolved) {
		return "", errors.New("opened directory has no absolute path")
	}
	return resolved, nil
}

func StatNoFollow(path string) (FileMeta, error) {
	if err := ValidateRawPath(path); err != nil {
		return FileMeta{}, err
	}
	path = filepath.Clean(path)
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return FileMeta{}, &os.PathError{Op: "lstat", Path: path, Err: err}
	}
	return fileMeta(stat), nil
}

// WithFD calls use while the directory's file descriptor is held open.
// The descriptor is valid only during use. Leave both d and its descriptor
// open during use and wait for all operations to finish before closing d.
func (d *Dir) WithFD(use func(fd int) error) error {
	return withFD(d.file, use)
}

func withFD(file *os.File, use func(int) error) error {
	raw, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := raw.Control(func(fd uintptr) { opErr = use(int(fd)) }); err != nil {
		return err
	}
	return opErr
}

func statFile(file *os.File) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := withFD(file, func(fd int) error { return unix.Fstat(fd, &stat) })
	return stat, err
}

func StatFile(file *os.File) (FileMeta, error) {
	stat, err := statFile(file)
	if err != nil {
		return FileMeta{}, err
	}
	return fileMeta(stat), nil
}

func fileID(stat unix.Stat_t) FileID {
	return FileID{Dev: uint64(stat.Dev), Ino: stat.Ino}
}

func fileMeta(stat unix.Stat_t) FileMeta {
	mode := fs.FileMode(stat.Mode & 0777)
	if stat.Mode&unix.S_ISUID != 0 {
		mode |= fs.ModeSetuid
	}
	if stat.Mode&unix.S_ISGID != 0 {
		mode |= fs.ModeSetgid
	}
	if stat.Mode&unix.S_ISVTX != 0 {
		mode |= fs.ModeSticky
	}
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFREG:
	default:
		mode |= fs.ModeIrregular
	}
	return FileMeta{
		ID:        fileID(stat),
		Size:      stat.Size,
		ModTime:   time.Unix(stat.Mtim.Unix()).UTC(),
		Mode:      mode,
		Nlink:     uint32(stat.Nlink),
		IsDir:     mode.IsDir(),
		IsRegular: mode.IsRegular(),
		IsReparse: mode&fs.ModeSymlink != 0,
	}
}

func CaptureVersion(file *os.File) (FileVersion, error) {
	stat, err := statFile(file)
	if err != nil {
		return FileVersion{}, err
	}
	return fileVersion(stat), nil
}

func fileVersion(stat unix.Stat_t) FileVersion {
	return FileVersion{
		ID:       fileID(stat),
		Size:     stat.Size,
		ModTime:  time.Unix(stat.Mtim.Unix()).UTC(),
		Ctime:    time.Unix(stat.Ctim.Unix()).UTC(),
		AttrMode: uint32(stat.Mode),
		Nlink:    uint32(stat.Nlink),
	}
}

func openAt(parent int, name string, flags int, mode uint32) (int, error) {
	fd, err := unix.Openat(parent, name, flags, mode)
	switch {
	case errors.Is(err, unix.ELOOP):
		return -1, errors.Join(ErrReparsePoint, err)
	case errors.Is(err, unix.ENOTDIR):
		// O_DIRECTORY can return ENOTDIR for a symlink. This metadata-only
		// lookup distinguishes the error without attempting another open.
		var stat unix.Stat_t
		if unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			stat.Mode&unix.S_IFMT == unix.S_IFLNK {
			return -1, errors.Join(ErrReparsePoint, err)
		}
		return -1, errors.Join(ErrNotDir, err)
	default:
		return fd, err
	}
}

func (d *Dir) open(name string, flags int, mode uint32) (*os.File, unix.Stat_t, error) {
	path := filepath.Join(d.path, name)
	var fd int
	err := withFD(d.file, func(parent int) error {
		var err error
		fd, err = openAt(parent, name, flags, mode)
		return err
	})
	if err != nil {
		return nil, unix.Stat_t{}, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	if stat.Mode&unix.S_IFMT == unix.S_IFLNK {
		_ = unix.Close(fd)
		return nil, unix.Stat_t{}, &os.PathError{Op: "open", Path: path, Err: ErrReparsePoint}
	}
	return os.NewFile(uintptr(fd), path), stat, nil
}

func (d *Dir) OpenDirNoFollow(name string) (*Dir, FileMeta, error) {
	if err := validateComponent(name); err != nil {
		return nil, FileMeta{}, err
	}
	return d.openDirectory(name)
}

// Reopen obtains an independent directory cursor for the same object.
func (d *Dir) Reopen() (*Dir, FileMeta, error) { return d.openDirectory(".") }

func (d *Dir) openDirectory(name string) (*Dir, FileMeta, error) {
	file, stat, err := d.open(name, dirReadFlags, 0)
	if err != nil {
		return nil, FileMeta{}, err
	}
	return &Dir{file: file, path: file.Name()}, fileMeta(stat), nil
}

func (d *Dir) OpenFileReadNoFollow(name string) (*os.File, FileMeta, string, error) {
	if err := validateComponent(name); err != nil {
		return nil, FileMeta{}, "", err
	}
	const flags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	file, stat, err := d.open(name, flags, 0)
	if err != nil {
		return nil, FileMeta{}, "", err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = file.Close()
		return nil, FileMeta{}, "", ErrNotRegular
	}
	return file, fileMeta(stat), file.Name(), nil
}

// OpenEntryNoFollow opens a metadata-only handle to a directory entry.
func (d *Dir) OpenEntryNoFollow(name string) (*os.File, FileMeta, string, error) {
	if err := validateComponent(name); err != nil {
		return nil, FileMeta{}, "", err
	}
	file, stat, err := d.open(name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, FileMeta{}, "", err
	}
	return file, fileMeta(stat), file.Name(), nil
}

func (d *Dir) CreateDirNoFollow(name string, sec SecurityLevel) (*Dir, error) {
	if err := validateComponent(name); err != nil {
		return nil, err
	}
	if sec > SecRestricted {
		return nil, fmt.Errorf("%w: invalid creation security level", fs.ErrInvalid)
	}
	mode := uint32(0755)
	if sec == SecPrivate {
		mode = 0700
	}
	if err := withFD(d.file, func(parent int) error { return unix.Mkdirat(parent, name, mode) }); err != nil {
		return nil, &os.PathError{Op: "mkdir", Path: filepath.Join(d.path, name), Err: err}
	}
	file, stat, err := d.open(name, dirReadFlags, 0)
	if err != nil {
		return nil, &DirCreatedError{err}
	}
	if err := verifySecurity(stat, sec, true, "directory"); err != nil {
		_ = file.Close()
		return nil, &DirCreatedError{err}
	}
	return &Dir{file: file, path: file.Name()}, nil
}

func (d *Dir) CreateFileNoFollow(name string, sec SecurityLevel, mode CreateMode) (*os.File, error) {
	if err := validateComponent(name); err != nil {
		return nil, err
	}
	if sec > SecRestricted {
		return nil, fmt.Errorf("%w: invalid creation security level", fs.ErrInvalid)
	}
	flags := unix.O_RDWR | unix.O_CREAT | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	switch mode {
	case CreateExclusive:
		flags |= unix.O_EXCL
	case CreateOrOpen:
	default:
		return nil, fmt.Errorf("%w: invalid create mode", fs.ErrInvalid)
	}
	file, stat, err := d.open(name, flags, 0600)
	if err != nil {
		return nil, err
	}
	if err := verifySecurity(stat, sec, false, "file"); err != nil {
		_ = file.Close()
		return nil, err
	}
	if stat.Nlink != 1 {
		_ = file.Close()
		return nil, ErrHardLink
	}
	return file, nil
}

// CreatePrivateLogFile creates an exclusive owner-only regular file.
func (d *Dir) CreatePrivateLogFile(name string) (*os.File, error) {
	return d.CreateFileNoFollow(name, SecPrivate, CreateExclusive)
}

func (d *Dir) RenameNoFollow(src string, dstDir *Dir, dst string, replace bool) error {
	if err := validateComponent(src); err != nil {
		return err
	}
	if err := validateComponent(dst); err != nil {
		return err
	}
	err := withFD(d.file, func(fromFD int) error {
		stat, err := statRegularAt(fromFD, src)
		if err != nil {
			return err
		}
		if stat.Nlink != 1 {
			return ErrHardLink
		}
		return withFD(dstDir.file, func(toFD int) error {
			if replace {
				return unix.Renameat(fromFD, src, toFD, dst)
			}
			return renameNoReplace(fromFD, src, toFD, dst)
		})
	})
	return d.renameError(src, dstDir, dst, err)
}

// RenameDirNoFollow pins the source while prepare checks it and returns
// the destination parent, whose ownership transfers to this method.
func (d *Dir) RenameDirNoFollow(src string, prepare func(FileMeta, string) (*Dir, string, error)) error {
	source, meta, err := d.OpenDirNoFollow(src)
	if err != nil {
		return err
	}
	defer source.Close()
	dstDir, dst, err := prepare(meta, source.Path())
	if err != nil {
		return err
	}
	defer dstDir.Close()
	if err := validateComponent(dst); err != nil {
		return err
	}
	err = d.WithFD(func(fromFD int) error {
		return dstDir.WithFD(func(toFD int) error {
			var current unix.Stat_t
			if err := unix.Fstatat(fromFD, src, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if current.Mode&unix.S_IFMT != unix.S_IFDIR || fileID(current) != meta.ID {
				return ErrIdentityChanged
			}
			// Linux renames a name. An external writer can still race this last check.
			return renameNoReplace(fromFD, src, toFD, dst)
		})
	})
	return d.renameError(src, dstDir, dst, err)
}

func renameNoReplace(fromFD int, src string, toFD int, dst string) error {
	err := unix.Renameat2(fromFD, src, toFD, dst, unix.RENAME_NOREPLACE)
	switch err {
	case unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP:
		return errors.Join(ErrUnsupportedFilesystem, err)
	}
	return err
}

func (d *Dir) renameError(src string, dstDir *Dir, dst string, err error) error {
	if errors.Is(err, unix.EXDEV) {
		err = errors.Join(ErrCrossDevice, err)
	}
	if err != nil {
		return &os.LinkError{Op: "rename", Old: filepath.Join(d.path, src), New: filepath.Join(dstDir.path, dst), Err: err}
	}
	return nil
}

func statRegularAt(parent int, name string) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstatat(parent, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return stat, err
	}
	switch stat.Mode & unix.S_IFMT {
	case unix.S_IFLNK:
		return stat, ErrReparsePoint
	case unix.S_IFREG:
		return stat, nil
	default:
		return stat, ErrNotRegular
	}
}

func (d *Dir) DeleteNoFollow(name string) error { return d.delete(name, nil) }

func (d *Dir) DeleteVerified(name string, expected FileID) error {
	return d.delete(name, &expected)
}

func (d *Dir) delete(name string, expected *FileID) error {
	if err := validateComponent(name); err != nil {
		return err
	}
	err := withFD(d.file, func(parent int) error {
		stat, err := statRegularAt(parent, name)
		if err != nil {
			return err
		}
		if expected != nil && (!expected.Valid() || *expected != fileID(stat)) {
			return ErrIdentityChanged
		}
		return unix.Unlinkat(parent, name, 0)
	})
	if err != nil {
		return &os.PathError{Op: "unlink", Path: filepath.Join(d.path, name), Err: err}
	}
	return nil
}

// LockFile acquires an exclusive nonblocking lock. Closing the returned file
// releases the lock.
func (d *Dir) LockFile(name string, sec SecurityLevel) (*os.File, error) {
	file, err := d.CreateFileNoFollow(name, sec, CreateOrOpen)
	if err != nil {
		return nil, err
	}
	err = withFD(file, func(fd int) error { return unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) })
	if err != nil {
		_ = file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			err = errors.Join(ErrBusy, err)
		}
		return nil, err
	}
	return file, nil
}

func (d *Dir) Sync() error { return d.file.Sync() }

func VerifySecurity(file *os.File, sec SecurityLevel, isDir bool, object string) error {
	stat, err := statFile(file)
	if err != nil {
		return err
	}
	return verifySecurity(stat, sec, isDir, object)
}

func verifySecurity(stat unix.Stat_t, sec SecurityLevel, isDir bool, object string) error {
	kind := stat.Mode & unix.S_IFMT
	switch {
	case kind == unix.S_IFLNK:
		return ErrReparsePoint
	case isDir && kind != unix.S_IFDIR:
		return ErrNotDir
	case !isDir && kind != unix.S_IFREG:
		return ErrNotRegular
	}
	euid := uint32(os.Geteuid())
	switch sec {
	case SecDefault:
		return nil
	case SecPrivate:
		if stat.Uid != euid || stat.Mode&0077 != 0 {
			return fmt.Errorf("%s must be private to the current user", object)
		}
	case SecRestricted:
		if stat.Uid != euid || stat.Mode&0022 != 0 {
			return fmt.Errorf("%s must be owned by the current user and not writable by others", object)
		}
	case SecExecutable:
		trustedOwner := stat.Uid == 0 || (runtime.GOOS == "android" && stat.Uid == euid)
		if !trustedOwner || stat.Mode&0022 != 0 {
			return fmt.Errorf("%s must have a trusted owner and not be writable by others", object)
		}
	default:
		return fmt.Errorf("%w: invalid security level", fs.ErrInvalid)
	}
	return nil
}

func VerifyPersistentSecurity(file *os.File) error {
	return VerifySecurity(file, SecPrivate, false, "file")
}

// DefaultLogDir returns the standard path for application logs.
func DefaultLogDir(appName string) string {
	if validateComponent(appName) != nil {
		return ""
	}
	base := os.Getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) || ValidateRawPath(base) != nil {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) || ValidateRawPath(home) != nil {
			return ""
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, appName, "logs")
}
