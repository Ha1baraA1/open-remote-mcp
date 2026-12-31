//go:build linux || windows || darwin

// Package hostfs provides handle-relative access to files on the local host.
package hostfs

import (
	"errors"
	"io/fs"
	"os"
	"time"
)

type SecurityLevel uint8

const (
	SecDefault SecurityLevel = iota
	SecPrivate
	SecRestricted
	SecExecutable
)

type CreateMode uint8

const (
	CreateExclusive CreateMode = iota
	CreateOrOpen
)

// FileID identifies an object by its device and inode on Unix, or by its
// volume and file index on Windows.
type FileID struct {
	Dev uint64
	Ino uint64
}

func (id FileID) Valid() bool { return id.Ino != 0 }

// FileMeta describes the exact object opened or inspected.
type FileMeta struct {
	ID        FileID
	Size      int64
	ModTime   time.Time
	Mode      fs.FileMode
	Nlink     uint32
	IsDir     bool
	IsRegular bool
	IsReparse bool
}

// FileVersion records the attributes used to detect changes to an open file.
type FileVersion struct {
	ID       FileID
	Size     int64
	ModTime  time.Time
	Ctime    time.Time
	AttrMode uint32
	Nlink    uint32
}

func (v FileVersion) Equal(other FileVersion) bool {
	return v.ID == other.ID && v.Size == other.Size &&
		v.ModTime.Equal(other.ModTime) && v.Ctime.Equal(other.Ctime) &&
		v.AttrMode == other.AttrMode && v.Nlink == other.Nlink
}

// Dir holds an open directory. Relative operations use its handle even if the
// original path changes. Close it after all operations on it have finished.
type Dir struct {
	file *os.File
	path string
}

// Path returns the path checked when the directory was opened.
func (d *Dir) Path() string { return d.path }

func (d *Dir) Close() error { return d.file.Close() }

// ReadDir reads entries from the directory's current cursor. To authorize an
// entry, inspect it through an Open*NoFollow method on this directory.
func (d *Dir) ReadDir(n int) ([]os.DirEntry, error) { return d.file.ReadDir(n) }

func (d *Dir) Stat() (FileMeta, error) { return StatFile(d.file) }

func (d *Dir) VerifySecurity(sec SecurityLevel, object string) error {
	return VerifySecurity(d.file, sec, true, object)
}

// DirCreatedError reports a creation that took effect before opening or
// validating the new directory failed.
type DirCreatedError struct{ error }

func (e *DirCreatedError) Unwrap() error { return e.error }

var (
	ErrReparsePoint          = errors.New("symbolic links and reparse points are not permitted")
	ErrHardLink              = errors.New("hard-linked files are not permitted")
	ErrNotRegular            = errors.New("path is not a regular file")
	ErrNotDir                = errors.New("path is not a directory")
	ErrDirSyncUnsupported    = errors.New("directory sync is unavailable on this filesystem")
	ErrBusy                  = errors.New("file lock is held by another process")
	ErrCrossDevice           = errors.New("operation across filesystem boundaries is unsupported")
	ErrUnsupportedFilesystem = errors.New("target filesystem does not support atomic non-overwriting rename (renameat2 RENAME_NOREPLACE); FUSE, Android sdcard, SMB/CIFS, and FAT mounts are unsupported")
	ErrIdentityChanged       = errors.New("path does not identify the checked file")
)
