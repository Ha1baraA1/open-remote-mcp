//go:build windows

package winsec

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileNameNormalized      = 0x0
	volumeNameDOS           = 0x0
	fileRenameInformationEx = 65 // FileRenameInformationEx is not exported by x/sys/windows.
)

var (
	ErrReparsePoint       = errors.New("reparse points are not permitted")
	ErrNotDir             = errors.New("path is not a directory")
	ErrNotRegular         = errors.New("path is not a regular file")
	ErrHardLink           = errors.New("path must be a singly linked regular file")
	ErrIdentityChanged    = errors.New("path does not identify the checked file")
	ErrDirSyncUnsupported = errors.New("windows directory flush unsupported")
)

type fileRenameInformation struct {
	Flags          uint32
	RootDirectory  windows.Handle
	FileNameLength uint32
	FileName       [1]uint16
}

// ShareAll permits concurrent read/write/delete sharing so opened handles do
// not block atomic rename replacement on Windows.
const ShareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

// DirReadAccess permits enumeration and metadata queries on a directory.
const DirReadAccess = windows.FILE_LIST_DIRECTORY | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE

// FileIdentity captures Windows handle-level identity and metadata without
// following reparse points.
type FileIdentity struct {
	Volume     uint32
	Index      uint64
	Attributes uint32
	Nlink      uint32
	Size       int64
	LastWrite  windows.Filetime
}

func (id FileIdentity) IsDir() bool {
	return id.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0
}

func (id FileIdentity) IsReparsePoint() bool {
	return id.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func (id FileIdentity) IsRegular() bool {
	return id.Attributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) == 0
}

func (id FileIdentity) SameFile(other FileIdentity) bool {
	return id.Index != 0 && id.Volume == other.Volume && id.Index == other.Index
}

// IsReservedDeviceName reports whether a path component matches a Windows
// legacy DOS device name (with or without an extension).
func IsReservedDeviceName(name string) bool {
	base := name
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.TrimRight(base, " ")
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM¹", "COM²", "COM³",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT¹", "LPT²", "LPT³":
		return true
	default:
		return false
	}
}

// ValidateComponent rejects path components that can escape or confuse Windows
// path resolution (separators, colons/ADS, reserved device names, trailing
// spaces or dots).
func ValidateComponent(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("invalid Windows path component")
	}
	if !utf8.ValidString(name) || strings.ContainsAny(name, "\\/:\"*?<>|") ||
		strings.ContainsFunc(name, func(r rune) bool { return r < 32 }) {
		return errors.New("invalid character in Windows path component")
	}
	if last := name[len(name)-1]; last == ' ' || last == '.' {
		return errors.New("trailing space or dot is not permitted in Windows path component")
	}
	if IsReservedDeviceName(name) {
		return errors.New("reserved Windows device name is not permitted")
	}
	return nil
}

// ValidateRawPath rejects UNC paths, device namespaces (\\?\, \\.\),
// drive-relative paths (C:foo), root-relative paths (\foo), NTFS ADS colons,
// reserved device names, and trailing dots/spaces in any component.
func ValidateRawPath(name string) error {
	if name == "" || strings.ContainsRune(name, 0) {
		return errors.New("path is required")
	}
	if strings.HasPrefix(name, `\\`) || strings.HasPrefix(name, "//") {
		return errors.New("UNC and device namespace paths are not permitted")
	}
	if name[0] == '\\' || name[0] == '/' {
		return errors.New("root-relative Windows paths are not permitted")
	}
	rest := name
	if len(name) >= 2 && name[1] == ':' {
		drive := name[0]
		if !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) {
			return errors.New("invalid Windows drive letter")
		}
		if len(name) < 3 || (name[2] != '\\' && name[2] != '/') {
			return errors.New("drive-relative Windows paths are not permitted")
		}
		rest = name[3:]
	}
	if strings.ContainsRune(rest, ':') {
		return errors.New("alternate data streams are not permitted")
	}
	// Check raw components before filepath.Clean so trailing dots/spaces or
	// reserved names cannot be masked.
	for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' }) {
		if part == "." || part == ".." {
			continue
		}
		if err := ValidateComponent(part); err != nil {
			return err
		}
	}
	return nil
}

// ExtendedLocalPath prefixes a clean local drive-qualified path with \\?\
// so Win32 APIs handle long paths without MAX_PATH truncation.
func ExtendedLocalPath(cleanAbs string) string {
	if strings.HasPrefix(cleanAbs, `\\?\`) {
		return cleanAbs
	}
	return `\\?\` + cleanAbs
}

func StatHandle(h windows.Handle) (FileIdentity, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return FileIdentity{}, err
	}
	return FileIdentity{
		Volume:     info.VolumeSerialNumber,
		Index:      uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow),
		Attributes: info.FileAttributes,
		Nlink:      info.NumberOfLinks,
		Size:       int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow),
		LastWrite:  info.LastWriteTime,
	}, nil
}

func StatFile(f *os.File) (FileIdentity, error) {
	id, err := StatHandle(windows.Handle(f.Fd()))
	runtime.KeepAlive(f)
	return id, err
}

// OpenDirNoFollow opens an existing local directory without following a
// reparse point at the final component.
func OpenDirNoFollow(cleanAbs string) (*os.File, FileIdentity, error) {
	h, err := openLocalNoFollow(cleanAbs, DirReadAccess, ShareAll)
	if err != nil {
		return nil, FileIdentity{}, err
	}
	f, id, _, err := checkedRelativeFile(h, filepath.Base(filepath.Clean(cleanAbs)), windows.FILE_DIRECTORY_FILE)
	return f, id, err
}

// StatPathNoFollow inspects a local path without following its final component.
func StatPathNoFollow(cleanAbs string) (FileIdentity, error) {
	h, err := openLocalNoFollow(cleanAbs, windows.FILE_READ_ATTRIBUTES, ShareAll)
	if err != nil {
		return FileIdentity{}, err
	}
	defer windows.CloseHandle(h)
	return StatHandle(h)
}

func validateLocalAbsolutePath(path string) error {
	if err := ValidateRawPath(path); err != nil {
		return err
	}
	if !filepath.IsAbs(path) {
		return errors.New("absolute Windows drive path is required")
	}
	return nil
}

func openLocalNoFollow(cleanAbs string, access, share uint32) (windows.Handle, error) {
	if err := validateLocalAbsolutePath(cleanAbs); err != nil {
		return 0, err
	}
	ptr, err := windows.UTF16PtrFromString(ExtendedLocalPath(filepath.Clean(cleanAbs)))
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(
		ptr,
		access,
		share,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return 0, ntPathError("open", cleanAbs, err)
	}
	return h, nil
}

func ntPathError(op, name string, err error) error {
	if err == nil {
		return nil
	}
	return &os.PathError{Op: op, Path: name, Err: windowsFileError(err)}
}

func windowsFileError(err error) error {
	var st windows.NTStatus
	if errors.As(err, &st) {
		switch st {
		case windows.STATUS_REPARSE_POINT_ENCOUNTERED, windows.STATUS_REPARSE_POINT_NOT_RESOLVED:
			return ErrReparsePoint
		case windows.STATUS_NOT_A_DIRECTORY:
			return ErrNotDir
		case windows.STATUS_FILE_IS_A_DIRECTORY:
			return ErrNotRegular
		default:
			return st.Errno()
		}
	} else if errors.Is(err, windows.ERROR_DIRECTORY) {
		return ErrNotDir
	}
	return err
}

func ntCreateRelative(parent *os.File, name string, access, share, disposition, options, attrs uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	if err := ValidateComponent(name); err != nil {
		return 0, err
	}
	uname, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := &windows.OBJECT_ATTRIBUTES{
		Length:             uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory:      windows.Handle(parent.Fd()),
		ObjectName:         uname,
		Attributes:         windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		SecurityDescriptor: sd,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(
		&h,
		access|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		oa,
		&iosb,
		nil,
		attrs,
		share,
		disposition,
		options|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT,
		0,
		0,
	)
	runtime.KeepAlive(parent)
	runtime.KeepAlive(uname)
	runtime.KeepAlive(sd)
	if err != nil {
		return 0, ntPathError("open", name, err)
	}
	return h, nil
}

var finalPathBufferPool = sync.Pool{New: func() any { return new([512]uint16) }}

// FinalPathByHandle resolves the canonical long DOS path for an open handle.
// It rejects UNC paths and strips the \\?\ extended-length prefix.
func FinalPathByHandle(h windows.Handle) (string, error) {
	base := finalPathBufferPool.Get().(*[512]uint16)
	defer finalPathBufferPool.Put(base)
	buf := base[:]
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), fileNameNormalized|volumeNameDOS)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", errors.New("empty final path")
		}
		if int(n) < len(buf) {
			raw := strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
			volume := filepath.VolumeName(raw)
			if len(volume) != 2 || volume[1] != ':' || !filepath.IsAbs(raw) {
				return "", errors.New("final path is not a local drive path")
			}
			return filepath.Clean(raw), nil
		}
		buf = make([]uint16, n+1)
	}
}

// FinalPathByFile resolves the canonical long DOS path for an open *os.File.
func FinalPathByFile(f *os.File) (string, error) {
	p, err := FinalPathByHandle(windows.Handle(f.Fd()))
	runtime.KeepAlive(f)
	return p, err
}

// OpenRelativeNoFollow opens a single child component relative to a pinned
// directory handle without following reparse points or 8.3 short-name aliases.
func OpenRelativeNoFollow(parent *os.File, name string, access, options uint32) (*os.File, FileIdentity, string, error) {
	return openRelativeNoFollow(parent, name, access, ShareAll, options)
}

func openRelativeNoFollow(parent *os.File, name string, access, share, options uint32) (*os.File, FileIdentity, string, error) {
	h, err := ntCreateRelative(parent, name, access, share, windows.FILE_OPEN, options, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if err != nil {
		return nil, FileIdentity{}, "", err
	}
	return checkedRelativeFile(h, name, options)
}

func canonicalRelativePath(h windows.Handle, name string) (string, error) {
	finalPath, err := FinalPathByHandle(h)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(filepath.Base(finalPath), name) {
		return "", errors.New("path component does not match canonical name")
	}
	return finalPath, nil
}

func inspectRelativeHandle(h windows.Handle, name string, options uint32) (FileIdentity, string, error) {
	id, err := StatHandle(h)
	if err != nil {
		return FileIdentity{}, "", err
	}
	switch {
	case id.IsReparsePoint():
		return FileIdentity{}, "", ErrReparsePoint
	case options&windows.FILE_DIRECTORY_FILE != 0 && !id.IsDir():
		return FileIdentity{}, "", ErrNotDir
	case options&windows.FILE_NON_DIRECTORY_FILE != 0 && !id.IsRegular():
		return FileIdentity{}, "", ErrNotRegular
	}
	finalPath, err := canonicalRelativePath(h, name)
	return id, finalPath, err
}

func checkedRelativeFile(h windows.Handle, name string, options uint32) (*os.File, FileIdentity, string, error) {
	id, finalPath, err := inspectRelativeHandle(h, name, options)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, FileIdentity{}, "", err
	}
	return os.NewFile(uintptr(h), finalPath), id, finalPath, nil
}

// CreateDirRelativeNoFollow atomically creates a single child directory
// relative to a pinned directory handle without following reparse points.
// The boolean reports whether creation succeeded, even if inspection fails.
func CreateDirRelativeNoFollow(parent *os.File, name string) (*os.File, bool, error) {
	const options = windows.FILE_DIRECTORY_FILE
	h, err := ntCreateRelative(parent, name, DirReadAccess, ShareAll,
		windows.FILE_CREATE, options, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if err != nil {
		return nil, false, err
	}
	f, _, _, err := checkedRelativeFile(h, name, options)
	return f, true, err
}

// CreateFileRelativeNoFollow creates or opens a regular file inheriting the
// parent DACL. The disposition must be FILE_CREATE or FILE_OPEN_IF.
func CreateFileRelativeNoFollow(parent *os.File, name string, disposition uint32) (*os.File, error) {
	if disposition != windows.FILE_CREATE && disposition != windows.FILE_OPEN_IF {
		return nil, errors.New("invalid Windows file create disposition")
	}
	const options = windows.FILE_NON_DIRECTORY_FILE
	h, err := ntCreateRelative(parent, name, windows.GENERIC_READ|windows.GENERIC_WRITE, ShareAll,
		disposition, options, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if err != nil {
		return nil, err
	}
	f, _, _, err := checkedRelativeFile(h, name, options)
	return f, err
}

// CreatePrivateRelative atomically applies a private DACL to a newly created
// object. Windows ignores the supplied DACL when it opens an existing object,
// so an open disposition also verifies the effective DACL on that handle.
func CreatePrivateRelative(parent *os.File, name string, user *windows.SID, access, share, disposition, options, attrs uint32) (*os.File, error) {
	switch disposition {
	case windows.FILE_CREATE, windows.FILE_OPEN_IF, windows.FILE_OPEN:
	default:
		return nil, errors.New("invalid Windows private create disposition")
	}
	sd, err := PrivateSecurityDescriptor(user)
	if err != nil {
		return nil, err
	}
	if disposition != windows.FILE_CREATE {
		access |= windows.READ_CONTROL
	}
	h, err := ntCreateRelative(parent, name, access, share, disposition, options, attrs, sd)
	if err != nil {
		return nil, err
	}
	f, id, _, err := checkedRelativeFile(h, name, options)
	if err != nil {
		return nil, err
	}
	if disposition != windows.FILE_CREATE {
		if err := VerifyHandleSecurity(h, user, SecPrivate, id.IsDir(), "private file"); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return f, nil
}

// DeleteHandle requests POSIX deletion of an already verified handle.
func DeleteHandle(h windows.Handle, ignoreReadOnly bool) error {
	flags := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS |
		windows.FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK)
	if ignoreReadOnly {
		flags |= windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE
	}
	var iosb windows.IO_STATUS_BLOCK
	err := windows.NtSetInformationFile(h, &iosb, (*byte)(unsafe.Pointer(&flags)),
		uint32(unsafe.Sizeof(flags)), windows.FileDispositionInformationEx)
	return windowsFileError(err)
}

// DeleteRelativeNoFollow deletes a regular file by its opened handle.
func DeleteRelativeNoFollow(parent *os.File, name string) error {
	return deleteRelative(parent, name, nil)
}

// DeleteRelativeVerified deletes the file only if it still has the expected
// volume and index.
func DeleteRelativeVerified(parent *os.File, name string, expected FileIdentity) error {
	return deleteRelative(parent, name, &expected)
}

func deleteRelative(parent *os.File, name string, expected *FileIdentity) error {
	f, id, _, err := OpenRelativeNoFollow(parent, name, windows.DELETE, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	if expected != nil && !id.SameFile(*expected) {
		_ = f.Close()
		return ErrIdentityChanged
	}
	err = DeleteHandle(windows.Handle(f.Fd()), false)
	return errors.Join(ntPathError("delete", name, err), f.Close())
}

// RenameRelativeNoFollow atomically renames a singly linked regular file from
// srcParent/srcName to dstParent/dstName relative to pinned directory handles,
// avoiding full-path TOCTOU windows, reparse-point traversal, and 8.3 short-name
// aliases.
func RenameRelativeNoFollow(srcParent *os.File, srcName string, dstParent *os.File, dstName string, replace bool) error {
	source, id, _, err := OpenRelativeNoFollow(srcParent, srcName, windows.DELETE, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer source.Close()
	if id.Nlink != 1 {
		return ErrHardLink
	}
	return RenameOpenFile(source, dstParent, dstName, replace)
}

// RenameOpenFile renames the opened file without resolving its source name
// again. The caller must check the file and open it with DELETE access.
func RenameOpenFile(source, dstParent *os.File, dstName string, replace bool) error {
	if err := ValidateComponent(dstName); err != nil {
		return err
	}
	u16, err := windows.UTF16FromString(dstName)
	if err != nil {
		return err
	}
	u16 = u16[:len(u16)-1]
	nameBytes := len(u16) * 2
	nameOffset := unsafe.Offsetof(fileRenameInformation{}.FileName)
	bufLen := int(nameOffset) + nameBytes
	if minSize := int(unsafe.Sizeof(fileRenameInformation{})); bufLen < minSize {
		bufLen = minSize
	}
	buf := make([]byte, bufLen)
	info := (*fileRenameInformation)(unsafe.Pointer(&buf[0]))
	info.RootDirectory = windows.Handle(dstParent.Fd())
	info.FileNameLength = uint32(nameBytes)
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[nameOffset])), len(u16)), u16)

	var iosb windows.IO_STATUS_BLOCK
	info.Flags = windows.FILE_RENAME_POSIX_SEMANTICS
	if replace {
		info.Flags |= windows.FILE_RENAME_REPLACE_IF_EXISTS
	}
	err = windows.NtSetInformationFile(windows.Handle(source.Fd()), &iosb, &buf[0], uint32(len(buf)), fileRenameInformationEx)
	runtime.KeepAlive(source)
	runtime.KeepAlive(dstParent)
	runtime.KeepAlive(buf)
	return ntPathError("rename", dstName, err)
}

func SyncDir(dir *os.File) error {
	err := windows.FlushFileBuffers(windows.Handle(dir.Fd()))
	runtime.KeepAlive(dir)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		return ErrDirSyncUnsupported
	}
	return err
}

func CheckPersistentACLs(h windows.Handle) error {
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, nil, 0); err != nil {
		return fmt.Errorf("inspect Windows filesystem ACL support: %w", err)
	}
	if flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return errors.New("Windows filesystem does not support persistent ACLs")
	}
	return nil
}
