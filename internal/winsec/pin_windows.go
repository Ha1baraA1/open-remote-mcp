//go:build windows

package winsec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const pinnedShare = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE

type PinOpts struct {
	IsDir     bool
	DenyWrite bool
	Checked   *os.File
	ACLPolicy *TrustLevel
	MaxUTF16  bool
}

// PinPath holds each path component open without delete sharing. The release
// function closes the whole chain and may be called more than once.
func PinPath(ctx context.Context, cleanAbs string, user *windows.SID, opts PinOpts) (_ []*os.File, _ func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := validateLocalAbsolutePath(cleanAbs); err != nil {
		return nil, nil, err
	}
	cleanAbs = filepath.Clean(cleanAbs)
	dirPath := cleanAbs
	if !opts.IsDir {
		dirPath = filepath.Dir(cleanAbs)
	}
	if opts.MaxUTF16 && (len(utf16.Encode([]rune(dirPath))) >= 248 || len(utf16.Encode([]rune(cleanAbs))) >= 260) {
		return nil, nil, errors.New("path exceeds the Windows process path limit")
	}
	var want FileIdentity
	if opts.Checked != nil {
		want, err = StatFile(opts.Checked)
		if err != nil {
			return nil, nil, err
		}
	}

	root := filepath.VolumeName(cleanAbs) + string(filepath.Separator)
	rootHandle, err := openLocalNoFollow(root,
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE, pinnedShare)
	if err != nil {
		return nil, nil, err
	}
	held := []*os.File{os.NewFile(uintptr(rootHandle), root)}
	release := sync.OnceFunc(func() {
		for i := len(held) - 1; i >= 0; i-- {
			_ = held[i].Close()
		}
	})
	defer func() {
		if err != nil {
			release()
		}
	}()

	got, err := StatHandle(rootHandle)
	if err != nil {
		return nil, nil, err
	}
	if got.IsReparsePoint() {
		return nil, nil, ErrReparsePoint
	}
	if !got.IsDir() {
		return nil, nil, ErrNotDir
	}
	if root == cleanAbs && !opts.IsDir {
		return nil, nil, ErrNotRegular
	}

	for rest := strings.TrimPrefix(cleanAbs, root); rest != ""; {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var part string
		part, rest, _ = strings.Cut(rest, string(filepath.Separator))
		var access uint32
		share := uint32(pinnedShare)
		options := uint32(windows.FILE_NON_DIRECTORY_FILE)
		isDir := rest != "" || opts.IsDir
		if isDir {
			access |= windows.FILE_LIST_DIRECTORY
			options = windows.FILE_DIRECTORY_FILE
		} else if opts.DenyWrite {
			access |= windows.FILE_READ_DATA
			share = windows.FILE_SHARE_READ
		}
		if opts.ACLPolicy != nil {
			access |= windows.READ_CONTROL
		}
		next, id, _, err := openRelativeNoFollow(held[len(held)-1], part, access, share, options)
		if err != nil {
			return nil, nil, err
		}
		held = append(held, next)
		if opts.ACLPolicy != nil {
			err = VerifyHandleSecurity(windows.Handle(next.Fd()), user, *opts.ACLPolicy, isDir, "pinned path component")
			if err != nil {
				return nil, nil, err
			}
		}
		got = id
	}
	if opts.Checked != nil && !got.SameFile(want) {
		return nil, nil, ErrIdentityChanged
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return held, release, nil
}

// VerifyExecutablePath checks and pins a local executable. A symbolic link is
// resolved only after checking the link and its ancestors with SecExecutable.
func VerifyExecutablePath(ctx context.Context, candidate string, user *windows.SID, keepPinned bool) (string, func(), error) {
	level := SecExecutable
	opts := PinOpts{ACLPolicy: &level, MaxUTF16: true}
	pins, release, err := PinPath(ctx, candidate, user, opts)
	if errors.Is(err, ErrReparsePoint) {
		resolved, linkErr := resolveExecutableLink(ctx, filepath.Clean(candidate), user, opts)
		if linkErr != nil {
			return "", nil, linkErr
		}
		pins, release, err = PinPath(ctx, resolved, user, opts)
	}
	if err != nil {
		return "", nil, err
	}
	resolved := pins[len(pins)-1].Name()
	if !keepPinned {
		release()
		return resolved, nil, nil
	}
	return resolved, release, nil
}

func resolveExecutableLink(ctx context.Context, candidate string, user *windows.SID, opts PinOpts) (string, error) {
	opts.IsDir = true
	parents, release, err := PinPath(ctx, filepath.Dir(candidate), user, opts)
	if err != nil {
		return "", err
	}
	defer release()
	name := filepath.Base(candidate)
	h, err := ntCreateRelative(parents[len(parents)-1], name, windows.READ_CONTROL, pinnedShare,
		windows.FILE_OPEN, 0, windows.FILE_ATTRIBUTE_NORMAL, nil)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	var info struct {
		attributes uint32
		tag        uint32
	}
	err = windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)))
	if err != nil {
		return "", err
	}
	if info.attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 || info.tag != windows.IO_REPARSE_TAG_SYMLINK {
		return "", ErrReparsePoint
	}
	if err := VerifyHandleSecurity(h, user, SecExecutable, false, "executable symbolic link"); err != nil {
		return "", err
	}
	link, err := canonicalRelativePath(h, name)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(link)
}
