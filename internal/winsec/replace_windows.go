//go:build windows

package winsec

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ReplaceRelativeNoFollow transfers the destination's DACL to an already
// prepared private stage and publishes it using the same opened stage handle.
func ReplaceRelativeNoFollow(parent *os.File, src, dst string, expected FileIdentity, original *os.File) (resultErr error) {
	const access = windows.FILE_GENERIC_WRITE | windows.DELETE | windows.WRITE_DAC
	stage, id, _, err := openRelativeNoFollow(parent, src, access, 0, windows.FILE_NON_DIRECTORY_FILE)
	if err != nil {
		return err
	}
	defer stage.Close()
	if !id.SameFile(expected) || id.Size != expected.Size || id.Nlink != 1 {
		return ErrIdentityChanged
	}
	stageHandle := windows.Handle(stage.Fd())
	defer func() {
		if resultErr != nil {
			// Retain DELETE access even if the copied DACL denies a new open.
			if err := DeleteHandle(stageHandle, false); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("discard replacement stage: %w", err))
			}
		}
	}()
	err = copyFileDACL(windows.Handle(original.Fd()), stageHandle)
	runtime.KeepAlive(original)
	if err != nil {
		return fmt.Errorf("preserve destination DACL: %w", err)
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	path, err := FinalPathByFile(parent)
	if err != nil {
		return err
	}
	if !strings.EqualFold(path, parent.Name()) {
		return ErrIdentityChanged
	}
	return RenameOpenFile(stage, parent, dst, true)
}

func copyFileDACL(original, stage windows.Handle) error {
	sd, err := windows.GetSecurityInfo(original, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetSecurityInfo(stage, windows.SE_FILE_OBJECT, flags, nil, nil, acl, nil); err != nil {
		return err
	}
	// Refuse to publish if filesystem inheritance changed the requested ACL.
	stored, err := windows.GetSecurityInfo(stage, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	storedACL, _, err := stored.DACL()
	if err != nil {
		return err
	}
	storedControl, _, err := stored.Control()
	if err != nil {
		return err
	}
	same := storedControl&windows.SE_DACL_PROTECTED == control&windows.SE_DACL_PROTECTED && equalACL(acl, storedACL)
	runtime.KeepAlive(sd)
	runtime.KeepAlive(stored)
	if !same {
		return errors.New("replacement DACL differs from the original")
	}
	return nil
}

func equalACL(a, b *windows.ACL) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.AceCount != b.AceCount {
		return false
	}
	for i := range uint32(a.AceCount) {
		var first, second *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(a, i, &first) != nil || windows.GetAce(b, i, &second) != nil || first.Header.AceSize != second.Header.AceSize {
			return false
		}
		length := int(first.Header.AceSize)
		if !bytes.Equal(unsafe.Slice((*byte)(unsafe.Pointer(first)), length), unsafe.Slice((*byte)(unsafe.Pointer(second)), length)) {
			return false
		}
	}
	return true
}
