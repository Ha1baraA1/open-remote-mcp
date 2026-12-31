//go:build windows

package winsec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type TrustLevel uint8

const (
	// SecPrivate limits access to the current user, Administrators and SYSTEM.
	SecPrivate TrustLevel = iota
	// SecRestricted limits ownership and write access to those principals.
	SecRestricted
	// SecExecutable also trusts TrustedInstaller and checks effective ACEs.
	SecExecutable
)

const trustedInstallerSIDString = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

var trustedInstallerSID, _ = windows.StringToSid(trustedInstallerSIDString)

func TrustedPrincipal(sid, user *windows.SID, level TrustLevel) bool {
	if sid == nil || level > SecExecutable {
		return false
	}
	if trustedInstallerSID != nil && sid.Equals(trustedInstallerSID) {
		return level == SecExecutable
	}
	return (user != nil && sid.Equals(user)) ||
		sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}

// PrivateSecurityDescriptor gives the user, Administrators and SYSTEM full
// access to a new object and protects its DACL from inheritance.
func PrivateSecurityDescriptor(user *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	if user == nil || !user.IsValid() {
		return nil, errors.New("invalid user SID for private Windows ACL")
	}
	return windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.String() + ")")
}

// VerifyHandleSecurity checks the descriptor of the opened object.
func VerifyHandleSecurity(h windows.Handle, user *windows.SID, level TrustLevel, isDir bool, object string) error {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("inspect %s permissions: %w", object, err)
	}
	return VerifyDescriptor(sd, user, level, isDir, object)
}

func VerifyDescriptor(sd *windows.SECURITY_DESCRIPTOR, user *windows.SID, level TrustLevel, isDir bool, object string) error {
	if sd == nil || !sd.IsValid() {
		return fmt.Errorf("%s requires a valid Windows security descriptor", object)
	}
	owner, _, err := sd.Owner()
	if err != nil || !TrustedPrincipal(owner, user, level) {
		if level == SecExecutable {
			return fmt.Errorf("%s must be owned by the current user, Administrators, SYSTEM or TrustedInstaller", object)
		}
		return fmt.Errorf("%s must be owned by the current user, Administrators or SYSTEM", object)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("%s requires a restricted Windows ACL", object)
	}
	// The Windows-validated descriptor owns the ACL. Bound each ACE and SID
	// inside it before passing those SIDs to Windows APIs.
	header := unsafe.Slice((*byte)(unsafe.Pointer(acl)), aclHeaderSize)
	size := int(binary.LittleEndian.Uint16(header[2:4]))
	if size < aclHeaderSize {
		return fmt.Errorf("%s has an invalid Windows ACL", object)
	}
	data := unsafe.Slice((*byte)(unsafe.Pointer(acl)), size)
	err = verifyACL(data, user, level, isDir, object)
	runtime.KeepAlive(sd)
	return err
}

const aclHeaderSize = 8

func verifyACL(acl []byte, user *windows.SID, level TrustLevel, isDir bool, object string) error {
	const aceHeaderSize = 4
	const sidOffset = 8
	const sidHeaderSize = 8
	invalidACL := fmt.Errorf("%s has an invalid Windows ACL", object)
	if len(acl) < aclHeaderSize || int(binary.LittleEndian.Uint16(acl[2:4])) != len(acl) {
		return invalidACL
	}
	// FILE_DELETE_CHILD permits deleting children without DELETE on the child.
	const fileDeleteChild = 0x40
	const writes = windows.GENERIC_WRITE | windows.GENERIC_ALL | windows.WRITE_DAC |
		windows.WRITE_OWNER | windows.DELETE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
		windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | fileDeleteChild
	count := int(binary.LittleEndian.Uint16(acl[4:6]))
	offset := aclHeaderSize
	untrustedRead := false
	for range count {
		if len(acl)-offset < aceHeaderSize {
			return invalidACL
		}
		size := int(binary.LittleEndian.Uint16(acl[offset+2 : offset+4]))
		if size < aceHeaderSize || size%4 != 0 || size > len(acl)-offset {
			return invalidACL
		}
		ace := acl[offset : offset+size]
		offset += size
		if ace[0] == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace[0] != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s has an unsupported Windows ACL entry", object)
		}
		inheritOnly := ace[1]&windows.INHERIT_ONLY_ACE != 0
		inheritable := ace[1]&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) != 0
		if inheritOnly && (!isDir || !inheritable || level == SecExecutable) {
			continue
		}
		if len(ace) < sidOffset+sidHeaderSize {
			return invalidACL
		}
		sidData := ace[sidOffset:]
		if sidData[0] != 1 || sidData[1] > 15 || sidHeaderSize+4*int(sidData[1]) > len(sidData) {
			return invalidACL
		}
		sid := (*windows.SID)(unsafe.Pointer(&sidData[0]))
		if !sid.IsValid() {
			return invalidACL
		}
		// Inherited CREATOR OWNER resolves to the actual creator. Only a
		// trusted principal can create a child after the effective ACE check.
		if inheritOnly && sid.IsWellKnown(windows.WinCreatorOwnerSid) {
			continue
		}
		mask := binary.LittleEndian.Uint32(ace[4:sidOffset])
		if mask == 0 || TrustedPrincipal(sid, user, level) {
			continue
		}
		if mask&writes != 0 {
			return fmt.Errorf("%s must not be writable by other Windows users", object)
		}
		untrustedRead = true
	}
	if level == SecPrivate && untrustedRead {
		return fmt.Errorf("%s must not be accessible to other Windows users", object)
	}
	return nil
}
