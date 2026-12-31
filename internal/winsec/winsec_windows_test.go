//go:build windows

package winsec

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Ha1baraA1/open-remote-mcp/internal/testutil"
	"golang.org/x/sys/windows"
)

func TestValidateAgentUserSID(t *testing.T) {
	for _, tc := range []struct {
		name, sid string
		valid     bool
	}{
		{name: "LocalSystem", sid: "S-1-5-18"},
		{name: "LocalService", sid: "S-1-5-19"},
		{name: "NetworkService", sid: "S-1-5-20"},
		{name: "ordinary user", sid: "S-1-5-21-123-456-789-1001", valid: true},
		{name: "administrator user", sid: "S-1-5-21-123-456-789-500", valid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user, err := windows.StringToSid(tc.sid)
			testutil.NoError(t, err)
			if err := validateAgentUserSID(user); (err == nil) != tc.valid {
				t.Fatalf("validateAgentUserSID(%s) = %v, want valid %v", tc.sid, err, tc.valid)
			}
		})
	}
	testutil.Require(t, validateAgentUserSID(nil) != nil, "accepted a missing user SID")
}

func TestVerifyDescriptorTrustLevels(t *testing.T) {
	user, err := windows.StringToSid("S-1-5-21-123-456-789-1001")
	testutil.NoError(t, err)
	for _, tc := range []struct {
		name, dacl, owner string
		isDir             bool
		private           string
		restricted        string
		executable        string
	}{
		{name: "trusted principals", dacl: "(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.String() + ")"},
		{name: "untrusted read", dacl: "(A;;GR;;;WD)", private: "must not be accessible"},
		{name: "untrusted write", dacl: "(A;;GW;;;WD)", private: "writable", restricted: "writable", executable: "writable"},
		{name: "write check precedes private access", dacl: "(A;;GR;;;WD)(A;;GW;;;WD)", private: "writable", restricted: "writable", executable: "writable"},
		{name: "deny entry", dacl: "(D;;FA;;;WD)(A;;FA;;;" + user.String() + ")"},
		{name: "file inherit only entry", dacl: "(A;OICIIO;FA;;;WD)"},
		{name: "zero access", dacl: "(A;;0x00000000;;;WD)"},
		{name: "administrator delete child", isDir: true, dacl: "(A;;0x00000040;;;BA)"},
		{name: "untrusted delete child", isDir: true, dacl: "(A;;0x00000040;;;WD)", private: "writable", restricted: "writable", executable: "writable"},
		{name: "object inheritance", isDir: true, dacl: "(A;OIIO;GW;;;WD)", private: "writable", restricted: "writable"},
		{name: "container inheritance", isDir: true, dacl: "(A;CIIO;GW;;;WD)", private: "writable", restricted: "writable"},
		{name: "direct child inheritance", isDir: true, dacl: "(A;OICINPIO;GW;;;WD)", private: "writable", restricted: "writable"},
		{name: "inherited read", isDir: true, dacl: "(A;OIIO;GR;;;WD)", private: "accessible"},
		{name: "creator owner inheritance", isDir: true, dacl: "(A;OICIIO;FA;;;CO)"},
		{name: "effective creator owner", isDir: true, dacl: "(A;OICI;FA;;;CO)", private: "writable", restricted: "writable", executable: "writable"},
		{name: "deny inherited write", isDir: true, dacl: "(D;OICIIO;FA;;;WD)"},
		{name: "trusted installer owner", owner: trustedInstallerSIDString, dacl: "(A;;FA;;;SY)", private: "must be owned", restricted: "must be owned"},
		{name: "trusted installer write", dacl: "(A;;GW;;;" + trustedInstallerSIDString + ")", private: "writable", restricted: "writable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := tc.owner
			if owner == "" {
				owner = user.String()
			}
			sd, err := windows.SecurityDescriptorFromString("O:" + owner + "D:" + tc.dacl)
			testutil.NoError(t, err)
			for _, check := range []struct {
				name  string
				level TrustLevel
				want  string
			}{
				{name: "private", level: SecPrivate, want: tc.private},
				{name: "restricted", level: SecRestricted, want: tc.restricted},
				{name: "executable", level: SecExecutable, want: tc.executable},
			} {
				err := VerifyDescriptor(sd, user, check.level, tc.isDir, "test object")
				if check.want == "" && err != nil || check.want != "" && (err == nil || !strings.Contains(err.Error(), check.want)) {
					t.Errorf("%s descriptor returned %v, want %q", check.name, err, check.want)
				}
			}
		})
	}
	if err := VerifyDescriptor(nil, user, SecPrivate, false, "test object"); err == nil {
		t.Error("nil descriptor accepted")
	}
	noDACL, err := windows.SecurityDescriptorFromString("O:" + user.String())
	testutil.NoError(t, err)
	if err := VerifyDescriptor(noDACL, user, SecRestricted, false, "test object"); err == nil {
		t.Error("descriptor without a DACL accepted")
	}
}

func TestACLValidatesAllAllowedSIDs(t *testing.T) {
	acl := []byte{
		2, 0, 28, 0, 1, 0, 0, 0,
		0, 0, 20, 0, 0, 0, 0, 0,
		2, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
	}
	for _, level := range []TrustLevel{SecPrivate, SecRestricted, SecExecutable} {
		if err := verifyACL(acl, nil, level, false, "test object"); err == nil || !strings.Contains(err.Error(), "invalid Windows ACL") {
			t.Errorf("level %d accepted invalid zero-access SID: %v", level, err)
		}
	}
}

func TestDirectoryACLDoesNotTreatInheritOnlyWithoutInheritanceAsEffective(t *testing.T) {
	acl := []byte{
		2, 0, 28, 0, 1, 0, 0, 0,
		0, windows.INHERIT_ONLY_ACE, 20, 0, windows.FILE_WRITE_DATA, 0, 0, 0,
		1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, // Everyone SID
	}
	if err := verifyACL(acl, nil, SecRestricted, true, "test directory"); err != nil {
		t.Fatalf("non-inheritable inherit-only ACE was treated as effective: %v", err)
	}
	acl[9] |= windows.OBJECT_INHERIT_ACE
	testutil.Require(t, verifyACL(acl, nil, SecRestricted, true, "test directory") != nil, "inheritable write ACE was accepted")
}

func TestVerifyHandleSecurityUsesOpenedFile(t *testing.T) {
	user, err := CurrentUserSID()
	testutil.NoError(t, err)
	path := filepath.Join(t.TempDir(), "file")
	testutil.NoError(t, os.WriteFile(path, []byte("original"), 0600))
	name, err := windows.UTF16PtrFromString(path)
	testutil.NoError(t, err)
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.WRITE_DAC, ShareAll, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	file := os.NewFile(uintptr(h), path)
	defer file.Close()
	private := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + user.String() + ")"
	setHandleDACL(t, h, private)
	testutil.NoError(t, os.Rename(path, path+"-original"))
	testutil.NoError(t, os.WriteFile(path, []byte("replacement"), 0600))
	replacement, err := windows.CreateFile(name, windows.WRITE_DAC|windows.READ_CONTROL, ShareAll, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	testutil.NoError(t, err)
	defer windows.CloseHandle(replacement)
	setHandleDACL(t, replacement, private+"(A;;GW;;;WD)")
	if err := VerifyHandleSecurity(replacement, user, SecRestricted, false, "replacement"); err == nil {
		t.Fatal("descriptor check accepted the writable replacement")
	}
	if err := VerifyHandleSecurity(h, user, SecRestricted, false, "original"); err != nil {
		t.Fatalf("opened original was affected by replacement: %v", err)
	}
}

func TestOpenRelativeDirWithExplicitACLAccess(t *testing.T) {
	user, err := CurrentUserSID()
	testutil.NoError(t, err)
	root, _, err := OpenDirNoFollow(t.TempDir())
	testutil.NoError(t, err)
	defer root.Close()
	const name = "private"
	created, err := CreatePrivateRelative(root, name, user, windows.FILE_LIST_DIRECTORY, ShareAll,
		windows.FILE_CREATE, windows.FILE_DIRECTORY_FILE, windows.FILE_ATTRIBUTE_NORMAL)
	testutil.NoError(t, err)
	testutil.NoError(t, created.Close())

	dir, _, _, err := OpenRelativeNoFollow(root, name, DirReadAccess|windows.READ_CONTROL, windows.FILE_DIRECTORY_FILE)
	testutil.NoError(t, err)
	defer dir.Close()
	if err := VerifyHandleSecurity(windows.Handle(dir.Fd()), user, SecPrivate, true, "private directory"); err != nil {
		t.Fatalf("verify the opened directory handle: %v", err)
	}
}

func setHandleDACL(t *testing.T, h windows.Handle, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	testutil.NoError(t, err)
	acl, _, err := sd.DACL()
	if err == nil {
		err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	}
	runtime.KeepAlive(sd)
	testutil.NoError(t, err)
}
