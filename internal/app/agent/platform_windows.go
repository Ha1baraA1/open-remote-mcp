package agent

import (
	"log/slog"

	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func agentOSUser() (string, error) {
	sid, err := winsec.AgentUserSID()
	if err != nil {
		return "", err
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil || account == "" {
		return sid.String(), nil
	}
	if domain != "" {
		return domain + "\\" + account, nil
	}
	return account, nil
}

func currentAccountHomeDir() (string, error) { return "", nil }

func protectAgentProcess(log *slog.Logger) error {
	if windows.GetCurrentProcessToken().IsElevated() {
		log.Warn("agent is running with an elevated Windows token")
	}
	return nil
}

func agentDirectoryWritable(path string, createSubdir bool) error {
	name, err := windows.UTF16PtrFromString(winsec.ExtendedLocalPath(path))
	if err != nil {
		return err
	}
	// On a directory, these access bits mean add file and add subdirectory.
	access := uint32(windows.FILE_WRITE_DATA)
	if createSubdir {
		access = windows.FILE_APPEND_DATA
	}
	h, err := windows.CreateFile(name, access, winsec.ShareAll, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}
