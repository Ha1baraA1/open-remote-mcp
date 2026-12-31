package config

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

func readAgentConfig(path string) ([]byte, error) {
	parent, err := hostfs.OpenDirNoFollow(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	f, meta, _, err := parent.OpenFileReadNoFollow(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if meta.Size > maxConfigBytes {
		return nil, errors.New("config exceeds 1 MiB")
	}
	if err := verifyAgentConfigFile(f); err != nil {
		return nil, err
	}
	return readConfigFile(f)
}

func verifyAgentConfigFile(file *os.File) error {
	user, err := winsec.AgentUserSID()
	if err != nil {
		return err
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var verifyErr error
	if err := conn.Control(func(fd uintptr) {
		verifyErr = winsec.VerifyHandleSecurity(windows.Handle(fd), user, winsec.SecRestricted, false, "Agent config")
	}); err != nil {
		return err
	}
	return verifyErr
}
