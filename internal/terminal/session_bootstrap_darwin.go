//go:build darwin

package terminal

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

var bootExecutableInfo, bootExecutableErr = func() (os.FileInfo, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return os.Stat(path)
}()

func sessionBootstrapPeer(conn *net.UnixConn) (sessionBootstrapPeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return sessionBootstrapPeerCred{}, err
	}
	var cred *unix.Xucred
	var pid int
	var credErr, pidErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if credErr == nil {
			pid, pidErr = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
		}
	}); err != nil {
		return sessionBootstrapPeerCred{}, err
	}
	if credErr != nil {
		return sessionBootstrapPeerCred{}, credErr
	}
	if pidErr != nil {
		return sessionBootstrapPeerCred{}, pidErr
	}
	if pid <= 0 {
		return sessionBootstrapPeerCred{}, errors.New("invalid bootstrap peer pid")
	}
	return sessionBootstrapPeerCred{Pid: int32(pid), Uid: cred.Uid}, nil
}

func sessionBootstrapExecutable() (string, error) {
	path, err := os.Executable()
	if err != nil || bootExecutableErr != nil {
		return "", errors.New("terminal session bootstrap executable is unavailable")
	}
	if !executableFile(path) {
		return "", errors.New("terminal session bootstrap executable changed; restart the agent")
	}
	file, err := os.Stat(path)
	if err != nil || !os.SameFile(bootExecutableInfo, file) {
		return "", errors.New("terminal session bootstrap executable changed; restart the agent")
	}
	return path, nil
}

// Darwin lacks abstract sockets; bind a short-lived socket inside the already
// private (0700) tmux runtime directory and authenticate with LOCAL_PEERCRED
// and LOCAL_PEERPID.
func newSessionBootstrapInDir(socketDir, instance string) (*net.UnixListener, string, error) {
	if !filepath.IsAbs(socketDir) || strings.ContainsRune(socketDir, 0) {
		return nil, "", errors.New("invalid bootstrap socket directory")
	}
	var st unix.Stat_t
	if err := unix.Lstat(socketDir, &st); err != nil {
		return nil, "", err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0077 != 0 {
		return nil, "", errors.New("bootstrap socket directory must be a private directory owned by the user")
	}
	token := instance
	if len(token) > 16 {
		token = token[:16]
	}
	if token == "" || strings.ContainsAny(token, "/\x00") {
		return nil, "", errors.New("invalid bootstrap instance token")
	}
	sockPath := filepath.Join(socketDir, "b-"+token+".s")
	if len(sockPath) >= len(unix.RawSockaddrUnix{}.Path) {
		return nil, "", errors.New("bootstrap socket path exceeds sockaddr_un limit")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, "", err
	}
	listener.SetUnlinkOnClose(true)
	return listener, sockPath, nil
}
