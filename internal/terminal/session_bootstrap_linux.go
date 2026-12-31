//go:build linux

package terminal

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func sessionBootstrapPeer(conn *net.UnixConn) (sessionBootstrapPeerCred, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return sessionBootstrapPeerCred{}, err
	}
	var peer *unix.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return sessionBootstrapPeerCred{}, err
	}
	if peerErr != nil {
		return sessionBootstrapPeerCred{}, peerErr
	}
	return sessionBootstrapPeerCred{Pid: peer.Pid, Uid: peer.Uid}, nil
}

func sessionBootstrapExecutable() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", errors.New("terminal session bootstrap executable is unavailable")
	}
	if !executableFile(path) {
		return "", errors.New("terminal session bootstrap executable changed; restart the agent")
	}
	current, currentErr := os.Stat("/proc/self/exe")
	file, fileErr := os.Stat(path)
	if currentErr != nil || fileErr != nil || !os.SameFile(current, file) {
		return "", errors.New("terminal session bootstrap executable changed; restart the agent")
	}
	return path, nil
}

// Abstract Unix sockets create no on-disk environment files. Authenticate
// both ends with SO_PEERCRED because other users can discover socket names.
func newSessionBootstrap(instance string) (*net.UnixListener, string, error) {
	name := "@remote-mcp-bootstrap-" + instance
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	return listener, name, err
}

func newSessionBootstrapInDir(_, instance string) (*net.UnixListener, string, error) {
	return newSessionBootstrap(instance)
}
