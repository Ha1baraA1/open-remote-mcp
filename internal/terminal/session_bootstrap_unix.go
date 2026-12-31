//go:build linux || darwin

package terminal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const sessionBootstrapArg = "--remote-mcp-terminal-bootstrap-v1"

type sessionBootstrapSpec struct {
	Program string
	Args    []string
	Env     []string
}

type sessionBootstrapPeerCred struct {
	Pid int32
	Uid uint32
}

// JSON encodes byte slices as base64 to preserve Unix argv and environment
// values that cannot be represented as UTF-8.
type sessionBootstrapWire struct {
	Program []byte   `json:"program"`
	Args    [][]byte `json:"args"`
	Env     [][]byte `json:"env"`
}

func bootstrapBytes(values []string) [][]byte {
	out := make([][]byte, len(values))
	for i, value := range values {
		out[i] = []byte(value)
	}
	return out
}

func bootstrapStrings(values [][]byte) []string {
	out := make([]string, len(values))
	for i, value := range values {
		out[i] = string(value)
	}
	return out
}

// tmux starts a copy of the current executable in each pane. The copy receives
// its environment over a short-lived, authenticated Unix socket and replaces
// itself with the requested program, without putting environment values in argv.
func init() {
	if len(os.Args) != 5 || os.Args[1] != sessionBootstrapArg {
		return
	}
	if err := runSessionBootstrap(os.Args[2], os.Args[3], os.Args[4]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "terminal session bootstrap failed")
	}
	os.Exit(127)
}

func runSessionBootstrap(socket, parent, deadlineNanos string) error {
	parentPID, err := strconv.ParseInt(parent, 10, 32)
	if err != nil || parentPID <= 0 {
		return errors.New("invalid bootstrap parent")
	}
	nanos, err := strconv.ParseInt(deadlineNanos, 10, 64)
	if err != nil || nanos <= 0 {
		return errors.New("invalid bootstrap deadline")
	}
	deadline := time.Unix(0, nanos)
	dialer := net.Dialer{Deadline: deadline}
	connection, err := dialer.Dial("unix", socket)
	if err != nil {
		return err
	}
	defer connection.Close()
	conn, ok := connection.(*net.UnixConn)
	if !ok {
		return errors.New("invalid bootstrap connection")
	}
	peer, err := sessionBootstrapPeer(conn)
	if err != nil || peer.Pid != int32(parentPID) || peer.Uid != uint32(os.Geteuid()) {
		return errors.New("invalid bootstrap server")
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var spec sessionBootstrapWire
	decoder := json.NewDecoder(conn)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&spec); err != nil {
		return err
	}
	program := string(spec.Program)
	if !filepath.IsAbs(program) || len(spec.Args) == 0 {
		return errors.New("invalid bootstrap program")
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return err
	}
	err = syscall.Exec(program, bootstrapStrings(spec.Args), bootstrapStrings(spec.Env))
	_, _ = conn.Write([]byte{2})
	return err
}

func sendSessionBootstrap(ctx context.Context, listener *net.UnixListener, pid int, spec sessionBootstrapSpec) error {
	ctx, cancel := withSessionTimeout(ctx, 0)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return err
		}
		peer, peerErr := sessionBootstrapPeer(conn)
		if peerErr != nil || int(peer.Pid) != pid || peer.Uid != uint32(os.Geteuid()) {
			_ = conn.Close()
			continue
		}
		stopConn := context.AfterFunc(ctx, func() { _ = conn.Close() })
		err = json.NewEncoder(conn).Encode(sessionBootstrapWire{
			Program: []byte(spec.Program),
			Args:    bootstrapBytes(spec.Args),
			Env:     bootstrapBytes(spec.Env),
		})
		if err == nil {
			// The socket is close-on-exec: a ready byte followed by EOF means
			// the helper decoded the snapshot and exec did not report an error.
			var response [2]byte
			n, readErr := io.ReadFull(conn, response[:])
			if n != 1 || readErr != io.ErrUnexpectedEOF || response[0] != 1 {
				err = errors.New("session bootstrap did not execute its program")
			}
		}
		stopConn()
		_ = conn.Close()
		return err
	}
}
