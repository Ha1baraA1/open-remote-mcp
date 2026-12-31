//go:build linux || windows || darwin

package agentupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/procgroup"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const maxBuildInfoBytes = 512

var errBuildInfoTooLong = errors.New("staged Agent build info exceeds 512 bytes")

type buildInfoOutput struct {
	buf      bytes.Buffer
	overflow bool
	cancel   context.CancelFunc
}

func (out *buildInfoOutput) Write(p []byte) (int, error) {
	if len(p) > maxBuildInfoBytes-out.buf.Len() {
		out.overflow = true
		out.cancel()
		return 0, errBuildInfoTooLong
	}
	return out.buf.Write(p)
}

type candidateBuildInfo struct {
	Version     string `json:"version"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Variant     string `json:"variant"`
	TunnelProto int    `json:"tunnel_proto"`
}

func checkBuildInfo(ctx context.Context, path string, offer agentrelease.Offer, verified *os.File, expected fileID) error {
	checkCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	release, err := pinBuildInfoPath(checkCtx, path, expected)
	if err != nil {
		return withContextReason(ctx, ReasonIOError, fmt.Errorf("pin staged Agent for build check: %w", err))
	}
	if release != nil {
		defer release()
	}
	cmd := exec.Command(path, "-build-info")
	if verified != nil && (runtime.GOOS == "linux" || runtime.GOOS == "android") {
		// On Linux and Android the staged file can be executed from the same
		// verified descriptor, regardless of later directory renames.
		cmd.Path = "/proc/self/fd/3"
		cmd.ExtraFiles = []*os.File{verified}
	}
	cmd.Dir = filepath.Dir(path)
	cmd.Env = []string{}
	cmd.WaitDelay = time.Second
	out := buildInfoOutput{cancel: cancel}
	cmd.Stdout = &out
	err = procgroup.Run(checkCtx, cmd, procgroup.Options{HideWindow: true})
	if out.overflow {
		err = errBuildInfoTooLong
	}
	if err != nil {
		return withContextReason(ctx, ReasonVersionMismatch, fmt.Errorf("check staged Agent build info: %w", err))
	}
	want := candidateBuildInfo{offer.Version, offer.OS, offer.Arch, offer.Variant, offer.TunnelProto}
	var got candidateBuildInfo
	if err := strictjson.DecodeBytes(out.buf.Bytes(), &got, strictjson.Options{}); err != nil {
		return withReason(ReasonVersionMismatch, errors.New("staged Agent returned invalid build info"))
	}
	if got != want {
		return withReason(ReasonVersionMismatch, errors.New("staged Agent build info does not match the release"))
	}
	return nil
}
