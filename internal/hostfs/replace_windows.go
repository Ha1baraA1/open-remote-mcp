//go:build windows

package hostfs

import (
	"errors"
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/winsec"
	"golang.org/x/sys/windows"
)

var errUnsupportedMode = errors.New("mode is unsupported on Windows")

func CheckWriteMode(*os.File, FileVersion, os.FileMode) error { return errUnsupportedMode }

// RenameStagedFile publishes a staged file in the same directory. For an
// overwrite, original is the already checked destination handle.
func (d *Dir) RenameStagedFile(src, dst string, staged FileMeta, original, _ *os.File, mode os.FileMode) error {
	if mode != 0 {
		return errUnsupportedMode
	}
	if original == nil {
		return d.RenameNoFollow(src, d, dst, false)
	}
	if !staged.ID.Valid() || uint64(uint32(staged.ID.Dev)) != staged.ID.Dev {
		return ErrIdentityChanged
	}
	expected := winsec.FileIdentity{Volume: uint32(staged.ID.Dev), Index: staged.ID.Ino, Size: staged.Size}
	err := controlWindowsFile(d.file, func(_ windows.Handle) error {
		return winsec.ReplaceRelativeNoFollow(d.file, src, dst, expected, original)
	})
	return hostWindowsError(err)
}
