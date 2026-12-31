//go:build darwin

package hostfs

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// CheckWriteMode rejects permission changes before staging an overwrite.
// Note: XNU's xattr_protected() forbids user-space xattr syscalls on
// com.apple.system.* (unconditionally returning EPERM), and Darwin NFSv4 ACEs
// do not share Linux POSIX.1e ACL_MASK chmod-unmasking hazards.
func CheckWriteMode(_ *os.File, version FileVersion, mode os.FileMode) error {
	return checkDestinationMode(version.AttrMode, mode)
}

func checkDestinationMode(attrs uint32, mode os.FileMode) error {
	if mode != 0 && os.FileMode(attrs&07777) != mode {
		return errors.New("mode differs from existing file permissions; use chmod to change them")
	}
	return nil
}

// RenameStagedFile publishes a new file or preserves the checked destination's
// ownership and POSIX mode.
func (d *Dir) RenameStagedFile(src, dst string, staged FileMeta, original, stage *os.File, mode os.FileMode) error {
	if original == nil && mode == 0 {
		return d.RenameNoFollow(src, d, dst, false)
	}
	if err := validateComponent(dst); err != nil {
		return err
	}
	var from unix.Stat_t
	if original == nil {
		if err := validateComponent(src); err != nil {
			return err
		}
		if err := stage.Chmod(mode); err != nil {
			return err
		}
	} else {
		var meta FileMeta
		var err error
		stage, meta, err = d.openFileReadWriteNoFollow(src)
		if err != nil {
			return err
		}
		defer stage.Close()
		if meta.ID != staged.ID || meta.Size != staged.Size || meta.Nlink != 1 {
			return ErrIdentityChanged
		}
		from, err = statFile(original)
		if err != nil {
			return err
		}
		if err := checkDestinationMode(uint32(from.Mode), mode); err != nil {
			return err
		}
		if err := copyAccess(stage, from); err != nil {
			return fmt.Errorf("preserve destination permissions: %w", err)
		}
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	return d.WithFD(func(fd int) error {
		path, err := dirPathByFD(fd)
		if err != nil {
			return err
		}
		if !SamePath(path, d.path) {
			return ErrIdentityChanged
		}
		temp, err := statRegularAt(fd, src)
		if err != nil {
			return err
		}
		if fileID(temp) != staged.ID || temp.Size != staged.Size || temp.Nlink != 1 {
			return ErrIdentityChanged
		}
		if original == nil {
			if os.FileMode(temp.Mode&07777) != mode {
				return errors.New("new file permissions differ from the requested mode")
			}
			return renameNoReplace(fd, src, fd, dst)
		}
		current, err := statRegularAt(fd, dst)
		if err != nil {
			return err
		}
		if !fileVersion(current).Equal(fileVersion(from)) {
			return ErrIdentityChanged
		}
		if temp.Uid != from.Uid || temp.Gid != from.Gid || temp.Mode&07777 != from.Mode&0777 {
			return errors.New("replacement permissions differ from the original")
		}
		return unix.Renameat(fd, src, fd, dst)
	})
}

func (d *Dir) openFileReadWriteNoFollow(name string) (*os.File, FileMeta, error) {
	if err := validateComponent(name); err != nil {
		return nil, FileMeta{}, err
	}
	const flags = unix.O_RDWR | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
	file, stat, err := d.open(name, flags, 0)
	if err != nil {
		return nil, FileMeta{}, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = file.Close()
		return nil, FileMeta{}, ErrNotRegular
	}
	return file, fileMeta(stat), nil
}

func copyAccess(stage *os.File, from unix.Stat_t) error {
	temp, err := statFile(stage)
	if err != nil {
		return err
	}
	if temp.Uid != from.Uid || temp.Gid != from.Gid {
		if err := stage.Chmod(0); err != nil {
			return err
		}
		if err := stage.Chown(int(from.Uid), int(from.Gid)); err != nil {
			return err
		}
		temp, err = statFile(stage)
		if err != nil {
			return err
		}
		if temp.Uid != from.Uid || temp.Gid != from.Gid {
			return errors.New("replacement ownership differs from the original")
		}
	}
	return stage.Chmod(os.FileMode(from.Mode).Perm())
}
