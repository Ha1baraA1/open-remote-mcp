package hostfs

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

const accessACL = "system.posix_acl_access"

// CheckWriteMode rejects permission changes before staging an overwrite.
func CheckWriteMode(file *os.File, version FileVersion, mode os.FileMode) error {
	_, err := destinationACL(file, version.AttrMode, mode)
	return err
}

func destinationACL(file *os.File, attrs uint32, mode os.FileMode) ([]byte, error) {
	acl, err := readAccessACL(file)
	if err != nil {
		return nil, fmt.Errorf("read destination access ACL: %w", err)
	}
	if mode != 0 {
		if acl != nil {
			return nil, errors.New("mode cannot be specified for an existing file with an extended access ACL")
		}
		if os.FileMode(attrs&07777) != mode {
			return nil, errors.New("mode differs from existing file permissions; use chmod to change them")
		}
	}
	return acl, nil
}

// RenameStagedFile publishes a new file or preserves the checked destination's
// ownership and access permissions. Only creation with an explicit mode
// retains the original stage fd through the final identity checks.
func (d *Dir) RenameStagedFile(src, dst string, staged FileMeta, original, stage *os.File, mode os.FileMode) error {
	if original == nil && mode == 0 {
		return d.RenameNoFollow(src, d, dst, false)
	}
	if err := validateComponent(dst); err != nil {
		return err
	}
	var from unix.Stat_t
	var acl []byte
	if original == nil {
		if err := validateComponent(src); err != nil {
			return err
		}
		if err := setStagedMode(stage, mode); err != nil {
			return err
		}
	} else {
		var meta FileMeta
		var err error
		stage, meta, _, err = d.OpenFileReadNoFollow(src)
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
		acl, err = destinationACL(original, uint32(from.Mode), mode)
		if err != nil {
			return err
		}
		if err := copyAccess(stage, from, acl); err != nil {
			return fmt.Errorf("preserve destination permissions: %w", err)
		}
	}
	if err := stage.Sync(); err != nil {
		return err
	}
	got, err := readAccessACL(stage)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, acl) {
		return errors.New("staged file has an unexpected access ACL")
	}
	return d.WithFD(func(fd int) error {
		path, err := dirPathByFD(fd)
		if err != nil {
			return err
		}
		if path != d.path {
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

func copyAccess(stage *os.File, from unix.Stat_t, acl []byte) error {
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
	// With an extended ACL the group mode bits are a mask. Setting them
	// first could enable permissions inherited from the directory.
	if acl != nil {
		return withFD(stage, func(fd int) error { return unix.Fsetxattr(fd, accessACL, acl, 0) })
	}
	return setStagedMode(stage, os.FileMode(from.Mode).Perm())
}

// Remove inherited ACL entries before chmod can unmask them.
func setStagedMode(stage *os.File, mode os.FileMode) error {
	inherited, err := readAccessACL(stage)
	if err != nil {
		return err
	}
	if inherited != nil {
		if err := withFD(stage, func(fd int) error { return unix.Fremovexattr(fd, accessACL) }); err != nil {
			return err
		}
	}
	return stage.Chmod(mode)
}

func readAccessACL(file *os.File) ([]byte, error) {
	var acl []byte
	err := withFD(file, func(fd int) error {
		size, err := unix.Fgetxattr(fd, accessACL, nil)
		if err == unix.ENODATA || err == unix.EOPNOTSUPP {
			return nil
		}
		if err != nil {
			return err
		}
		if size < 1 || size > 65536 {
			return errors.New("invalid access ACL size")
		}
		acl = make([]byte, size)
		n, err := unix.Fgetxattr(fd, accessACL, acl)
		if err == nil && n != size {
			return ErrIdentityChanged
		}
		return err
	})
	return acl, err
}
