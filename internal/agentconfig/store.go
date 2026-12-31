//go:build linux || windows || darwin

package agentconfig

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

// MaxBytes is the largest supported managed Agent configuration record.
const MaxBytes = 1 << 20

var (
	// ErrConflict means the on-disk record differs from the expected bytes.
	ErrConflict = errors.New("managed Agent config changed on disk")
	// ErrBusy means another store is currently writing the record.
	ErrBusy = errors.New("managed Agent config is being saved")
	// ErrUnconfirmed means the record was published but its durability could not be confirmed.
	ErrUnconfirmed = errors.New("managed Agent config publication could not be confirmed durable")
)

// Store holds an open, checked directory for the managed record and status.
// A Store is not safe for concurrent use. Separate instances coordinate writes
// through the record's file lock.
type Store struct {
	path               string
	name               string
	dir                *hostfs.Dir
	parentSynced       bool
	parentSyncErr      error
	insideAllowedRoots func(string) bool
	warn               func(error)
	warnedUnsupported  bool
	flushDir           func(*hostfs.Dir) error
}

// Open prepares a store without creating or reading files.
func Open(path string, insideAllowedRoots func(string) bool, warn func(error)) (*Store, error) {
	if err := hostfs.ValidateRawPath(path); err != nil {
		return nil, fmt.Errorf("invalid managed Agent config path: %w", err)
	}
	if !filepath.IsAbs(path) || filepath.Base(path) == string(os.PathSeparator) {
		return nil, errors.New("managed Agent config path must name an absolute file")
	}
	if insideAllowedRoots == nil {
		return nil, errors.New("managed Agent config requires a path policy")
	}
	path = filepath.Clean(path)
	return &Store{
		path: path, name: filepath.Base(path), insideAllowedRoots: insideAllowedRoots,
		warn: warn, flushDir: (*hostfs.Dir).Sync,
	}, nil
}

func sameManagedConfigBytes(a, b []byte) bool {
	return (a == nil) == (b == nil) && bytes.Equal(a, b)
}

func (s *Store) checkAllowedRoots(resolvedDir, name string) error {
	original := filepath.Dir(s.path)
	inside := func(dir string) bool {
		return s.insideAllowedRoots(dir) || s.insideAllowedRoots(filepath.Join(dir, name))
	}
	if inside(original) || !hostfs.SamePath(original, resolvedDir) && inside(resolvedDir) {
		return errors.New("managed Agent state must be outside allowed_roots")
	}
	return nil
}

func (s *Store) checkMissingPath(name string) error {
	dirPath := filepath.Dir(s.path)
	resolved, err := resolveMissingManagedDirectory(dirPath)
	if err != nil {
		return fmt.Errorf("resolve managed Agent config directory: %w", err)
	}
	return s.checkAllowedRoots(resolved, name)
}

// openDirectory opens the actual parent and then anchors the final directory
// component relative to it. The final component may never be a reparse point.
func (s *Store) openDirectory(create bool) error {
	if s.dir != nil && (!create || s.parentSynced || s.parentSyncErr != nil) {
		return nil
	}
	dirPath := filepath.Dir(s.path)
	parentPath := filepath.Dir(dirPath)
	if dirPath == parentPath {
		return errors.New("managed Agent config directory must not be a filesystem root")
	}
	parent, err := hostfs.OpenDirResolved(parentPath)
	if err != nil {
		return fmt.Errorf("open managed Agent config parent: %w", err)
	}
	defer parent.Close()
	base := filepath.Base(dirPath)
	if err := s.checkAllowedRoots(filepath.Join(parent.Path(), base), s.name); err != nil {
		return err
	}
	if s.dir == nil {
		dir, _, err := parent.OpenDirNoFollow(base)
		if create && errors.Is(err, os.ErrNotExist) {
			dir, err = parent.CreateDirNoFollow(base, hostfs.SecPrivate)
			if errors.Is(err, os.ErrExist) {
				dir, _, err = parent.OpenDirNoFollow(base)
			}
		}
		if err != nil {
			return fmt.Errorf("open managed Agent config directory: %w", err)
		}
		s.dir = dir
	}
	if create && !s.parentSynced && s.parentSyncErr == nil {
		// Another writer may have created the directory without syncing its
		// parent. Capture failure until a record is actually published.
		s.parentSyncErr = s.sync(parent)
		s.parentSynced = s.parentSyncErr == nil
	}
	return nil
}

func (s *Store) checkDirectory(name string) error {
	pinned, err := s.dir.Stat()
	if err != nil {
		return err
	}
	path := filepath.Dir(s.path)
	current, err := hostfs.StatNoFollow(path)
	if err != nil {
		return fmt.Errorf("inspect managed Agent config directory: %w", err)
	}
	if current.IsReparse {
		return hostfs.ErrReparsePoint
	}
	if !pinned.ID.Valid() || !current.IsDir || pinned.ID != current.ID {
		return errors.New("managed Agent config directory changed")
	}
	// Check the live canonical path, even if an ancestor was redirected to
	// the same directory object after the store initially opened it.
	resolved, err := hostfs.OpenDirResolved(path)
	if err != nil {
		return err
	}
	defer resolved.Close()
	info, err := resolved.Stat()
	if err != nil {
		return err
	}
	if info.ID != pinned.ID {
		return errors.New("managed Agent config directory changed")
	}
	if err := s.checkAllowedRoots(resolved.Path(), name); err != nil {
		return err
	}
	if runtime.GOOS != "windows" && pinned.Mode.Perm() != 0700 {
		return errors.New("managed Agent config directory must have mode 0700")
	}
	return s.dir.VerifySecurity(hostfs.SecPrivate, "managed Agent config directory")
}

// Read returns nil for an absent record and a non-nil slice for an empty record.
func (s *Store) Read() ([]byte, error) {
	return s.readFile(s.name)
}

func (s *Store) readFile(name string) ([]byte, error) {
	if s.dir == nil {
		dirPath := filepath.Dir(s.path)
		meta, err := hostfs.StatNoFollow(dirPath)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, s.checkMissingPath(name)
		case err != nil:
			return nil, err
		case meta.IsReparse:
			return nil, hostfs.ErrReparsePoint
		case !meta.IsDir:
			return nil, hostfs.ErrNotDir
		}
		_, err = hostfs.StatNoFollow(filepath.Join(dirPath, name))
		if errors.Is(err, os.ErrNotExist) {
			return nil, s.checkMissingPath(name)
		}
		if err != nil {
			return nil, err
		}
		if err := s.openDirectory(false); err != nil {
			return nil, err
		}
	}
	if err := s.checkDirectory(name); err != nil {
		return nil, err
	}
	return s.readLocked(name)
}

func (s *Store) readLocked(name string) ([]byte, error) {
	raw, _, err := s.readLockedWithID(name)
	return raw, err
}

func (s *Store) readLockedWithID(name string) ([]byte, hostfs.FileID, error) {
	f, meta, _, err := s.dir.OpenFileReadNoFollow(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, hostfs.FileID{}, nil
	}
	if err != nil {
		return nil, hostfs.FileID{}, err
	}
	defer f.Close()
	if err := verifyStateFile(f, meta); err != nil {
		return nil, hostfs.FileID{}, err
	}
	if meta.Size > MaxBytes {
		return nil, hostfs.FileID{}, errors.New("managed Agent config exceeds the size limit")
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, hostfs.FileID{}, err
	}
	if len(raw) > MaxBytes {
		return nil, hostfs.FileID{}, errors.New("managed Agent config exceeds the size limit")
	}
	return raw, meta.ID, nil
}

func verifyStateFile(f *os.File, meta hostfs.FileMeta) error {
	if meta.Nlink != 1 {
		return hostfs.ErrHardLink
	}
	if err := hostfs.VerifyPersistentSecurity(f); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return hostfs.VerifySecurity(f, hostfs.SecPrivate, false, "managed Agent state file")
	}
	return nil
}

func (s *Store) lock(name string) (func(), error) {
	f, err := s.dir.LockFile(name+".lock", hostfs.SecPrivate)
	if errors.Is(err, hostfs.ErrBusy) {
		return nil, ErrBusy
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Write atomically replaces a managed config record if its current bytes
// match expected. ErrUnconfirmed means replacement succeeded but durability
// or directory identity could not be confirmed.
func (s *Store) Write(ctx context.Context, expected, raw []byte) error {
	if len(raw) > MaxBytes {
		return errors.New("managed Agent config exceeds the size limit")
	}
	unlock, err := s.prepareWrite(ctx, s.name)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := s.readLocked(s.name)
	if err != nil {
		return err
	}
	if !sameManagedConfigBytes(expected, current) {
		return ErrConflict
	}
	return s.replaceLocked(ctx, s.name, raw)
}

func (s *Store) prepareWrite(ctx context.Context, name string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.openDirectory(true); err != nil {
		return nil, err
	}
	if err := s.checkAllowedRoots(s.dir.Path(), name); err != nil {
		return nil, err
	}
	unlock, err := s.lock(name)
	if err != nil {
		return nil, err
	}
	if err := s.checkDirectory(name); err != nil {
		unlock()
		return nil, err
	}
	return unlock, nil
}

func (s *Store) replaceLocked(ctx context.Context, name string, raw []byte) error {
	stage := ".remote-managed-" + rand.Text()
	if err := s.createPrivateFile(stage, raw); err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = s.dir.DeleteNoFollow(stage)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.dir.RenameNoFollow(stage, s.dir, name, true); err != nil {
		return err
	}
	published = true
	parentSyncErr := s.parentSyncErr
	s.parentSyncErr = nil
	if err := errors.Join(parentSyncErr, s.sync(s.dir), s.checkDirectory(name)); err != nil {
		if s.warn != nil {
			s.warn(err)
		}
		return fmt.Errorf("%w: %w", ErrUnconfirmed, err)
	}
	return nil
}

func (s *Store) createPrivateFile(name string, raw []byte) error {
	f, err := s.dir.CreateFileNoFollow(name, hostfs.SecPrivate, hostfs.CreateExclusive)
	if err != nil {
		return err
	}
	writeErr := hostfs.VerifyPersistentSecurity(f)
	if writeErr == nil {
		_, writeErr = f.Write(raw)
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if err := errors.Join(writeErr, f.Close()); err != nil {
		return errors.Join(err, s.dir.DeleteNoFollow(name))
	}
	return nil
}

func (s *Store) sync(dir *hostfs.Dir) error {
	err := s.flushDir(dir)
	if !errors.Is(err, hostfs.ErrDirSyncUnsupported) {
		return err
	}
	if !s.warnedUnsupported && s.warn != nil {
		s.warn(fmt.Errorf("managed Agent config directory flush unavailable: %w", err))
		s.warnedUnsupported = true
	}
	return nil
}

// Close releases the directory handle. A later read or write can reopen it.
func (s *Store) Close() error {
	dir := s.dir
	s.dir = nil
	s.parentSynced = false
	if dir == nil {
		return nil
	}
	return dir.Close()
}

// Resolve links one component at a time so a dangling link's target can still
// contain links and .. components. Normalize existing Windows short names too.
func resolveMissingManagedDirectory(path string) (string, error) {
	split := func(path string) []string {
		return strings.FieldsFunc(path, func(r rune) bool {
			return r == '/' || os.PathSeparator == '\\' && r == '\\'
		})
	}
	volume := filepath.VolumeName(path)
	current := volume + string(os.PathSeparator)
	remaining := split(path[len(volume):])
	links := 0
	for len(remaining) > 0 {
		part := remaining[0]
		remaining = remaining[1:]
		switch part {
		case ".":
			continue
		case "..":
			current = filepath.Dir(current)
			continue
		}
		next := filepath.Join(current, part)
		meta, err := hostfs.StatNoFollow(next)
		if errors.Is(err, os.ErrNotExist) {
			current = next
			continue
		}
		if err != nil {
			return "", err
		}
		if meta.IsReparse {
			if len(remaining) == 0 {
				return "", hostfs.ErrReparsePoint
			}
			links++
			if links > 255 {
				return "", errors.New("too many managed Agent config directory symlinks")
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			targetVolume := filepath.VolumeName(target)
			if filepath.IsAbs(target) {
				current = targetVolume + string(os.PathSeparator)
			} else if targetVolume != "" {
				return "", errors.New("managed Agent config directory link has a drive-relative target")
			} else if len(target) > 0 && os.IsPathSeparator(target[0]) {
				current = filepath.VolumeName(current) + string(os.PathSeparator)
			}
			remaining = append(split(target[len(targetVolume):]), remaining...)
			continue
		}
		if !meta.IsDir {
			return "", fmt.Errorf("%s is not a directory", next)
		}
		current = next
	}

	var missing []string
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			current = resolved
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		missing = append(missing, filepath.Base(current))
		current = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		current = filepath.Join(current, missing[i])
	}
	return current, nil
}
