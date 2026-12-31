//go:build linux || windows || darwin

package fspolicy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/hostfs"
)

// OpenRead opens a regular file under the pinned root. Use CheckPrefix before
// opening and CheckOpened with the returned metadata before consuming the file.
func (p *Policy) OpenRead(path Path) (*os.File, hostfs.FileMeta, string, error) {
	if path.Rel == "." {
		return nil, hostfs.FileMeta{}, "", hostfs.ErrNotRegular
	}
	dir := path.root.dir
	if rel := filepath.Dir(path.Rel); rel != "." {
		var err error
		dir, _, err = openDirectory(path.root, rel)
		if err != nil {
			return nil, hostfs.FileMeta{}, "", err
		}
		defer dir.Close()
	}
	return dir.OpenFileReadNoFollow(filepath.Base(path.Rel))
}

// OpenDir opens a directory under the pinned root and returns its metadata.
// The caller owns the returned directory and checks it before using it.
func (p *Policy) OpenDir(path Path) (*hostfs.Dir, hostfs.FileMeta, error) {
	return openDirectory(path.root, path.Rel)
}

// Parent opens a path's parent under the pinned root. The caller owns the
// returned directory. An allowed root itself has no writable parent.
func (p *Policy) Parent(path Path) (*hostfs.Dir, string, error) {
	if path.Rel == "." {
		return nil, "", errors.New("operation on an allowed root is not permitted")
	}
	dir, _, err := openDirectory(path.root, filepath.Dir(path.Rel))
	if err != nil {
		return nil, "", err
	}
	return dir, filepath.Base(path.Rel), nil
}

func openDirectory(root *root, rel string) (*hostfs.Dir, hostfs.FileMeta, error) {
	if rel == "." {
		return root.dir.Reopen()
	}
	current := root.dir
	var meta hostfs.FileMeta
	for name := range strings.SplitSeq(rel, string(os.PathSeparator)) {
		next, nextMeta, err := current.OpenDirNoFollow(name)
		if current != root.dir {
			_ = current.Close()
		}
		if err != nil {
			return nil, hostfs.FileMeta{}, err
		}
		current, meta = next, nextMeta
	}
	return current, meta, nil
}

// EnsureParents creates missing directories relative to the pinned root and
// returns the created paths (workspace-relative inside the workspace), including on failure.
func (p *Policy) EnsureParents(ctx context.Context, path Path) ([]string, error) {
	if err := p.CheckPrefix(path, true); err != nil {
		return nil, err
	}
	if path.Rel == "." {
		return nil, errors.New("operation on an allowed root is not permitted")
	}
	parent := filepath.Dir(path.Rel)
	if parent == "." {
		return nil, ctx.Err()
	}
	current := path.root.dir
	defer func() {
		if current != path.root.dir {
			_ = current.Close()
		}
	}()
	child := Path{root: path.root, Rel: "."}
	currentID := path.root.id
	var created []string
	for name := range strings.SplitSeq(parent, string(os.PathSeparator)) {
		if err := ctx.Err(); err != nil {
			return created, err
		}
		parentRel := child.Rel
		child.Rel = filepath.Join(child.Rel, name)
		if p.deniedPath(child.Rel) {
			return created, errors.New("path contains a denied name")
		}
		if err := p.CheckPrefix(child, false); err != nil {
			return created, err
		}
		next, meta, err := current.OpenDirNoFollow(name)
		if errors.Is(err, os.ErrNotExist) {
			if err := p.CheckPrefix(child, true); err != nil {
				return created, err
			}
			// Validate the pinned parent immediately before mkdir. A directory
			// opened earlier can have moved while its handle remains usable.
			parentPath := filepath.Join(path.root.real, parentRel)
			liveParent, statErr := hostfs.StatNoFollow(parentPath)
			if statErr != nil {
				return created, statErr
			}
			if !liveParent.IsDir || liveParent.ID != currentID {
				return created, hostfs.ErrIdentityChanged
			}
			currentPath, pathErr := current.CurrentPath()
			if pathErr != nil {
				return created, pathErr
			}
			if !hostfs.SamePath(currentPath, parentPath) {
				return created, hostfs.ErrIdentityChanged
			}
			if err := ctx.Err(); err != nil {
				return created, err
			}
			next, err = current.CreateDirNoFollow(name, hostfs.SecDefault)
			var afterCreate *hostfs.DirCreatedError
			if err == nil || errors.As(err, &afterCreate) {
				created = append(created, p.ErrorPath(child))
				if err != nil {
					return created, err
				}
			}
			switch {
			case errors.Is(err, os.ErrExist):
				next, meta, err = current.OpenDirNoFollow(name)
			case err == nil:
				meta, err = next.Stat()
				if err != nil {
					_ = next.Close()
				}
			}
		}
		if err != nil {
			return created, err
		}
		if err := p.CheckOpened(child, meta, next.Path(), false); err != nil {
			_ = next.Close()
			return created, err
		}
		if current != path.root.dir {
			_ = current.Close()
		}
		current, currentID = next, meta.ID
	}
	return created, ctx.Err()
}

// CheckOpened verifies the actual opened object against the resolved path,
// including the current identities of protected paths.
func (p *Policy) CheckOpened(path Path, meta hostfs.FileMeta, finalPath string, mutation bool) error {
	if err := p.CheckPrefix(path, mutation); err != nil {
		return err
	}
	if !hostfs.SamePath(path.Abs(), finalPath) {
		return errors.New("file path does not match canonical name")
	}
	return p.checkLiveProtected(path, meta, mutation && meta.IsDir)
}

// CheckLiveProtected checks a read candidate whose path was already verified by
// a handle-relative open. It rechecks the policy against current protected paths.
func (p *Policy) CheckLiveProtected(path Path, meta hostfs.FileMeta) error {
	if err := p.CheckPrefix(path, false); err != nil {
		return err
	}
	return p.checkLiveProtected(path, meta, false)
}

func (p *Policy) checkLiveProtected(path Path, meta hostfs.FileMeta, movingDir bool) error {
	if err := checkFileMeta(meta); err != nil {
		return err
	}
	if path.Rel == "." && meta.ID != path.root.id {
		return hostfs.ErrIdentityChanged
	}
	for _, protected := range p.protected {
		id, target, err := protectedIdentity(protected)
		if err != nil {
			// The protected name may be outside the caller's visible roots.
			if pathErr, ok := errors.AsType[*os.PathError](err); ok {
				err = pathErr.Err
			}
			return fmt.Errorf("cannot verify protected path: %w", err)
		}
		if id == meta.ID {
			return errors.New("file aliases a protected path")
		}
		if movingDir && target != "" && containedCleanAbs(path.Abs(), target) {
			return errors.New("directory contains a protected path")
		}
	}
	return nil
}

func checkFileMeta(meta hostfs.FileMeta) error {
	switch {
	case meta.IsReparse:
		return hostfs.ErrReparsePoint
	case meta.IsRegular && meta.Nlink != 1:
		return hostfs.ErrHardLink
	case !meta.ID.Valid():
		return errors.New("opened object has no file identity")
	default:
		return nil
	}
}

// Return the current target as well as its identity for links retargeted
// since startup. A configured path may legitimately not exist yet.
func protectedIdentity(path string) (hostfs.FileID, string, error) {
	meta, err := hostfs.StatNoFollow(path)
	if errors.Is(err, os.ErrNotExist) {
		return hostfs.FileID{}, "", nil
	}
	if err != nil {
		return hostfs.FileID{}, "", err
	}
	if !meta.IsReparse {
		return meta.ID, "", nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return hostfs.FileID{}, "", err
	}
	meta, err = hostfs.StatNoFollow(resolved)
	if err != nil {
		return hostfs.FileID{}, "", err
	}
	if meta.IsReparse {
		return hostfs.FileID{}, "", hostfs.ErrIdentityChanged
	}
	return meta.ID, resolved, nil
}

// ProtectedSnapshot allows a scan to filter candidates without re-statting the
// protected paths for every entry. Recheck live protection before returning a
// match.
type ProtectedSnapshot struct {
	ids map[hostfs.FileID]struct{}
}

func (p *Policy) SnapshotProtected() ProtectedSnapshot {
	ids := make(map[hostfs.FileID]struct{}, len(p.protected))
	for _, path := range p.protected {
		if id, _, err := protectedIdentity(path); err == nil && id.Valid() {
			ids[id] = struct{}{}
		}
	}
	return ProtectedSnapshot{ids: ids}
}

// Check rejects protected identities and invalid metadata from the scan.
func (s ProtectedSnapshot) Check(meta hostfs.FileMeta) error {
	if err := checkFileMeta(meta); err != nil {
		return err
	}
	if _, found := s.ids[meta.ID]; found {
		return errors.New("file aliases a protected path")
	}
	return nil
}
