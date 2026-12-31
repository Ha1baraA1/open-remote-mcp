package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

const indexName = "index.json"

type indexSnapshot struct {
	present bool
	etag    string
	raw     []byte
}

func readIndexSnapshot(ctx context.Context, store releaseStore) (indexSnapshot, error) {
	obj, err := store.open(ctx, indexName)
	if errors.Is(err, fs.ErrNotExist) {
		return indexSnapshot{}, nil
	}
	if err != nil {
		return indexSnapshot{}, err
	}
	defer obj.body.Close()
	raw, err := readBounded(obj.body, agentrelease.MaxIndexBytes)
	return indexSnapshot{present: true, etag: obj.etag, raw: raw}, err
}

func confirmIndex(ctx context.Context, store releaseStore, want []byte) error {
	got, err := readIndexSnapshot(ctx, store)
	if err != nil {
		return fmt.Errorf("read index after writing: %w", err)
	}
	if !got.present || !bytes.Equal(got.raw, want) {
		return errors.New("storage did not return the written index.json")
	}
	return nil
}

func emptyIndex() agentrelease.Index {
	return agentrelease.Index{Schema: agentrelease.SchemaVersion, Releases: []agentrelease.IndexEntry{}}
}

func (s indexSnapshot) parse() (agentrelease.Index, error) {
	if !s.present {
		return emptyIndex(), nil
	}
	return agentrelease.ParseIndex(s.raw)
}

func entryFor(manifest agentrelease.Manifest, obj releaseObject) agentrelease.IndexEntry {
	targets := make([]string, 0, len(manifest.Assets))
	for _, asset := range manifest.Assets {
		targets = append(targets, asset.TargetKey())
	}
	slices.Sort(targets)
	return agentrelease.IndexEntry{
		Version: manifest.Version, PublishedAt: manifest.PublishedAt, Prerelease: agentrelease.IsPrerelease(manifest.Version),
		TunnelProto: manifest.TunnelProto, ManifestPath: obj.key,
		ManifestSHA256: obj.sha256, ManifestSize: obj.size, Targets: targets,
	}
}

func writeIndex(ctx context.Context, store releaseStore, prior indexSnapshot, idx agentrelease.Index) error {
	slices.SortFunc(idx.Releases, func(a, b agentrelease.IndexEntry) int {
		if order := agentrelease.CompareVersion(b.Version, a.Version); order != 0 {
			return order
		}
		return strings.Compare(a.Version, b.Version)
	})
	idx.GeneratedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if _, err := agentrelease.ParseIndex(raw); err != nil {
		return fmt.Errorf("validate replacement index: %w", err)
	}
	return store.replaceIndex(ctx, prior, raw)
}

func updateIndex(ctx context.Context, store releaseStore, edit func(*agentrelease.Index) (bool, error)) error {
	return store.withIndexLock(ctx, func() error {
		prior, err := readIndexSnapshot(ctx, store)
		if err != nil {
			return err
		}
		idx, err := prior.parse()
		if err != nil {
			return err
		}
		changed, err := edit(&idx)
		if err != nil || !changed {
			return err
		}
		return writeIndex(ctx, store, prior, idx)
	})
}

func preflightIndex(ctx context.Context, store releaseStore, entry agentrelease.IndexEntry) error {
	return updateIndex(ctx, store, func(idx *agentrelease.Index) (bool, error) {
		return false, checkManifestIdentity(idx.Entry(entry.Version), entry)
	})
}

func checkManifestIdentity(current *agentrelease.IndexEntry, entry agentrelease.IndexEntry) error {
	if current != nil && (current.ManifestSHA256 != entry.ManifestSHA256 || current.ManifestSize != entry.ManifestSize) {
		return fmt.Errorf("index already contains a different manifest for %s", entry.Version)
	}
	return nil
}

func addIndexEntry(ctx context.Context, store releaseStore, entry agentrelease.IndexEntry) error {
	return updateIndex(ctx, store, func(idx *agentrelease.Index) (bool, error) {
		current := idx.Entry(entry.Version)
		if err := checkManifestIdentity(current, entry); err != nil {
			return false, err
		}
		changed := current == nil || !current.PublishedAt.Equal(entry.PublishedAt) || current.Prerelease != entry.Prerelease ||
			current.TunnelProto != entry.TunnelProto || !slices.Equal(current.Targets, entry.Targets)
		if current == nil {
			idx.Releases = append(idx.Releases, entry)
		} else if changed {
			*current = entry
		}
		return changed, nil
	})
}

func runRebuildIndex(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := releaseFlags("rebuild-index", stderr)
	dir := flags.String("dir", "", "local release root containing version directories")
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if *dir == "" {
		return fmt.Errorf("%w: rebuild-index requires --dir", errUsage)
	}
	store, err := openDirStore(*dir)
	if err != nil {
		return err
	}
	defer store.root.Close()
	if err := rebuildIndex(ctx, store, stderr); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Rebuilt index.json")
	return nil
}

func rebuildIndex(ctx context.Context, store *dirStore, stderr io.Writer) error {
	return store.withIndexLock(ctx, func() error {
		prior, readErr := readIndexSnapshot(ctx, store)
		if readErr != nil && !errors.Is(readErr, errObjectTooLarge) {
			return readErr
		}
		if _, err := prior.parse(); readErr != nil || err != nil {
			fmt.Fprintln(stderr, "Previous index.json is invalid. Rebuilding from version manifests.")
		}
		children, err := fs.ReadDir(store.root.FS(), ".")
		if err != nil {
			return err
		}
		idx := emptyIndex()
		for _, child := range children {
			if err := ctx.Err(); err != nil {
				return err
			}
			version := child.Name()
			if !child.IsDir() || !agentrelease.ValidVersion(version) {
				continue
			}
			key := path.Join(version, manifestName)
			manifest, raw, err := readManifest(store.root, key, version)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return fmt.Errorf("read %s: %w", key, err)
			}
			entry := entryFor(manifest, bytesObject(key, raw))
			idx.Releases = append(idx.Releases, entry)
		}
		return writeIndex(ctx, store, prior, idx)
	})
}
