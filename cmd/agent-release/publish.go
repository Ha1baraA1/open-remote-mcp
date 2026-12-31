package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
)

type storeOptions struct {
	kind      string
	dir       string
	baseURL   string
	urlsFile  string
	overwrite string
}

func (o *storeOptions) addFlags(flags *flag.FlagSet) {
	flags.StringVar(&o.kind, "store", "http-put", "storage backend: http-put or dir")
	flags.StringVar(&o.dir, "store-dir", "", "release root for --store dir")
	flags.StringVar(&o.baseURL, "base-url", os.Getenv("AGENT_RELEASE_BASE_URL"), "canonical HTTPS release root")
	flags.StringVar(&o.urlsFile, "request-urls", "", "JSON file mapping method and object key to presigned HTTPS URLs")
	flags.StringVar(&o.overwrite, "index-overwrite", "put", "HTTP index replacement: put or delete-put")
}

func (o storeOptions) open() (releaseStore, func(), error) {
	switch o.kind {
	case "dir":
		if o.dir == "" || o.urlsFile != "" || o.overwrite != "put" {
			return nil, nil, fmt.Errorf("%w: --store dir requires --store-dir and uses atomic index replacement", errUsage)
		}
		if err := os.MkdirAll(o.dir, 0755); err != nil {
			return nil, nil, err
		}
		store, err := openDirStore(o.dir)
		if err != nil {
			return nil, nil, err
		}
		return store, func() { _ = store.root.Close() }, nil
	case "http-put":
		if o.dir != "" || o.baseURL == "" || (o.overwrite != "put" && o.overwrite != "delete-put") {
			return nil, nil, fmt.Errorf("%w: --store http-put requires --base-url or AGENT_RELEASE_BASE_URL and an HTTP index mode", errUsage)
		}
		urls, err := loadRequestURLs(o.urlsFile)
		if err != nil {
			return nil, nil, err
		}
		store, err := newHTTPStore(o.baseURL, os.Getenv("AGENT_RELEASE_PUBLISH_TOKEN"), urls, o.overwrite == "delete-put", nil)
		if err != nil {
			return nil, nil, err
		}
		return store, store.client.CloseIdleConnections, nil
	default:
		return nil, nil, fmt.Errorf("%w: --store must be http-put or dir", errUsage)
	}
}

func runPublish(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	flags := releaseFlags("publish", stderr)
	version := flags.String("version", "", "v-prefixed SemVer tag")
	dir := flags.String("dir", "release", "staged directory containing release.json")
	verifyKeys := flags.String("verify-keys", os.Getenv("AGENT_RELEASE_VERIFY_KEYS"), "comma-separated Ed25519 public keys")
	var options storeOptions
	options.addFlags(flags)
	if err := parseFlags(flags, args); err != nil {
		return err
	}
	if !agentrelease.ValidVersion(*version) || *dir == "" {
		return fmt.Errorf("%w: publish requires --version with a v-prefixed SemVer tag and a staging directory", errUsage)
	}
	verifier, err := loadVerifyKeys(*verifyKeys)
	if err != nil {
		return err
	}
	staged, err := loadStagedRelease(ctx, *dir, *version, verifier)
	if err != nil {
		return err
	}
	defer staged.close()
	store, closeStore, err := options.open()
	if err != nil {
		return err
	}
	defer closeStore()
	if err := publishRelease(ctx, store, staged); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Published %s\n", *version)
	return nil
}

func publishRelease(ctx context.Context, store releaseStore, staged *stagedRelease) error {
	manifestObj := staged.objects[len(staged.objects)-1]
	entry := entryFor(staged.manifest, manifestObj)
	if err := preflightIndex(ctx, store, entry); err != nil {
		return err
	}
	pending := make([]releaseObject, 0, len(staged.objects))
	for _, obj := range staged.objects {
		present, err := objectMatches(ctx, store, obj)
		if err != nil {
			return err
		}
		if !present {
			pending = append(pending, obj)
		}
	}
	for _, obj := range pending {
		writeErr := store.create(ctx, obj)
		present, err := objectMatches(ctx, store, obj)
		if err != nil {
			return errors.Join(writeErr, err)
		}
		if !present {
			return errors.Join(writeErr, fmt.Errorf("storage did not confirm %s", obj.key))
		}
	}
	return addIndexEntry(ctx, store, entry)
}

func objectMatches(ctx context.Context, store releaseStore, obj releaseObject) (bool, error) {
	stored, err := store.open(ctx, obj.key)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer stored.body.Close()
	n, hash, err := digestCopy(io.Discard, stored.body, obj.size)
	if err != nil && !errors.Is(err, errObjectTooLarge) {
		return false, fmt.Errorf("read stored %s: %w", obj.key, err)
	}
	if err != nil || n != obj.size || hash != obj.sha256 {
		return false, fmt.Errorf("release path already contains different content: %s", obj.key)
	}
	return true, nil
}
