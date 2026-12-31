package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

type storedObject struct {
	body io.ReadCloser
	etag string
}

type releaseStore interface {
	open(context.Context, string) (storedObject, error)
	create(context.Context, releaseObject) error
	withIndexLock(context.Context, func() error) error
	replaceIndex(context.Context, indexSnapshot, []byte) error
}

type dirStore struct {
	root *os.Root
}

func openDirStore(dir string) (*dirStore, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &dirStore{root: root}, nil
}

func (s *dirStore) open(ctx context.Context, key string) (storedObject, error) {
	if err := ctx.Err(); err != nil {
		return storedObject{}, err
	}
	f, err := openRegular(s.root, key)
	if err != nil {
		return storedObject{}, err
	}
	return storedObject{body: f}, nil
}

func (s *dirStore) create(ctx context.Context, obj releaseObject) error {
	return s.install(ctx, obj, s.root.Link)
}

func (s *dirStore) withIndexLock(ctx context.Context, work func() error) error {
	lock, err := lockReleaseDirectory(ctx, s.root)
	if err != nil {
		return err
	}
	defer lock.Close()
	return work()
}

func (s *dirStore) replaceIndex(ctx context.Context, _ indexSnapshot, raw []byte) error {
	if err := s.install(ctx, bytesObject(indexName, raw), s.root.Rename); err != nil {
		return err
	}
	return confirmIndex(ctx, s, raw)
}

func (s *dirStore) install(ctx context.Context, obj releaseObject, commit func(string, string) error) error {
	src, err := obj.source()
	if err != nil {
		return err
	}
	defer src.Close()
	parent := path.Dir(obj.key)
	if err := s.root.MkdirAll(parent, 0755); err != nil {
		return err
	}
	temp := path.Join(parent, ".agent-release-"+rand.Text())
	f, err := s.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer s.root.Remove(temp)
	_, copyErr := io.Copy(f, src)
	if err := errors.Join(copyErr, f.Sync(), f.Close(), ctx.Err()); err != nil {
		return err
	}
	return commit(temp, obj.key)
}

type httpStore struct {
	base       *url.URL
	token      string
	requestURL map[string]string
	client     *http.Client
	deletePut  bool
}

func newHTTPStore(base, token string, requestURLs map[string]string, deletePut bool, client *http.Client) (*httpStore, error) {
	if base == "" {
		return nil, errors.New("HTTP release storage requires --base-url or AGENT_RELEASE_BASE_URL")
	}
	if err := agentrelease.ValidateSourceURL(base); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(strings.TrimSuffix(base, "/"))
	if err != nil {
		return nil, errors.New("invalid HTTP release storage base URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Minute}
	}
	noRedirectClient := *client
	noRedirectClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &httpStore{
		base: parsed, token: token, requestURL: requestURLs, client: &noRedirectClient, deletePut: deletePut,
	}, nil
}

func loadRequestURLs(filename string) (map[string]string, error) {
	if filename == "" {
		return nil, nil
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := readBounded(f, agentrelease.MaxIndexBytes)
	if err != nil {
		return nil, fmt.Errorf("read presigned request URLs: %w", err)
	}
	var urls map[string]string
	if err := strictjson.DecodeBytes(raw, &urls, strictjson.Options{}); err != nil {
		return nil, errors.New("presigned request URL file must be a JSON object of unique method and object keys")
	}
	for action, rawURL := range urls {
		method, key, ok := strings.Cut(action, " ")
		if !ok || !fs.ValidPath(key) || key == "." ||
			(method != http.MethodGet && method != http.MethodPut && method != http.MethodDelete) {
			return nil, errors.New("invalid presigned request URL key, expected a method and relative object path")
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Opaque != "" || u.User != nil || strings.Contains(rawURL, "#") {
			return nil, errors.New("presigned request URLs must be absolute HTTPS without credentials in the authority or a fragment")
		}
	}
	return urls, nil
}

func (s *httpStore) request(ctx context.Context, method, key string, body io.Reader, size int64, conditions http.Header) (*http.Response, error) {
	rawURL, presigned := s.requestURL[method+" "+key]
	if !presigned {
		u := *s.base
		u.Path = path.Join(u.Path, key)
		rawURL = u.String()
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, fmt.Errorf("%s %s: could not construct storage request", method, key)
	}
	if !presigned && s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if method == http.MethodGet {
		req.Header.Set("Cache-Control", "no-cache")
	}
	if body != nil {
		req.ContentLength = size
		switch path.Ext(key) {
		case ".json":
			req.Header.Set("Content-Type", "application/json")
		case ".zip":
			req.Header.Set("Content-Type", "application/zip")
		default:
			req.Header.Set("Content-Type", "application/octet-stream")
		}
	}
	for header, values := range conditions {
		req.Header[header] = values
	}
	res, err := s.client.Do(req)
	if err != nil {
		// A transport error can contain the full presigned URL or an echo
		// of sensitive request data.
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%s %s: %w", method, key, ctx.Err())
		}
		var networkErr net.Error
		if errors.As(err, &networkErr) && networkErr.Timeout() {
			return nil, fmt.Errorf("%s %s: storage request timed out", method, key)
		}
		return nil, fmt.Errorf("%s %s: storage request failed", method, key)
	}
	return res, nil
}

func (s *httpStore) open(ctx context.Context, key string) (storedObject, error) {
	res, err := s.request(ctx, http.MethodGet, key, nil, 0, nil)
	if err != nil {
		return storedObject{}, err
	}
	if res.StatusCode == http.StatusOK {
		return storedObject{body: res.Body, etag: res.Header.Get("ETag")}, nil
	}
	res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return storedObject{}, fs.ErrNotExist
	}
	return storedObject{}, fmt.Errorf("GET %s: HTTP %d", key, res.StatusCode)
}

func (s *httpStore) create(ctx context.Context, obj releaseObject) error {
	return s.mutate(ctx, http.MethodPut, obj, newObjectCondition())
}

// The origin owns its durability guarantee. The caller confirms the stored
// record with a GET before rewriting the index.

func (s *httpStore) mutate(ctx context.Context, method string, obj releaseObject, conditions http.Header) error {
	var body io.ReadCloser
	if obj.source != nil {
		var err error
		body, err = obj.source()
		if err != nil {
			return err
		}
		defer body.Close()
	}
	res, err := s.request(ctx, method, obj.key, body, obj.size, conditions)
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("%s %s: HTTP %d", method, obj.key, res.StatusCode)
	}
	return nil
}

func newObjectCondition() http.Header {
	return http.Header{"If-None-Match": {"*"}}
}

func indexCondition(prior indexSnapshot) http.Header {
	if !prior.present {
		return newObjectCondition()
	}
	if strings.HasPrefix(prior.etag, "\"") && strings.HasSuffix(prior.etag, "\"") {
		return http.Header{"If-Match": {prior.etag}}
	}
	return nil
}

func (s *httpStore) withIndexLock(_ context.Context, work func() error) error {
	// HTTP publishers share the CI release lock. An origin with strong ETags
	// also gets a conditional index update.
	return work()
}

func (s *httpStore) replaceIndex(ctx context.Context, prior indexSnapshot, raw []byte) error {
	if !s.deletePut || !prior.present {
		return s.putIndex(ctx, raw, indexCondition(prior))
	}

	// A delete-only registry needs an explicit non-atomic replacement. Keep
	// the previous bytes to restore them if the replacement never lands.
	deleteErr := s.mutate(ctx, http.MethodDelete, releaseObject{key: indexName}, indexCondition(prior))
	if deleteErr != nil {
		current, err := readIndexSnapshot(ctx, s)
		if err != nil {
			return errors.Join(deleteErr, err, s.restoreIndex(ctx, prior, raw))
		}
		if current.present {
			return deleteErr
		}
	}
	err := s.putIndex(ctx, raw, newObjectCondition())
	if err == nil {
		return nil
	}
	return errors.Join(err, s.restoreIndex(ctx, prior, raw))
}

func (s *httpStore) putIndex(ctx context.Context, raw []byte, conditions http.Header) error {
	writeErr := s.mutate(ctx, http.MethodPut, bytesObject(indexName, raw), conditions)
	if checkErr := confirmIndex(ctx, s, raw); checkErr != nil {
		return errors.Join(writeErr, checkErr)
	}
	return nil
}

func (s *httpStore) restoreIndex(ctx context.Context, prior indexSnapshot, next []byte) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	current, err := readIndexSnapshot(ctx, s)
	switch {
	case err != nil:
		return fmt.Errorf("check index before rollback: %w", err)
	case current.present && (bytes.Equal(current.raw, prior.raw) || bytes.Equal(current.raw, next)):
		return nil
	case current.present:
		return errors.New("index changed during replacement; preserved the current object")
	default:
		if err := s.putIndex(ctx, prior.raw, newObjectCondition()); err != nil {
			return fmt.Errorf("restore previous index: %w", err)
		}
		return nil
	}
}
