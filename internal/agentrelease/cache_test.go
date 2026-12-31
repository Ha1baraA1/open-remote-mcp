package agentrelease

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestSourceCacheRevalidatesWithETag(t *testing.T) {
	indexFor := func(version string) []byte {
		m := sampleManifest(version, 1)
		return jsonBytes(t, sampleIndex(sampleEntry(m, jsonBytes(t, m))))
	}
	original, updated := indexFor("v1.1.0"), indexFor("v1.2.0")
	var calls atomic.Int32
	source := tlsSource(t, func(w http.ResponseWriter, r *http.Request) {
		count := calls.Add(1)
		want := `"original"`
		if count == 1 {
			want = ""
		}
		if count == 5 {
			want = `"updated"`
		}
		if got := r.Header.Get("If-None-Match"); got != want {
			t.Errorf("request %d If-None-Match = %q, want %q", count, got, want)
		}
		switch count {
		case 1:
			w.Header().Set("ETag", `"original"`)
			_, _ = w.Write(original)
		case 2, 5:
			w.WriteHeader(http.StatusNotModified)
		case 3:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case 4:
			w.Header().Set("ETag", `"updated"`)
			_, _ = w.Write(updated)
		default:
			t.Errorf("unexpected index request %d", count)
			http.Error(w, "unexpected", http.StatusBadRequest)
		}
	}, nil)
	expire := func() {
		key := source.URL() + "/index.json"
		source.cache.mu.Lock()
		prior := source.cache.values[key]
		prior.expires = time.Now().Add(-time.Second)
		source.cache.values[key] = prior
		source.cache.mu.Unlock()
	}
	list := func(want string) {
		t.Helper()
		got, err := source.ListVersions(t.Context(), []Agent{sampleAgent})
		if err != nil || len(got) != 1 || got[0].Version != want || got[0].PublishedAt != sampleTime ||
			got[0].Prerelease || !got[0].SelectionID.Valid() {
			t.Fatalf("versions = %+v, error = %v, want %q", got, err, want)
		}
	}
	list("v1.1.0")
	list("v1.1.0") // Fresh TTL.
	expire()
	list("v1.1.0") // 304 renews the same representation.
	list("v1.1.0")
	expire()
	if _, err := source.ListVersions(t.Context(), []Agent{sampleAgent}); err == nil {
		t.Error("failed revalidation returned stale releases")
	}
	list("v1.2.0") // Failed refresh preserves the validator for retry.
	expire()
	list("v1.2.0")
	if got := calls.Load(); got != 5 {
		t.Errorf("index requests = %d, want 5", got)
	}
}

func TestIndexCacheKeepsOtherEntriesWhenRefreshingAtCapacity(t *testing.T) {
	cache := &indexCache{limit: 2}
	cache.store("stable", cachedIndex{etag: "stable"}, sampleTime)
	cache.store("canary", cachedIndex{etag: "canary"}, sampleTime.Add(time.Second))
	cache.store("stable", cachedIndex{etag: "stable-updated"}, sampleTime.Add(2*time.Second))
	if len(cache.values) != 2 || cache.values["canary"].etag != "canary" {
		t.Fatalf("refresh evicted a different path: %+v", cache.values)
	}
	cache.store("beta", cachedIndex{etag: "beta"}, sampleTime.Add(3*time.Second))
	if len(cache.values) != 2 || cache.values["stable"].etag != "stable-updated" {
		t.Fatalf("third path did not evict the oldest: %+v", cache.values)
	}
}

func TestIndexCacheSharesFetchAcrossWaiterCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := &indexCache{limit: 2}
		started, resume := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(resume) })
		defer unblock()
		var requests atomic.Int32
		fetch := func(ctx context.Context, _ cachedIndex) (cachedIndex, error) {
			if requests.Add(1) == 1 {
				close(started)
			}
			select {
			case <-ctx.Done():
				return cachedIndex{}, ctx.Err()
			case <-resume:
			}
			return cachedIndex{index: sampleIndex(IndexEntry{Targets: []string{sampleAgent.TargetKey()}})}, nil
		}
		firstCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first := make(chan error, 1)
		go func() {
			_, err := cache.get(firstCtx, "stable", false, fetch)
			first <- err
		}()
		<-started
		second := make(chan Index, 1)
		go func() {
			idx, _ := cache.get(context.Background(), "stable", false, fetch)
			second <- idx
		}()
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("first controller returned %v", err)
		}
		unblock()
		got := <-second
		if requests.Load() != 1 || len(got.Releases) != 1 || !slices.Equal(got.Releases[0].Targets, []string{sampleAgent.TargetKey()}) {
			t.Fatalf("shared index = %+v, fetches = %d", got, requests.Load())
		}
		got.Releases[0].Targets[0] = "changed"
		cloned, err := cache.get(context.Background(), "stable", false, fetch)
		if err != nil || len(cloned.Releases) != 1 || !slices.Equal(cloned.Releases[0].Targets, []string{sampleAgent.TargetKey()}) {
			t.Fatalf("modified result changed the cached index: %+v, %v", cloned, err)
		}
	})
}

func TestIndexCacheCancelsUpstreamWhenLastWaiterLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cache := &indexCache{limit: 2}
		started, stopped := make(chan struct{}), make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := cache.get(ctx, "stable", false, func(ctx context.Context, _ cachedIndex) (cachedIndex, error) {
				close(started)
				<-ctx.Done()
				close(stopped)
				return cachedIndex{index: sampleIndex(IndexEntry{Version: "abandoned"})}, nil
			})
			result <- err
		}()
		<-started
		cancel()
		synctest.Wait()
		select {
		case <-stopped:
		default:
			t.Fatal("abandoned upstream request was not cancelled")
		}
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter returned %v", err)
		}
		got, err := cache.get(context.Background(), "stable", false, func(context.Context, cachedIndex) (cachedIndex, error) {
			return cachedIndex{index: sampleIndex(IndexEntry{Version: "replacement"})}, nil
		})
		if err != nil || len(got.Releases) != 1 || got.Releases[0].Version != "replacement" {
			t.Fatalf("retry = %+v, %v", got, err)
		}
	})
}
