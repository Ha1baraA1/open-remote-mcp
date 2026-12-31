package agentrelease

import (
	"context"
	"slices"
	"sync"
	"time"
)

const (
	indexCacheTTL    = 30 * time.Second
	maxCachedIndexes = 16
)

type cachedIndex struct {
	index   Index
	etag    string
	expires time.Time
}

type indexFlight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	index   Index
	err     error
}

type indexCache struct {
	mu      sync.Mutex
	limit   int
	values  map[string]cachedIndex
	flights map[string]*indexFlight
}

// A fetch outlives any one waiter and stops when the last waiter leaves.
// refresh bypasses the TTL but uses the cached ETag for a conditional request.
func (c *indexCache) get(ctx context.Context, key string, refresh bool, fetch func(context.Context, cachedIndex) (cachedIndex, error)) (Index, error) {
	if err := ctx.Err(); err != nil {
		return Index{}, err
	}
	c.mu.Lock()
	prior := c.values[key]
	if !refresh && time.Now().Before(prior.expires) {
		c.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return Index{}, err
		}
		return cloneIndex(prior.index), nil
	}
	flight := c.flights[key]
	if flight == nil {
		fetchCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		flight = &indexFlight{done: make(chan struct{}), cancel: cancel}
		if c.flights == nil {
			c.flights = make(map[string]*indexFlight)
		}
		c.flights[key] = flight
		go c.fetch(fetchCtx, key, flight, prior, fetch)
	}
	flight.waiters++
	c.mu.Unlock()

	select {
	case <-ctx.Done():
		c.mu.Lock()
		if c.flights[key] == flight {
			flight.waiters--
			if flight.waiters == 0 {
				delete(c.flights, key)
				flight.cancel()
			}
		}
		c.mu.Unlock()
		return Index{}, ctx.Err()
	case <-flight.done:
		if err := ctx.Err(); err != nil {
			return Index{}, err
		}
		return cloneIndex(flight.index), flight.err
	}
}

func (c *indexCache) fetch(ctx context.Context, key string, flight *indexFlight, prior cachedIndex, fetch func(context.Context, cachedIndex) (cachedIndex, error)) {
	value, err := fetch(ctx, prior)
	value.index = cloneIndex(value.index)
	c.mu.Lock()
	if c.flights[key] == flight {
		delete(c.flights, key)
		if err == nil && ctx.Err() == nil {
			c.store(key, value, time.Now())
		}
	}
	flight.index, flight.err = value.index, err
	close(flight.done)
	c.mu.Unlock()
	flight.cancel()
}

func cloneIndex(index Index) Index {
	index.Releases = slices.Clone(index.Releases)
	for i := range index.Releases {
		index.Releases[i].Targets = slices.Clone(index.Releases[i].Targets)
	}
	return index
}

// store runs under c.mu. Keep expired entries available for revalidation
// until the cache needs space for a different source path.
func (c *indexCache) store(key string, value cachedIndex, now time.Time) {
	if c.values == nil {
		c.values = make(map[string]cachedIndex)
	}
	if _, exists := c.values[key]; !exists && len(c.values) >= c.limit {
		var oldestKey string
		var oldest time.Time
		for k, entry := range c.values {
			if oldestKey == "" || entry.expires.Before(oldest) {
				oldestKey, oldest = k, entry.expires
			}
		}
		delete(c.values, oldestKey)
	}
	value.expires = now.Add(indexCacheTTL)
	c.values[key] = value
}
