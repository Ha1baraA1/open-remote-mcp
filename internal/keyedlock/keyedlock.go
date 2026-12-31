// Package keyedlock provides independently acquired locks for comparable keys.
package keyedlock

import (
	"context"
	"sync"
)

type entry struct {
	gate chan struct{}
	refs int
}

// Locker serializes holders of the same key while allowing different keys to
// be held concurrently. Its zero value is ready to use and it must not be
// copied after first use.
type Locker[K comparable] struct {
	mu      sync.Mutex
	entries map[K]*entry
}

// Lock waits for key or for ctx to be canceled. The returned unlock function
// must be called exactly once after a successful acquisition.
func (l *Locker[K]) Lock(ctx context.Context, key K) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	l.mu.Lock()
	if l.entries == nil {
		l.entries = make(map[K]*entry)
	}
	e := l.entries[key]
	if e == nil {
		e = &entry{gate: make(chan struct{}, 1)}
		e.gate <- struct{}{}
		l.entries[key] = e
	}
	e.refs++
	l.mu.Unlock()

	releaseRef := func() {
		l.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(l.entries, key)
		}
		l.mu.Unlock()
	}
	select {
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	case <-e.gate:
	}
	if err := ctx.Err(); err != nil {
		e.gate <- struct{}{}
		releaseRef()
		return nil, err
	}
	return func() {
		e.gate <- struct{}{}
		releaseRef()
	}, nil
}
