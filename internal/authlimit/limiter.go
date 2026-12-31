// Package authlimit applies rate limits to authentication endpoints.
package authlimit

import (
	"math"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxBuckets = 4096
	defaultMaxKeyLen  = 128
	bucketSweepPeriod = 5 * time.Second
	invalidKey        = "\x00invalid"
	overflowDimension = "overflow"
	maxRetryAfter     = time.Duration(math.MaxInt64) / time.Second * time.Second
)

// Dimension configures a GCRA allowance and the bounds of any keyed buckets.
type Dimension struct {
	Name       string
	Limit      int
	Burst      int
	Window     time.Duration
	MaxBuckets int
	MaxKeyLen  int
	FoldASCII  bool
}

// Decision reports whether all dimensions admitted the request. On rejection,
// RetryAfter gives the time to recover across all dimensions, in whole seconds.
type Decision struct {
	Allowed    bool
	Dimension  string
	RetryAfter time.Duration
}

// Limiter atomically charges a global allowance and optional keyed allowances.
type Limiter struct {
	mu       sync.Mutex
	dims     []dimensionState
	onReject func(string)
}

type dimensionState struct {
	cfg       Dimension
	interval  time.Duration
	tau       time.Duration
	buckets   map[string]time.Time
	sharedTAT time.Time // global allowance or keyed overflow allowance
	nextSweep time.Time
	canSweep  bool
}

type bucketCharge struct {
	key string // empty selects the dimension's shared allowance
	tat time.Time
}

// New creates a limiter. Keys passed to Allow follow the order of keyed.
func New(global Dimension, keyed ...Dimension) *Limiter {
	if global.Name == "" {
		global.Name = "global"
	}
	dims := make([]dimensionState, 1+len(keyed))
	dims[0] = newDimension(global, false)
	for i, dim := range keyed {
		dims[i+1] = newDimension(dim, true)
	}
	return &Limiter{dims: dims}
}

func newDimension(cfg Dimension, keyed bool) dimensionState {
	limit := max(cfg.Limit, 1)
	if cfg.Burst <= 0 {
		cfg.Burst = limit
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	interval := min(maxRetryAfter, max(time.Nanosecond, cfg.Window/time.Duration(limit)))
	burst := min(time.Duration(cfg.Burst), maxRetryAfter/interval)
	d := dimensionState{cfg: cfg, interval: interval, tau: (burst - 1) * interval}
	if keyed {
		if d.cfg.MaxBuckets <= 0 {
			d.cfg.MaxBuckets = defaultMaxBuckets
		}
		if d.cfg.MaxKeyLen <= 0 {
			d.cfg.MaxKeyLen = defaultMaxKeyLen
		}
		d.buckets = make(map[string]time.Time)
	}
	return d
}

// SetOnReject replaces the rejection callback. Callbacks run outside the lock
// and may be called concurrently.
func (l *Limiter) SetOnReject(fn func(dimension string)) {
	l.mu.Lock()
	l.onReject = fn
	l.mu.Unlock()
}

// Allow samples the clock under the same lock used to charge every dimension.
func (l *Limiter) Allow(clock func() time.Time, keys ...string) Decision {
	l.mu.Lock()
	now := clock()
	charges := make([]bucketCharge, len(l.dims))
	var maxWait time.Duration
	dimension := "global"
	if len(l.dims) == 0 {
		maxWait = time.Second // an uninitialized limiter rejects requests
	}
	for i := range l.dims {
		d := &l.dims[i]
		var key string
		if i > 0 && i <= len(keys) {
			key = keys[i-1]
		}
		charge, wait := d.prepare(now, key)
		charges[i] = charge
		if wait > 0 {
			// Surface an overflow veto even if another dimension also rejected.
			if d.buckets != nil && charge.key == "" {
				dimension = overflowDimension
			} else if maxWait == 0 {
				dimension = d.cfg.Name
			}
			maxWait = max(maxWait, wait)
		}
	}
	if maxWait == 0 {
		for i, charge := range charges {
			l.dims[i].commit(now, charge)
		}
		l.mu.Unlock()
		return Decision{Allowed: true}
	}
	onReject := l.onReject
	l.mu.Unlock()
	if onReject != nil {
		onReject(dimension)
	}
	retryAfter := ((maxWait-1)/time.Second + 1) * time.Second
	return Decision{Dimension: dimension, RetryAfter: retryAfter}
}

func (d *dimensionState) prepare(now time.Time, key string) (bucketCharge, time.Duration) {
	tat := d.sharedTAT
	if d.buckets != nil {
		d.checkSweep(now)
		key = d.normalizeKey(key)
		if previous, exists := d.buckets[key]; exists || len(d.buckets) < d.cfg.MaxBuckets || d.canSweep {
			tat = previous
		} else {
			key = ""
		}
	}
	limitAt := now.Add(d.tau)
	if tat.IsZero() || tat.After(limitAt.Add(d.interval)) {
		// An arrival time beyond full consumption indicates a clock rollback.
		tat = now
	}
	if tat.After(limitAt) {
		return bucketCharge{key: key}, tat.Sub(limitAt)
	}
	if tat.Before(now) {
		tat = now
	}
	return bucketCharge{key: key, tat: tat.Add(d.interval)}, 0
}

func (d *dimensionState) checkSweep(now time.Time) {
	if len(d.buckets) < d.cfg.MaxBuckets {
		return
	}
	if untilSweep := d.nextSweep.Sub(now); untilSweep > 0 && untilSweep <= bucketSweepPeriod {
		return
	}
	// Cache the scan across rejected requests, leaving all buckets unchanged
	// until the request has passed every dimension.
	d.nextSweep = now.Add(bucketSweepPeriod)
	d.canSweep = false
	for _, tat := range d.buckets {
		if !tat.After(now) {
			d.canSweep = true
			return
		}
	}
}

func (d *dimensionState) commit(now time.Time, charge bucketCharge) {
	if d.canSweep {
		for key, tat := range d.buckets {
			if !tat.After(now) {
				delete(d.buckets, key)
			}
		}
		d.canSweep = false
	}
	if charge.key == "" {
		d.sharedTAT = charge.tat
	} else {
		// A short key can be a slice of a much larger input string.
		d.buckets[strings.Clone(charge.key)] = charge.tat
	}
}

func (d *dimensionState) normalizeKey(key string) string {
	if len(key) == 0 || len(key) > d.cfg.MaxKeyLen {
		return invalidKey
	}
	if d.cfg.FoldASCII {
		if first := strings.IndexAny(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"); first >= 0 {
			folded := []byte(key)
			for i := first; i < len(folded); i++ {
				if folded[i] >= 'A' && folded[i] <= 'Z' {
					folded[i] += 'a' - 'A'
				}
			}
			return string(folded)
		}
	}
	return key
}
