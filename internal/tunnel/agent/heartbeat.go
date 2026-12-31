package agent

import (
	"math"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"time"

	"github.com/Ha1baraA1/open-remote-mcp/internal/tunnel/proto"
)

// Retain the monotonic start across tunnel reconnects.
var processStarted = time.Now()

func (c *agentConnection) heartbeatStats() proto.HeartbeatStats {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	total, released := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	var memory uint64
	if total > released {
		memory = total - released
	}
	if memory > math.MaxInt64 {
		memory = math.MaxInt64
	}
	limit := debug.SetMemoryLimit(-1)
	if limit <= 0 || limit == math.MaxInt64 {
		limit = 0
	}
	uptime := time.Since(processStarted) / time.Second
	if uptime < 0 {
		uptime = 0
	}
	stats := proto.HeartbeatStats{
		UptimeSec: int64(uptime), MemBytes: int64(memory), MemLimitBytes: limit,
		Goroutines: int32(min(runtime.NumGoroutine(), math.MaxInt32)),
	}
	c.mu.Lock()
	for _, cancel := range c.active {
		if cancel != nil {
			stats.ActiveCalls++
		}
	}
	c.mu.Unlock()
	if c.jobs != nil {
		c.jobs.mu.Lock()
		for _, job := range c.jobs.active {
			if job.cancel != nil {
				stats.ActiveJobs++
			}
		}
		stats.PendingResults = int32(len(c.jobs.pending))
		stats.PendingResultBytes = int64(c.jobs.pendingBytes)
		c.jobs.mu.Unlock()
	}
	return stats
}
