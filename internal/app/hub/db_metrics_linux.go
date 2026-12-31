//go:build linux && !android

package hub

import (
	"database/sql"

	"github.com/prometheus/client_golang/prometheus"
)

// Export the standard go_sql families from a single read-only pool snapshot.
func newDBStatsCollector(readStats func() sql.DBStats) prometheus.Collector {
	stat := func(name, help string) *prometheus.Desc {
		return prometheus.NewDesc("go_sql_"+name, help, nil, prometheus.Labels{"db_name": "hub"})
	}
	maxOpen := stat("max_open_connections", "Maximum number of open connections to the database.")
	open := stat("open_connections", "Established connections, both in use and idle.")
	inUse := stat("in_use_connections", "Connections currently in use.")
	idle := stat("idle_connections", "Idle connections.")
	waits := stat("wait_count_total", "Number of connections waited for.")
	waitTime := stat("wait_duration_seconds_total", "Time blocked waiting for a new connection in seconds.")
	maxIdle := stat("max_idle_closed_total", "Connections closed due to the maximum idle connection count.")
	idleTime := stat("max_idle_time_closed_total", "Connections closed due to the maximum idle duration.")
	lifetime := stat("max_lifetime_closed_total", "Connections closed due to the maximum connection lifetime.")
	return prometheus.CollectorFunc(func(ch chan<- prometheus.Metric) {
		s := readStats()
		ch <- prometheus.MustNewConstMetric(maxOpen, prometheus.GaugeValue, float64(s.MaxOpenConnections))
		ch <- prometheus.MustNewConstMetric(open, prometheus.GaugeValue, float64(s.OpenConnections))
		ch <- prometheus.MustNewConstMetric(inUse, prometheus.GaugeValue, float64(s.InUse))
		ch <- prometheus.MustNewConstMetric(idle, prometheus.GaugeValue, float64(s.Idle))
		ch <- prometheus.MustNewConstMetric(waits, prometheus.CounterValue, float64(s.WaitCount))
		ch <- prometheus.MustNewConstMetric(waitTime, prometheus.CounterValue, s.WaitDuration.Seconds())
		ch <- prometheus.MustNewConstMetric(maxIdle, prometheus.CounterValue, float64(s.MaxIdleClosed))
		ch <- prometheus.MustNewConstMetric(idleTime, prometheus.CounterValue, float64(s.MaxIdleTimeClosed))
		ch <- prometheus.MustNewConstMetric(lifetime, prometheus.CounterValue, float64(s.MaxLifetimeClosed))
	})
}
