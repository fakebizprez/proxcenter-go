package platform

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// host is the machine, also when seen from inside a container.
type host struct {
	Load1           float64 `json:"load1"`
	Load5           float64 `json:"load5"`
	Load15          float64 `json:"load15"`
	CPUs            int     `json:"cpus"`
	Memory          uint64  `json:"memTotalBytes"`
	MemoryAvailable uint64  `json:"memAvailableBytes"`
	Uptime          float64 `json:"uptimeSeconds"`
}

func readFile(parts ...string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join(parts...))
	return strings.TrimSpace(string(raw)), err == nil
}

// number reads a figure of the kernel. Anything else is 0.
func number(s string) float64 {
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(n, 0) || math.IsNaN(n) || n < 0 {
		return 0
	}
	return n
}

func field(s string, i int) string {
	if f := strings.Fields(s); i < len(f) {
		return f[i]
	}
	return ""
}

// readHost reads /proc. It is nil on a system without it.
func readHost(proc string) *host {
	load, ok := readFile(proc, "loadavg")
	if !ok || len(strings.Fields(load)) < 3 {
		return nil
	}
	h := &host{Load1: number(field(load, 0)), Load5: number(field(load, 1)), Load15: number(field(load, 2)), CPUs: runtime.NumCPU()}
	memory, _ := readFile(proc, "meminfo")
	for line := range strings.Lines(memory) {
		name, value, _ := strings.Cut(line, ":")
		kib := uint64(number(field(value, 0)))
		switch name {
		case "MemTotal":
			h.Memory = kib << 10
		case "MemAvailable":
			h.MemoryAvailable = kib << 10
		}
	}
	uptime, _ := readFile(proc, "uptime")
	h.Uptime = number(field(uptime, 0))
	return h
}

// container is what the control group of this process uses. A limit of 0 means
// none.
type container struct {
	Memory      uint64   `json:"memoryBytes"`
	MemoryLimit uint64   `json:"memoryLimitBytes"`
	CPULimit    float64  `json:"cpuLimit"`
	CPU         *float64 `json:"cpuPercent"` // of one core. Null until there are two readings

	used time.Duration // CPU time so far
}

// readContainer reads version 2 of the control groups, or else version 1.
func readContainer(root string) *container {
	if used, ok := readFile(root, "memory.current"); ok {
		c := &container{Memory: uint64(number(used))}
		limit, _ := readFile(root, "memory.max")
		c.MemoryLimit = uint64(number(limit)) // "max" is no number
		stat, _ := readFile(root, "cpu.stat")
		for line := range strings.Lines(stat) {
			if field(line, 0) == "usage_usec" {
				c.used = time.Duration(number(field(line, 1))) * time.Microsecond
			}
		}
		quota, _ := readFile(root, "cpu.max")
		if period := number(field(quota, 1)); period > 0 {
			c.CPULimit = number(field(quota, 0)) / period
		}
		return c
	}
	used, ok := readFile(root, "memory", "memory.usage_in_bytes")
	if !ok {
		return nil
	}
	c := &container{Memory: uint64(number(used))}
	limit, _ := readFile(root, "memory", "memory.limit_in_bytes")
	if n := number(limit); n < 1<<60 { // no limit is a huge number
		c.MemoryLimit = uint64(n)
	}
	cpu, _ := readFile(root, "cpuacct", "cpuacct.usage")
	c.used = time.Duration(number(cpu))
	return c
}

// meter turns CPU time into a load. Readings within two seconds of each other
// say little, so they repeat the last figure.
type meter struct {
	mu      sync.Mutex
	used    time.Duration
	at      time.Time
	percent *float64
}

func (m *meter) observe(used time.Duration, now time.Time) *float64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	passed := now.Sub(m.at)
	if !m.at.IsZero() {
		if passed < 2*time.Second {
			return m.percent
		}
		if used >= m.used { // less means the container has started again
			p := float64(used-m.used) / float64(passed) * 100
			m.percent = &p
		}
	}
	m.used, m.at = used, now
	return m.percent
}

type disk struct {
	Label string `json:"label"`
	Path  string `json:"path"`
	Total uint64 `json:"totalBytes"`
	Free  uint64 `json:"freeBytes"`
}

func readDisks(dir string) []disk {
	if full, err := filepath.Abs(dir); err == nil {
		dir = full
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return []disk{}
	}
	size := uint64(st.Bsize)
	return []disk{{"data", dir, st.Blocks * size, uint64(st.Bavail) * size}}
}

// process is this process. The names in JSON are from when it was Node.
type process struct {
	Version   string   `json:"version"`
	Commit    string   `json:"gitSha"`
	Runtime   string   `json:"nodeVersion"`
	Hostname  string   `json:"hostname"`
	Uptime    int64    `json:"uptimeSeconds"`
	Memory    uint64   `json:"rssBytes"`
	Heap      uint64   `json:"heapUsedBytes"`
	LoopDelay *float64 `json:"eventLoopDelayMs"` // Go has no event loop
}

func readServer(version, commit string, up time.Duration) process {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	name, _ := os.Hostname()
	s := process{Version: version, Commit: commit, Runtime: runtime.Version(), Hostname: name, Uptime: int64(up.Seconds()), Memory: m.Sys, Heap: m.HeapAlloc}
	if pages, ok := readFile("/proc/self/statm"); ok {
		s.Memory = uint64(number(field(pages, 1))) * uint64(os.Getpagesize())
	}
	return s
}

type table struct {
	Name   string    `json:"name"`
	Size   int64     `json:"totalBytes"`
	Rows   *int64    `json:"rows"` // an estimate, null before the first one
	Dead   int64     `json:"deadRows"`
	Vacuum *web.Time `json:"lastVacuum"`
}

type databaseInfo struct {
	Version     string   `json:"version"`
	Started     web.Time `json:"startedAt"`
	Size        int64    `json:"sizeBytes"`
	Connections int      `json:"connections"`
	Active      int      `json:"activeConnections"`
	Limit       int      `json:"maxConnections"`
	CacheHits   *float64 `json:"cacheHitPercent"`
	Deadlocks   int64    `json:"deadlocks"`
	Recovering  bool     `json:"inRecovery"`
	Tables      []table  `json:"tables"`
}

func readDatabase(ctx context.Context, db *pgxpool.Pool) (*databaseInfo, error) {
	var d databaseInfo
	err := db.QueryRow(ctx, `SELECT current_setting('server_version'), pg_postmaster_start_time(), pg_database_size(current_database()),
			(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()),
			(SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'),
			current_setting('max_connections')::int, 100 * blks_hit::float8 / nullif(blks_hit + blks_read, 0), deadlocks, pg_is_in_recovery()
		FROM pg_stat_database WHERE datname = current_database()`).
		Scan(&d.Version, &d.Started, &d.Size, &d.Connections, &d.Active, &d.Limit, &d.CacheHits, &d.Deadlocks, &d.Recovering)
	if err != nil {
		return nil, err
	}
	rows, err := db.Query(ctx, `SELECT c.relname, pg_total_relation_size(c.oid), CASE WHEN c.reltuples >= 0 THEN c.reltuples::bigint END,
			coalesce(s.n_dead_tup, 0), greatest(s.last_autovacuum, s.last_vacuum)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
		WHERE c.relkind = 'r' AND n.nspname = current_schema() ORDER BY 2 DESC, 1`)
	if err != nil {
		return nil, err
	}
	d.Tables, err = pgx.CollectRows(rows, pgx.RowToStructByPos[table])
	if err != nil {
		return nil, err
	}
	return &d, nil
}
