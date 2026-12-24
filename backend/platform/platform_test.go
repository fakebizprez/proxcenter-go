package platform

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

func files(t *testing.T, content map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, text := range content {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReadHost(t *testing.T) {
	h := readHost(files(t, map[string]string{"loadavg": "0.50 1.25 2.00 1/200 99\n", "uptime": "123.45 400.00\n",
		"meminfo": "MemTotal:       2048 kB\nMemFree:  1 kB\nMemAvailable:   1024 kB\n"}))
	if h == nil || h.Load1 != 0.5 || h.Load5 != 1.25 || h.Load15 != 2 || h.Memory != 2<<20 || h.MemoryAvailable != 1<<20 || h.Uptime != 123.45 || h.CPUs < 1 {
		t.Errorf("%+v", h)
	}
	if h := readHost(t.TempDir()); h != nil {
		t.Errorf("without /proc: %+v", h)
	}
}

func TestReadContainer(t *testing.T) {
	for name, tt := range map[string]struct {
		files map[string]string
		want  *container
	}{
		"version 2": {map[string]string{"memory.current": "100\n", "memory.max": "500\n", "cpu.max": "150000 100000\n", "cpu.stat": "nr_periods 1\nusage_usec 2000\n"},
			&container{Memory: 100, MemoryLimit: 500, CPULimit: 1.5, used: 2 * time.Millisecond}},
		"without limits": {map[string]string{"memory.current": "100", "memory.max": "max", "cpu.max": "max 100000"}, &container{Memory: 100}},
		"version 1": {map[string]string{"memory/memory.usage_in_bytes": "7", "memory/memory.limit_in_bytes": "9223372036854771712", "cpuacct/cpuacct.usage": "5000"},
			&container{Memory: 7, used: 5 * time.Microsecond}},
		"none": {nil, nil},
	} {
		if got := readContainer(files(t, tt.files)); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestMeter(t *testing.T) {
	var m meter
	start := time.Now()
	for _, tt := range []struct {
		used, after time.Duration
		want        float64 // -1 is null
	}{{0, 0, -1}, {time.Second, time.Second, -1}, {5 * time.Second, 10 * time.Second, 50}, {6 * time.Second, 11 * time.Second, 50}, {time.Second, 20 * time.Second, 50}, {11 * time.Second, 30 * time.Second, 100}} {
		got := m.observe(tt.used, start.Add(tt.after))
		if tt.want < 0 && got != nil || tt.want >= 0 && (got == nil || *got != tt.want) {
			t.Errorf("after %v: %v, want %v", tt.after, got, tt.want)
		}
	}
}

func TestHistory(t *testing.T) {
	h := &history{}
	start := time.UnixMilli(1_800_000_000_000).Truncate(4 * time.Minute)
	for i := range 3000 {
		h.add(&host{Load1: float64(i), Memory: 10, MemoryAvailable: 4}, start.Add(time.Duration(i)*sampleEvery))
	}
	if len(h.samples) != 2880 || h.samples[0].Load1 != 120 {
		t.Fatalf("%d samples, the first %+v", len(h.samples), h.samples[0])
	}
	got := h.since(start.Add(2992*sampleEvery).UnixMilli(), 4*time.Minute)
	if len(got) != 1 || got[0].Load1 != 2995.5 || got[0].Memory != 6 || got[0].At != start.Add(2992*sampleEvery).UnixMilli() {
		t.Errorf("%+v", got)
	}
}

func TestReadDatabase(t *testing.T) {
	db, err := readDatabase(t.Context(), pgtest.New(t))
	if err != nil || db.Version == "" || db.Size == 0 || db.Limit == 0 || db.Connections == 0 || db.Started.IsZero() || len(db.Tables) < 50 {
		t.Errorf("%+v, %v", db, err)
	}
}

func TestReleases(t *testing.T) {
	calls, status, body := 0, 200, `{"tag_name":"v1.7.0","html_url":"https://x","body":"","published_at":"2026-01-01"}`
	github := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer github.Close()
	now := time.Now()
	setting := ""
	k := &api.Kit{Log: slog.New(slog.DiscardHandler), Getenv: func(string) string { return setting }}
	r := &releases{url: github.URL, now: func() time.Time { return now }}
	ask := func(version string) versions { return r.compare(t.Context(), k, version) }

	if v := ask("1.6.0"); !v.Available || *v.Latest != "1.7.0" || *v.URL != "https://x" || v.Notes != nil || v.Error != nil {
		t.Errorf("%+v", v)
	}
	if ask("1.7.0").Available || ask("1.7.0-rc.1").Available || ask("2.0.0").Available || !ask("1.6.99").Available {
		t.Error("wrong comparison")
	}
	if calls != 1 {
		t.Errorf("%d calls within an hour", calls)
	}
	if v := ask("dev"); v.Latest != nil || v.Error != nil || v.Available {
		t.Errorf("dev: %+v", v)
	}
	now, status = now.Add(2*time.Hour), 403
	if v := ask("1.6.0"); v.Error == nil || *v.Error != "Failed to check for updates" || v.Latest != nil {
		t.Errorf("refused: %+v", v)
	}
	if ask("1.6.0"); calls != 2 {
		t.Errorf("%d calls, a failure is not remembered", calls)
	}
	now, status, body = now.Add(2*retryAfter), 200, "nonsense"
	if v := ask("1.6.0"); v.Error == nil {
		t.Errorf("nonsense: %+v", v)
	}
	now, body = now.Add(2*retryAfter), `{"tag_name":"v1.7.0"}`
	left, leave := context.WithCancel(t.Context())
	leave()
	if v := r.compare(left, k, "1.6.0"); v.Error != nil || !v.Available {
		t.Errorf("a client that left spoiled the answer for others: %+v", v)
	}
	setting, calls = " YES ", 0
	if v := ask("1.6.0"); *v.Error != "offline" || calls != 0 {
		t.Errorf("offline: %+v after %d calls", v, calls)
	}
}
