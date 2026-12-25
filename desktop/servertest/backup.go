package servertest

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Backup stands in for a Proxmox Backup Server with one datastore. It takes
// every token.
type Backup struct {
	URL string

	mu      sync.Mutex
	calls   []string
	answers map[string]any
}

// Answer sets what the server says to a call, such as "GET /version".
func (b *Backup) Answer(call string, data any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.answers[call] = data
}

// NewBackup starts a stand-in.
func NewBackup(t testing.TB) *Backup {
	t.Helper()
	b := &Backup{answers: map[string]any{
		"GET /version":                        map[string]any{"version": "4.1", "release": "1", "repoid": "abc"},
		"GET /admin/datastore":                []any{map[string]any{"store": "main"}},
		"GET /status/datastore-usage":         []any{map[string]any{"store": "main", "total": 4 << 40, "used": 1 << 40, "avail": 3 << 40}},
		"GET /admin/datastore/main/namespace": []any{map[string]any{"ns": ""}},
		"GET /admin/datastore/main/status":    map[string]any{"total": 4 << 40, "used": 1 << 40, "avail": 3 << 40},
		"GET /nodes":                          []any{map[string]any{"node": "localhost"}},
		"GET /nodes/localhost/status":         map[string]any{"uptime": 5000},
		"GET /nodes/localhost/tasks":          []any{map[string]any{"worker_type": "backup", "worker_id": "vm/100"}},
		"GET /nodes/localhost/apt/update":     []any{map[string]any{"Package": "curl", "OldVersion": "1", "Version": "2"}},
	}}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		path := strings.TrimPrefix(r.URL.Path, "/api2/json")
		b.mu.Lock()
		answer, known := b.answers[r.Method+" "+path]
		b.mu.Unlock()
		if r.Method != http.MethodGet {
			b.mu.Lock()
			b.calls = append(b.calls, r.Method+" "+path+" "+string(body))
			b.mu.Unlock()
			known = true
			if user, name, ok := strings.Cut(strings.TrimPrefix(path, "/access/users/"), "/token/"); ok {
				answer = map[string]any{"tokenid": user + "!" + name, "value": "77777777-8888-9999-aaaa-000000000001"}
			}
		}
		if !known {
			http.Error(w, "no such path", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": answer})
	}))
	t.Cleanup(s.Close)
	b.URL = s.URL
	return b
}

// Connection is the body that adds the Backup Server to a server.
func (b *Backup) Connection() map[string]any {
	return map[string]any{"name": "vault", "type": "pbs", "baseUrl": b.URL, "insecureTLS": true, "apiToken": "root@pam!app:66666666-7777-8888-9999-000000000000"}
}

// Calls returns the changes since the last time.
func (b *Backup) Calls() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.calls
	b.calls = nil
	return out
}
