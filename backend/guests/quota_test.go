package guests

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// cluster stands in for a Proxmox cluster whose snapshot tasks never finish.
type cluster struct {
	started  atomic.Int32
	taskDone atomic.Bool
	broken   atomic.Bool
}

func (cl *cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	answer := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	switch path := strings.TrimPrefix(r.URL.Path, "/api2/json"); {
	case r.Method == http.MethodPost:
		cl.started.Add(1)
		answer("UPID:pve1:1:2:3:qmsnapshot:100:root@pam:")
	case path == "/cluster/resources":
		answer([]map[string]any{{"type": "qemu", "vmid": 100, "node": "pve1", "pool": "apps"}})
	case path == "/pools/apps":
		answer(map[string]any{"members": []map[string]any{{"type": "qemu", "vmid": 100, "node": "pve1"}}})
	case strings.HasSuffix(path, "/snapshot"):
		if cl.broken.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		answer([]map[string]any{{"name": "current"}, {"name": "old"}})
	case strings.Contains(path, "/tasks/"):
		answer(map[string]any{"status": map[bool]string{true: "stopped", false: "running"}[cl.taskDone.Load()]})
	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func TestSnapshotQuotaHoldsForRequestsThatArriveTogether(t *testing.T) {
	var cl cluster
	server := httptest.NewServer(&cl)
	defer server.Close()
	k := apitest.New(t)
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('c1', 'c1', 'pve', 'http://x', 'x', 'default', now()) RETURNING id)
			INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v1', 'acme', 'c1', 'v', 'v', 'apps')`,
		`INSERT INTO vdc_quotas (id, vdc_id, max_snapshots) VALUES ('q', 'v1', 3)`)
	conn := proxmox.Connection{BaseURL: server.URL, Token: "root@pam!t=s"}
	var s snapshots
	ask := func(name string) int {
		c := apitest.Call(t, k, "")
		c.Caller.Tenant = "acme"
		g := guest{"c1", "qemu", "pve1", "100"}
		err := s.admit(c, g, conn, name, func() (json.RawMessage, error) { return change(c, conn, http.MethodPost, g.path("/snapshot"), nil) })
		var refused *api.Refusal
		if errors.As(err, &refused) {
			return refused.Status
		}
		if err != nil {
			t.Error(err)
		}
		return 0
	}
	var refused atomic.Int32
	var wg sync.WaitGroup
	for _, name := range strings.Split("abcdefgh", "") {
		wg.Go(func() {
			if ask(name) == http.StatusConflict {
				refused.Add(1)
			}
		})
	}
	wg.Wait()
	if cl.started.Load() != 2 || refused.Load() != 6 { // one of the three was there
		t.Errorf("%d started and %d refused, want 2 and 6", cl.started.Load(), refused.Load())
	}
	cl.taskDone.Store(true)
	if got := ask("later"); got != 0 {
		t.Errorf("refused with %d although the earlier tasks ended without a snapshot", got)
	}
	cl.broken.Store(true)
	if got := ask("unread"); got != http.StatusServiceUnavailable {
		t.Errorf("status %d while the snapshots cannot be read, want 503", got)
	}
}

// A task may end between the reads of the count. Its snapshot must be found in
// one of them.
func TestASnapshotThatComesDuringTheCountCounts(t *testing.T) {
	k := apitest.New(t)
	var taken atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
		switch path := r.URL.Path; {
		case strings.Contains(path, "/pools/"):
			answer(map[string]any{"members": []map[string]any{{"type": "qemu", "vmid": 100, "node": "pve1"}}})
		case strings.HasSuffix(path, "/snapshot"):
			list := []map[string]any{{"name": "current"}}
			if taken.Swap(true) { // it is taken right after the first read
				list = append(list, map[string]any{"name": "new"})
			}
			answer(list)
		default:
			answer(map[string]any{"status": map[bool]string{true: "stopped", false: "running"}[taken.Load()]})
		}
	}))
	defer server.Close()
	conn := proxmox.Connection{ID: "c1", BaseURL: server.URL, Token: "root@pam!t=s"}
	p := &pool{asked: []asked{{guest{"c1", "qemu", "pve1", "100"}, "new", "UPID:x", time.Now()}}}
	for range 2 {
		if used, err := p.count(t.Context(), k.Proxmox, conn, "c1", "apps"); used != 1 || err != nil {
			t.Errorf("%d snapshots, %v, want 1", used, err)
		}
	}
}
