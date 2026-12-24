package vdcnet

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// stage has a cluster whose changes are written down in order, and two vDCs of
// a tenant in one EVPN zone.
func stage(t *testing.T) (networks, *[]string, map[string]bool) {
	t.Helper()
	var (
		mu    sync.Mutex
		calls []string
		fails = map[string]bool{}
	)
	pve := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		defer mu.Unlock()
		call := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api2/json/cluster/sdn")
		if r.Method != "GET" {
			calls = append(calls, call)
		}
		if fails[call] {
			w.WriteHeader(http.StatusInternalServerError)
		}
		if fails["guests"] && strings.HasSuffix(r.URL.Path, "/cluster/resources") {
			_, _ = io.WriteString(w, `{"data":[{"vmid":100,"node":"gone","type":"qemu"}]}`)
			return
		}
		if fails["guests"] && strings.HasSuffix(r.URL.Path, "/config") {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = io.WriteString(w, `{"data":[]}`)
	}))
	t.Cleanup(pve.Close)

	db, log := pgtest.New(t), slog.New(slog.DiscardHandler)
	getenv := func(name string) string { return map[string]string{"APP_SECRET": "unit-secret"}[name] }
	keys, err := keyring.New(db, log, getenv)
	if err == nil {
		err = keys.Refresh(t.Context())
	}
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.New(db, log, session.Config{Secret: "unit-secret"})
	if err != nil {
		t.Fatal(err)
	}
	front, err := gateway.New("http://127.0.0.1:1", log)
	if err != nil {
		t.Fatal(err)
	}
	k, err := api.New(api.Config{DB: db, Log: log, Keys: keys, Sessions: sessions, Front: front, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"c1", "c2"} {
		if _, err := db.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ($1, $1, 'pve', $2, $3, now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`, id, pve.URL, sealed); err != nil {
			t.Fatal(err)
		}
	}
	for _, sql := range []string{
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`,
		`INSERT INTO sdn_evpn_zones (id, name, zone_name, vrf_vxlan, vni_start, vni_end) VALUES ('ez', 'Shared', 'evz', 7000, 7001, 7009)`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, evpn_zone_id) VALUES ('v1', 'acme', 'c1', 'A', 'a', 'a', 'za', 'ez'), ('v2', 'acme', 'c2', 'B', 'b', 'b', 'zb', 'ez')`,
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	return networks{k, t.Context()}, &calls, fails
}

func (w networks) rows(t *testing.T) (n int) {
	t.Helper()
	if err := w.DB.QueryRow(w.ctx, `SELECT (SELECT count(*) FROM vdc_vnets) + (SELECT count(*) FROM vdc_subnets) + (SELECT count(*) FROM tenant_networks) + (SELECT count(*) FROM tenant_network_members)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestOrderAndUndo(t *testing.T) {
	w, calls, fails := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	name := named("v1:web")
	in := wishes{name: "web", kind: "vxlan", firewall: true, subnet: &subnetWish{cidr: "10.0.0.0/24", gateway: "10.0.0.1"}}
	expect := func(what string, rows int, want ...string) {
		t.Helper()
		if !slices.Equal(*calls, want) {
			t.Errorf("%s: %q", what, *calls)
		}
		if n := w.rows(t); n != rows {
			t.Errorf("%s: %d rows", what, n)
		}
		*calls = nil
	}
	create, apply, wall, drop := "POST /vnets", "PUT ", "PUT /vnets/"+name+"/firewall/options", "DELETE /vnets/"+name

	fails[wall] = true
	if _, err := w.add(at, in); err == nil {
		t.Error("a network without its firewall was made")
	}
	expect("the firewall fails", 0, create, apply, wall, drop, apply)

	fails[wall], fails[create] = false, true
	if _, err := w.add(at, in); err == nil {
		t.Error("a network Proxmox refused was made")
	}
	expect("Proxmox refuses", 0, create)

	fails[create] = false
	// The database refuses the row after Proxmox has the network.
	if _, err := w.DB.Exec(w.ctx, `ALTER TABLE vdc_subnets ADD CONSTRAINT none CHECK (vnet_id IS NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.add(at, in); err == nil {
		t.Error("a network was made without its row")
	}
	expect("the database refuses", 0, create, drop)
	if _, err := w.DB.Exec(w.ctx, `ALTER TABLE vdc_subnets DROP CONSTRAINT none`); err != nil {
		t.Fatal(err)
	}

	if _, err := w.add(at, in); err != nil {
		t.Fatal(err)
	}
	expect("it works", 2, create, apply, wall)

	fails[drop] = true
	if err := w.remove(at, "web"); err == nil {
		t.Error("a network Proxmox keeps was deleted")
	}
	expect("Proxmox keeps the network", 2, drop)
	fails[drop] = false
	if err := w.remove(at, "web"); err != nil {
		t.Error(err)
	}
	expect("deleted", 0, drop, apply)
}

// A shared network that one vDC cannot carry is taken back from the others.
func TestUndoShared(t *testing.T) {
	w, calls, _ := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	// Both vDCs may have a network, but the second one gets no row.
	if _, err := w.DB.Exec(w.ctx, `ALTER TABLE vdc_vnets ADD CONSTRAINT none CHECK (vdc_id <> 'v2')`); err != nil {
		t.Fatal(err)
	}
	in := wishes{name: "wide", kind: "evpn", allVDCs: true, subnet: &subnetWish{cidr: "10.0.0.0/24", gateway: "10.0.0.1"}}
	if _, err := w.add(at, in); err == nil {
		t.Fatal("half a network was made")
	}
	if n := w.rows(t); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	var made, dropped int
	for _, c := range *calls {
		if c == "POST /vnets" {
			made++
		} else if strings.HasPrefix(c, "DELETE /vnets/") {
			dropped++
		}
	}
	if made != 2 || dropped != 2 {
		t.Errorf("%d made and %d deleted: %q", made, dropped, *calls)
	}
}
