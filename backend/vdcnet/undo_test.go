package vdcnet

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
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
	front := gateway.New(http.NotFoundHandler())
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

// A feature that keeps a network, as the tests of this package play it.
func init() {
	vdc.Holds("network", "testThings", `SELECT value #>> '{}' FROM settings WHERE key = 'test.holds.' || $1`)
}

// A network that something needs stays, whichever way it would go. Nothing is sent to
// Proxmox, also not the part of a change that would add it elsewhere.
func TestNetworkInUse(t *testing.T) {
	w, calls, _ := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := w.DB.Exec(w.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") SELECT 'c3', 'c3', type, "baseUrl", "apiTokenEnc", now() FROM "Connection" WHERE id = 'c1' RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`)
	exec(`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, evpn_zone_id) VALUES ('v3', 'acme', 'c3', 'C', 'c', 'c', 'zc', 'ez')`)
	own, err := w.add(at, wishes{name: "web", kind: "vxlan", firewall: true, subnet: &subnetWish{cidr: "10.0.0.0/24", gateway: "10.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.add(at, wishes{name: "wide", kind: "evpn", vdcs: []string{"v1", "v2"}, subnet: &subnetWish{cidr: "10.1.0.0/24", gateway: "10.1.0.1"}}); err != nil {
		t.Fatal(err)
	}
	// One that the provider stretches over the vDCs.
	exec(`INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('far', 'acme', 'far', 'vfar', 9000)`)
	exec(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('far1', 'v1', 'vfar', 'far', 9000, 'vxlan')`)
	exec(`INSERT INTO tenant_network_members (id, tenant_network_id, vdc_id, vnet_id) VALUES ('far1', 'far', 'v1', 'far1')`)
	zone, err := w.shared(at)
	if err != nil || len(zone.Networks) != 1 || len(zone.VDCs) != 3 {
		t.Fatalf("%+v, %v", zone, err)
	}
	wide := zone.Networks[0]
	parts := map[string]string{}
	for _, v := range []string{"v1", "v2"} {
		var id string
		if err := w.DB.QueryRow(w.ctx, `SELECT vnet_id FROM tenant_network_members WHERE tenant_network_id = $1 AND vdc_id = $2`, wide.ID, v).Scan(&id); err != nil {
			t.Fatal(err)
		}
		parts[v] = id
	}
	rows := w.rows(t)
	*calls = nil
	for name, tt := range map[string]struct {
		holds string
		do    func() error
	}{
		"its own":                   {own.ID, func() error { return w.remove(at, "web") }},
		"a shared one":              {parts["v1"], func() error { return w.remove(at, "wide") }},
		"a shared one, spread anew": {parts["v2"], func() error { _, err := w.spread(zone, wide, []string{"v1", "v3"}); return err }},
		"one of the provider":       {"far1", func() error { _, err := w.removeMember("far", "v1", false); return err }},
	} {
		exec(`DELETE FROM settings`)
		exec(`INSERT INTO settings (key, tenant_id, value) VALUES ('test.holds.' || $1::text, 'default', '"shop"')`, tt.holds)
		err := tt.do()
		var r *api.Refusal
		if !errors.As(mapped(err, changeStatus), &r) || r.Status != http.StatusConflict {
			t.Fatalf("%s: %v", name, err)
		}
		if body, _ := r.Body.(map[string]any); body["error"] != "This network is still in use by shop. Remove that first." {
			t.Errorf("%s: %v", name, r.Body)
		}
		if n := w.rows(t); len(*calls) != 0 || n != rows {
			t.Errorf("%s: %d rows of %d, and sent %q", name, n, rows, *calls)
		}
	}
	exec(`DELETE FROM settings`)
	if carriers, err := w.spread(zone, wide, []string{"v1", "v3"}); err != nil || !slices.Equal(carriers, []string{"v1", "v3"}) {
		t.Errorf("free again: %v, %v", carriers, err)
	}
	for _, name := range []string{"web", "wide"} {
		if err := w.remove(at, name); err != nil {
			t.Errorf("%s is free again: %v", name, err)
		}
	}
}

// Something is stored for a network after the first look, while the guests of the cluster
// are read. The network stays, whichever way it would go.
func TestNetworkInUseMeanwhile(t *testing.T) {
	w, calls, _ := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	add := func(in wishes) {
		t.Helper()
		in.subnet = &subnetWish{cidr: "10.0.0.0/24", gateway: "10.0.0.1"}
		if _, err := w.add(at, in); err != nil {
			t.Fatal(err)
		}
	}
	add(wishes{name: "web", kind: "vxlan"})
	add(wishes{name: "wide", kind: "evpn", vdcs: []string{"v1", "v2"}})
	zone, err := w.shared(at)
	if err != nil || len(zone.Networks) != 1 {
		t.Fatalf("%+v, %v", zone, err)
	}
	rows := w.rows(t)
	for name, tt := range map[string]struct {
		vdc, network string
		do           func() error
	}{
		"its own":                   {"v1", "web", func() error { return w.remove(at, "web") }},
		"a shared one":              {"v1", "wide", func() error { return w.remove(at, "wide") }},
		"a shared one, spread anew": {"v2", "wide", func() error { _, err := w.spread(zone, zone.Networks[0], []string{"v1"}); return err }},
	} {
		*calls = nil
		at := `FROM vdc_vnets WHERE vdc_id = '` + tt.vdc + `' AND display_name = '` + tt.network + `'`
		err := apitest.Behind(t, w.Kit, []string{`SELECT ` + at + ` FOR KEY SHARE`, `INSERT INTO settings (key, tenant_id, value) SELECT 'test.holds.' || id, 'default', '"shop"' ` + at}, tt.do)
		var r *api.Refusal
		if !errors.As(err, &r) || r.Status != http.StatusConflict {
			t.Errorf("%s: %v", name, err)
		}
		if n := w.rows(t); len(*calls) != 0 || n != rows {
			t.Errorf("%s: %d rows of %d, and sent %q", name, n, rows, *calls)
		}
		apitest.Exec(t, w.Kit, `DELETE FROM settings`)
	}
}
