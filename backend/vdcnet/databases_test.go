package vdcnet

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// While a database lets in a network, no other tenant gets one that overlaps it, in
// none of the three ways to get one. Its own tenant may have it twice.
func TestSameSubnetOfAnotherTenant(t *testing.T) {
	w, calls, _ := stage(t)
	for _, sql := range []string{
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('rival', 'rival', 'Rival', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, evpn_zone_id) VALUES ('r1', 'rival', 'c1', 'R', 'r', 'r', 'zr', 'ez')`,
		`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('web', 'v1', 'vweb', 'web', 5, 'vxlan')`,
		`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('sweb', 'web', '10.1.0.0/24', '10.1.0.1')`,
		`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, allowed_networks, ranges, created_at)
			VALUES ('d', 'v1', 'acme', 'p', 'k', 'pxc-db-x', 'shop', 'db-x', 'x', 'small', 1, 1024, 10, 'x', 1, '{web}', '{10.1.0.0/24}', now())`,
	} {
		w.exec(t, sql)
	}
	ways := map[string]func(tenant, cidr, name string) error{
		"its own": func(tenant, cidr, name string) error {
			_, err := w.add(place{vdc: map[string]string{"acme": "v2", "rival": "r1"}[tenant], tenant: tenant}, wishes{name: name, kind: "vxlan", subnet: &subnetWish{cidr: cidr, gateway: first(cidr)}})
			return err
		},
		"a shared one": func(tenant, cidr, name string) error {
			vdc := map[string]string{"acme": "v2", "rival": "r1"}[tenant]
			_, err := w.add(place{vdc: vdc, tenant: tenant}, wishes{name: name, kind: "evpn", vdcs: []string{vdc}, subnet: &subnetWish{cidr: cidr, gateway: first(cidr)}})
			return err
		},
		"one of the provider": func(tenant, cidr, name string) error {
			return createNetwork(w.call(t, `{"tenantId": "`+tenant+`", "name": "`+name+`", "subnet": {"cidr": "`+cidr+`", "gateway": "`+first(cidr)+`"}}`, ""))
		},
	}
	refused := func(err error) bool {
		var r *api.Refusal
		return errors.As(err, &r) && r.Status == http.StatusConflict && r.Error() == "This range cannot be used here"
	}
	rows, n := w.rows(t), 0
	*calls = nil
	for name, add := range ways {
		for what, cidr := range map[string]string{"the same": "10.1.0.0/24", "a larger one": "10.1.0.0/16", "a part of it": "10.1.0.128/25"} {
			if err := add("rival", cidr, "x"); !refused(err) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
	}
	if len(*calls) != 0 || w.rows(t) != rows {
		t.Errorf("a refusal changed something: %q", *calls)
	}
	for name, add := range ways {
		for what, c := range map[string][2]string{"a range beside it": {"rival", "10.1.1.0/24"}, "the same tenant": {"acme", "10.1.0.0/24"}} {
			n++
			if err := add(c[0], c[1], "n"+string(rune('a'+n))); err != nil {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
	}

	// A database that let it in once, and is gone, holds nothing.
	w.exec(t, `UPDATE databases SET kept_until = now()`)
	for name, add := range ways {
		n++
		if err := add("rival", "10.1.0.0/24", "n"+string(rune('a'+n))); err != nil {
			t.Errorf("%s, after the database: %v", name, err)
		}
	}
	// Its range stays held when its row is gone, such as after an import: the filters in the
	// cluster do not know of that.
	w.exec(t, `UPDATE databases SET kept_until = NULL`)
	w.exec(t, `DELETE FROM vdc_vnets WHERE id = 'web'`)
	for name, add := range ways {
		if err := add("rival", "10.1.0.0/24", "x"); !refused(err) {
			t.Errorf("%s, without the row of the network: %v", name, err)
		}
	}
	w.exec(t, `INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type) VALUES ('web', 'v1', 'vweb', 'web', 5, 'vxlan')`)
	w.exec(t, `INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway) VALUES ('sweb', 'web', '10.1.0.0/24', '10.1.0.1')`)
	// A public address counts as a range does.
	w.exec(t, `UPDATE databases SET ranges = '{203.0.113.11/32}'`)
	for name, add := range ways {
		if err := add("rival", "203.0.113.0/24", "x"); !refused(err) {
			t.Errorf("%s, with a public address of another tenant: %v", name, err)
		}
	}
	// One that is off the list may still get through, until the filters are new.
	w.exec(t, `UPDATE databases SET kept_until = NULL, allowed_networks = '{}', leaving_networks = '{web}', ranges = '{10.1.0.0/24}'`)
	for name, add := range ways {
		if err := add("rival", "10.1.0.0/24", "x"); !refused(err) {
			t.Errorf("%s, while the network leaves the list: %v", name, err)
		}
	}
	w.exec(t, `UPDATE databases SET leaving_networks = '{}', ranges = '{}'`)
	w.exec(t, `DELETE FROM tenant_networks`)
	w.exec(t, `DELETE FROM vdc_vnets WHERE id <> 'web'`)

	// A choice that is being stored is waited for.
	for name, add := range ways {
		held, let := make(chan bool), make(chan bool)
		var work sync.WaitGroup
		work.Go(func() {
			if err := Alone(w.ctx, w.Kit, func() error {
				close(held)
				<-let
				_, err := w.DB.Exec(w.ctx, `UPDATE databases SET allowed_networks = '{web}', ranges = '{10.1.0.0/24}'`)
				return err
			}); err != nil {
				t.Error(err)
			}
		})
		<-held
		done := make(chan error, 1)
		go func() { done <- add("rival", "10.1.0.0/24", "late") }()
		close(let)
		if err := <-done; !refused(err) {
			t.Errorf("%s, while the choice is stored: %v", name, err)
		}
		work.Wait()
		w.exec(t, `UPDATE databases SET allowed_networks = '{}', ranges = '{}'`)
	}

	// What Node took for a range is one, and is stored so that others can read it.
	for name, add := range ways {
		n++
		as := "n" + string(rune('a'+n))
		if err := add("rival", "10.9.0.0/024", as); err != nil {
			t.Errorf("%s, with a zero in front: %v", name, err)
		}
		var odd int
		if err := w.DB.QueryRow(w.ctx, `SELECT count(*) FROM vdc_subnets WHERE cidr LIKE '10.9.%' AND cidr <> '10.9.0.0/24'`).Scan(&odd); err != nil || odd != 0 {
			t.Errorf("%s: %d ranges that others cannot read, %v", name, odd, err)
		}
	}
}

// first is the first address of a range that ends with a dot and a number.
func first(cidr string) string {
	address, _, _ := strings.Cut(cidr, "/")
	if strings.HasSuffix(address, ".128") {
		return strings.TrimSuffix(address, "128") + "129"
	}
	return strings.TrimSuffix(address, "0") + "1"
}

// A network that a database lets in stays, and the answer names the database.
func TestAddressInUse(t *testing.T) {
	w, calls, _ := stage(t)
	at := place{vdc: "v1", tenant: "acme"}
	n, err := w.add(at, wishes{name: "web", kind: "vxlan", subnet: &subnetWish{cidr: "10.1.0.0/24", gateway: "10.1.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	w.exec(t, `INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, allowed_networks, created_at)
		VALUES ('d', 'v1', 'acme', 'p', 'k', 'pxc-db-x', 'shop', 'db-x', 'x', 'small', 1, 1024, 10, 'x', 1, '{`+n.ID+`}', now())`)
	*calls = nil
	for what, sql := range map[string]string{"on the list": `UPDATE databases SET allowed_networks = '{` + n.ID + `}', leaving_networks = '{}'`, "leaving it": `UPDATE databases SET allowed_networks = '{}', leaving_networks = '{` + n.ID + `}'`} {
		w.exec(t, sql)
		var r *api.Refusal
		err := w.remove(at, "web")
		if !errors.As(err, &r) || r.Status != http.StatusConflict || !strings.Contains(fmt.Sprint(r.Body), "in use by shop") {
			t.Errorf("%s: %v", what, err)
		}
	}
	if len(*calls) != 0 {
		t.Errorf("Proxmox was asked: %q", *calls)
	}
	// One is stored as an order stores it, while the deletion reads the guests of the
	// cluster. It asked before, and nothing needed the network then.
	w.exec(t, `UPDATE databases SET allowed_networks = '{}', leaving_networks = '{}'`)
	*calls = nil
	err = apitest.Behind(t, w.Kit, []string{`SELECT FROM vdc_vnets WHERE id = '` + n.ID + `' FOR KEY SHARE`, `UPDATE databases SET allowed_networks = '{` + n.ID + `}', ranges = '{10.1.0.0/24}'`}, func() error { return w.remove(at, "web") })
	var r *api.Refusal
	if !errors.As(err, &r) || r.Status != http.StatusConflict || len(*calls) != 0 {
		t.Errorf("let in meanwhile: %v, and sent %q", err, *calls)
	}
	w.exec(t, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('rival', 'rival', 'Rival', 'iaas', now(), now())`)
	w.exec(t, `INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name, evpn_zone_id) VALUES ('r1', 'rival', 'c1', 'R', 'r', 'r', 'zr', 'ez')`)
	if _, err := w.add(place{vdc: "r1", tenant: "rival"}, wishes{name: "web", kind: "vxlan", subnet: &subnetWish{cidr: "10.1.0.0/24", gateway: "10.1.0.1"}}); !errors.As(err, &r) || r.Status != http.StatusConflict {
		t.Errorf("another tenant gets the range: %v", err)
	}

	w.exec(t, `UPDATE databases SET allowed_networks = '{}', ranges = '{}'`)
	if err := w.remove(at, "web"); err != nil {
		t.Errorf("off the list: %v", err)
	}
}

// No tenant gets a network with the addresses of a pool of public ones. A database would
// take its machines for those of whoever has them, or could not let these in.
func TestNetworkInPublicPool(t *testing.T) {
	w, _, _ := stage(t)
	w.exec(t, `INSERT INTO public_ip_pools (id, name, connection_id, network, bridge, tag, cidr, gateway, first, last, rest_hours, created_at, updated_at)
		VALUES ('p', 'Internet', 'c1', 'vmbr9', 'vmbr9', 0, '203.0.113.0/24', '203.0.113.1', '203.0.113.10', '203.0.113.20', 24, now(), now())`)
	at, n := place{vdc: "v1", tenant: "acme"}, 0
	for cidr, ok := range map[string]bool{"203.0.113.0/24": false, "203.0.0.0/16": false, "203.0.113.128/25": false, "203.0.114.0/24": true} {
		for way, add := range map[string]func(string) error{
			"its own": func(name string) error {
				_, err := w.add(at, wishes{name: name, kind: "vxlan", subnet: &subnetWish{cidr: cidr, gateway: first(cidr)}})
				return err
			},
			"a shared one": func(name string) error {
				_, err := w.add(at, wishes{name: name, kind: "evpn", vdcs: []string{"v1"}, subnet: &subnetWish{cidr: cidr, gateway: first(cidr)}})
				return err
			},
			"one of the provider": func(name string) error {
				return createNetwork(w.call(t, `{"tenantId": "acme", "name": "`+name+`", "subnet": {"cidr": "`+cidr+`", "gateway": "`+first(cidr)+`"}}`, ""))
			},
		} {
			n++
			var r *api.Refusal
			err := add(fmt.Sprint("n", n))
			if refused := errors.As(err, &r) && r.Status == http.StatusConflict && r.Error() == "This range cannot be used here"; refused == ok || ok && err != nil {
				t.Errorf("%s with %s: %v", way, cidr, err)
			}
		}
	}
}
