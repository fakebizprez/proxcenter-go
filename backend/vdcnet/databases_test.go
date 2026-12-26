package vdcnet

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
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
		`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, allowed_networks, created_at)
			VALUES ('d', 'v1', 'acme', 'p', 'k', 'pxc-db-x', 'shop', 'db-x', 'x', 'small', 1, 1024, 10, 'x', 1, '{web}', now())`,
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
	w.exec(t, `UPDATE databases SET kept_until = NULL, allowed_networks = '{}'`)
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
				_, err := w.DB.Exec(w.ctx, `UPDATE databases SET allowed_networks = '{web}'`)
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
		w.exec(t, `UPDATE databases SET allowed_networks = '{}'`)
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
