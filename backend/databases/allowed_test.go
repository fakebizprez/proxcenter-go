package databases

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// network stores a network of a virtual datacenter. An empty range is none.
func (f *fixture) network(id, vdc, cidr string) {
	f.Helper()
	apitest.Exec(f.T, f.k, fmt.Sprintf(`INSERT INTO vdc_vnets (id, vdc_id, pve_name, display_name, vxlan_tag, type, created_at) SELECT '%s', '%s', 'v%s', '%s', 100 + count(*), 'vxlan', now() FROM vdc_vnets`, id, vdc, id, id))
	if cidr != "" {
		apitest.Exec(f.T, f.k, fmt.Sprintf(`INSERT INTO vdc_subnets (id, vnet_id, cidr, gateway, created_at) VALUES ('s%s', '%s', '%s', '10.1.0.1', now())`, id, id, cidr))
	}
}

// publicAddress gives a virtual datacenter a public address, as docs/public-addresses.md
// stores it.
func (f *fixture) publicAddress(id, vdc, address, givenBack string) {
	f.Helper()
	apitest.Exec(f.T, f.k, `CREATE TABLE IF NOT EXISTS public_ips (id TEXT PRIMARY KEY, vdc_id TEXT NOT NULL, address TEXT NOT NULL, given_back_at TIMESTAMP(3))`,
		fmt.Sprintf(`INSERT INTO public_ips (id, vdc_id, address, given_back_at) VALUES ('%s', '%s', '%s', %s)`, id, vdc, address, givenBack))
}

// choose is what a request does with a choice.
func (f *fixture) choose(a allowed) (out []string, err error) {
	err = vdcnet.Alone(f.Context(), f.k, func() error {
		return pgx.BeginFunc(f.Context(), f.k.DB, func(tx pgx.Tx) error {
			p, err := find(f.Context(), tx, "p", "")
			if err != nil {
				return err
			}
			ranges, err := a.ranges(f.Context(), tx, p, "shop", "acme")
			if err != nil {
				return err
			}
			for _, r := range ranges {
				out = append(out, r.String())
			}
			_, err = tx.Exec(f.Context(), `UPDATE databases SET allowed_networks = $1, allowed_shared = $2 WHERE id = 'd1'`, append([]string{}, a.Networks...), a.Shared)
			return err
		})
	})
	return out, err
}

// said is the code of a refusal with its status, or "" for none.
func said(err error) string {
	var r *api.Refusal
	switch {
	case err == nil:
		return ""
	case !errors.As(err, &r):
		return err.Error()
	}
	if body, ok := r.Body.(obj); ok {
		return fmt.Sprintf("%d %v", r.Status, body["code"])
	}
	return fmt.Sprintf("%d %v", r.Status, r.Body)
}

func TestAllowed(t *testing.T) {
	f := setUp(t)
	f.written()
	apitest.Exec(t, f.k, aDatabase("d1", "p", "shop", "acme", "one", 1))
	f.network("web", "shop", "10.1.0.0/24")
	f.network("back", "shop", "10.2.0.7/24") // written by hand, not masked
	f.network("bare", "shop", "")
	f.network("theirs", "other", "10.3.0.0/24")
	f.publicAddress("ip1", "shop", "203.0.113.10", "NULL")
	f.publicAddress("ip2", "other", "203.0.113.11", "NULL")
	f.publicAddress("ip3", "shop", "203.0.113.12", "now()")
	for name, c := range map[string]struct {
		a     allowed
		want  []string
		wrong string
	}{
		"nobody":                           {},
		"a network":                        {a: allowed{Networks: []string{"web"}}, want: []string{"10.1.0.0/24"}},
		"two networks, one of them twice":  {a: allowed{Networks: []string{"back", "web", "web"}}, want: []string{"10.1.0.0/24", "10.2.0.0/24"}},
		"machines behind a shared address": {a: allowed{Shared: true}, want: []string{"192.0.2.10/32"}},
		"both":                             {a: allowed{Networks: []string{"web"}, Shared: true}, want: []string{"10.1.0.0/24", "192.0.2.10/32"}},
		"a network of another vDC":         {a: allowed{Networks: []string{"web", "theirs"}}, wrong: "404 NOT_FOUND"},
		"a network that is not there":      {a: allowed{Networks: []string{"none"}}, wrong: "404 NOT_FOUND"},
		"no network":                       {a: allowed{Networks: []string{""}}, wrong: "404 NOT_FOUND"},
		"a network without a range":        {a: allowed{Networks: []string{"bare"}}, wrong: "404 NOT_FOUND"},
		"a public address":                 {a: allowed{Addresses: []string{"ip1"}, Networks: []string{"web"}}, want: []string{"10.1.0.0/24", "203.0.113.10/32"}},
		"a public address that nobody has": {a: allowed{Addresses: []string{"x"}}, wrong: "404 NOT_FOUND"},
		"one of another vDC":               {a: allowed{Addresses: []string{"ip1", "ip2"}}, wrong: "404 NOT_FOUND"},
		"one that was given back":          {a: allowed{Addresses: []string{"ip3"}}, wrong: "404 NOT_FOUND"},
	} {
		got, err := f.choose(c.a)
		if said(err) != c.wrong || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, %v", name, got, err)
		}
	}
	// Work on a database takes the choice that is stored, without what is gone.
	p, err := find(t.Context(), f.k.DB, "p", "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (allowed{Addresses: []string{"ip1", "ip2", "ip3", "x"}, Networks: []string{"web", "theirs", "none"}, Shared: true}).still(t.Context(), f.k.DB, p, "shop"); err != nil || fmt.Sprint(got) != "[10.1.0.0/24 192.0.2.10/32 203.0.113.10/32]" {
		t.Errorf("a stored choice lets in %v, %v", got, err)
	}
	apitest.Exec(t, f.k, `UPDATE database_platforms SET lets_addresses = false, lets_networks = false, nat_addresses = '{}'`)
	for name, a := range map[string]allowed{"a network that is not routed": {Networks: []string{"web"}}, "a shared address that is switched off": {Shared: true}, "public addresses without a route": {Addresses: []string{"x"}}} {
		if _, err := f.choose(a); said(err) != "409 NOT_OFFERED" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSameSubnetOfAnotherTenant(t *testing.T) {
	t.Run("it is there before", func(t *testing.T) {
		f := setUp(t)
		f.written()
		f.pve.Register(t, f.k, "lab2")
		apitest.Exec(t, f.k, aDatabase("d1", "p", "shop", "acme", "one", 1),
			`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled, created_at, updated_at) VALUES ('shop2', 'acme', 'lab2', 'Shop 2', 'shop2', 'pool-shop2', true, now(), now())`)
		f.network("web", "shop", "10.1.0.0/24")
		web := allowed{Networks: []string{"web"}}
		// The same tenant may have the range twice.
		f.network("again", "shop2", "10.1.0.0/24")
		if _, err := f.choose(web); err != nil {
			t.Fatal(err)
		}
		for name, cidr := range map[string]string{"the same": "10.1.0.0/24", "a larger one": "10.0.0.0/8", "a part of it": "10.1.0.128/25"} {
			f.network("theirs", "other", cidr)
			_, err := f.choose(web)
			if said(err) != "409 RANGE" || strings.Contains(fmt.Sprint(err.(*api.Refusal).Body), "ther") {
				t.Errorf("%s: %v", name, err)
			}
			// Also while their virtual datacenter is switched off, because its guests still run.
			apitest.Exec(t, f.k, `UPDATE vdcs SET enabled = false WHERE id = 'other'`)
			if _, err := f.choose(web); said(err) != "409 RANGE" {
				t.Errorf("%s, switched off: %v", name, err)
			}
			apitest.Exec(t, f.k, `UPDATE vdcs SET enabled = true`, `DELETE FROM vdc_vnets WHERE id = 'theirs'`)
		}
		f.network("theirs", "other", "10.1.1.0/24") // the neighbor
		if _, err := f.choose(web); err != nil {
			t.Errorf("a range beside it: %v", err)
		}
		// One that the provider stretches over clusters, before any vDC carries it.
		apitest.Exec(t, f.k, `INSERT INTO tenant_networks (id, tenant_id, name, pve_name, vni) VALUES ('wide', 'rival', 'wide', 'wide', 7)`, `INSERT INTO vdc_subnets (id, tenant_network_id, cidr, gateway) VALUES ('swide', 'wide', '10.1.0.0/16', '10.1.0.1')`)
		if _, err := f.choose(web); said(err) != "409 RANGE" {
			t.Errorf("a stretched network of another tenant: %v", err)
		}
		apitest.Exec(t, f.k, `UPDATE tenant_networks SET tenant_id = 'acme'`)
		if _, err := f.choose(web); err != nil {
			t.Errorf("a stretched network of the same tenant: %v", err)
		}
	})
	t.Run("a shared address", func(t *testing.T) {
		f := setUp(t)
		f.written()
		apitest.Exec(t, f.k, aDatabase("d1", "p", "shop", "acme", "one", 1))
		f.network("nat", "shop", "192.0.2.0/24")
		if _, err := f.choose(allowed{Networks: []string{"nat"}}); said(err) != "409 RANGE" {
			t.Errorf("a network with the shared address: %v", err)
		}
		// The other way round: the provider adds one that is in a network that is let in.
		f.network("web", "shop", "10.1.0.0/24")
		if _, err := f.choose(allowed{Networks: []string{"web"}}); err != nil {
			t.Fatal(err)
		}
		shared := func(ip string) string {
			status, out := f.ask("root", "PUT", base+"/p", wish(set("allow", obj{"addresses": true, "networks": true, "shared": []string{ip}})))
			f.runs.Wait()
			if status == http.StatusAccepted {
				return ""
			}
			return fmt.Sprintf("%d %v", status, out["code"])
		}
		if got := shared("10.1.0.9"); got != "409 SHARED_IN_NETWORK" {
			t.Errorf("a shared address in the network: %s", got)
		}
		if got := shared("192.0.2.11"); got != "" {
			t.Errorf("another shared address: %s", got)
		}
	})
	// Whoever comes second is refused, whatever the order. The network is one that the
	// provider makes, because that needs nothing of Proxmox.
	t.Run("both at once", func(t *testing.T) {
		f := setUp(t)
		vdcnet.Register(f.k)
		f.written()
		apitest.Exec(t, f.k, aDatabase("d1", "p", "shop", "acme", "one", 1))
		f.network("web", "shop", "10.1.0.0/24")
		first := map[string]int{}
		for i := range 12 {
			done := make(chan int, 1)
			go func() {
				status, _ := f.ask("root", "POST", "/api/v1/admin/tenant-networks", obj{"tenantId": "rival", "name": fmt.Sprintf("wide%d", i), "subnet": obj{"cidr": "10.1.0.0/16", "gateway": "10.1.0.1"}})
				done <- status
			}()
			time.Sleep(time.Duration(i) * 2 * time.Millisecond) // so that each is the first one sometimes
			_, err := f.choose(allowed{Networks: []string{"web"}})
			status := <-done
			switch {
			case err == nil && status == http.StatusConflict:
				first["the choice"]++
			case said(err) == "409 RANGE" && status == http.StatusCreated:
				first["the network"]++
			default:
				t.Fatalf("both or none: %v and %d", err, status)
			}
			apitest.Exec(t, f.k, `DELETE FROM tenant_networks`, `UPDATE databases SET allowed_networks = '{}'`)
		}
		t.Log(first)
	})
}
