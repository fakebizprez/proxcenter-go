package databases

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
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

// publicAddress gives a virtual datacenter a public address, as backend/publicips stores
// it. One that was given back rests.
func (f *fixture) publicAddress(id, vdc, address, givenBack string) {
	f.Helper()
	apitest.Exec(f.T, f.k, fmt.Sprintf(`INSERT INTO public_ips (id, vdc_id, vdc_name, tenant_id, tenant_name, address, pool_id, pool_name, mac, taken_at, given_back_at, busy)
		SELECT '%s', v.id, v.name, v.tenant_id, v.tenant_id, '%s', 'pool', 'Internet', '', now(), %s, true FROM vdcs v WHERE v.id = '%s'`, id, address, givenBack, vdc))
}

// choose is what a request does with a choice.
func (f *fixture) choose(a allowed) (out []string, err error) {
	err = a.alone(apitest.Call(f.T, f.k, ""), func() error {
		return pgx.BeginFunc(f.Context(), f.k.DB, func(tx pgx.Tx) error {
			p, err := find(f.Context(), tx, "p", "")
			if err != nil {
				return err
			}
			d, err := inVDC("shop").one(f.Context(), tx, "d1", " FOR UPDATE")
			if err != nil {
				return err
			}
			own, err := a.ranges(f.Context(), tx, p, d)
			if err != nil {
				return err
			}
			all, err := a.withShared(p, own)
			if err != nil {
				return err
			}
			out = texts(all)
			_, err = tx.Exec(f.Context(), `UPDATE databases SET allowed_networks = $1, allowed_shared = $2, ranges = $3 WHERE id = 'd1'`, append([]string{}, a.Networks...), a.Shared, texts(own))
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
	stored := allowed{Addresses: []string{"ip1", "ip2", "ip3", "x"}, Networks: []string{"web", "theirs", "none"}, Shared: true}
	own, err := stored.still(t.Context(), f.k.DB, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := stored.withShared(p, own); err != nil || fmt.Sprint(own) != "[10.1.0.0/24 203.0.113.10/32]" || fmt.Sprint(got) != "[10.1.0.0/24 192.0.2.10/32 203.0.113.10/32]" {
		t.Errorf("a stored choice lets in %v, and is %v, %v", got, own, err)
	}
	apitest.Exec(t, f.k, `UPDATE database_platforms SET lets_addresses = false, lets_networks = false, nat_addresses = '{}'`)
	for name, a := range map[string]allowed{"a network that is not routed": {Networks: []string{"web"}}, "a shared address that is switched off": {Shared: true}, "public addresses without a route": {Addresses: []string{"x"}}} {
		if _, err := f.choose(a); said(err) != "409 NOT_OFFERED" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A program that asks a person before a change reads in words who a choice lets in. An id
// says nothing to them. Reading it changes nothing, and needs the right to change.
func TestChoiceInWords(t *testing.T) {
	s := serving(t)
	s.member("vic", "acme", mayView)
	s.network("n1", "shop", "10.1.0.0/24")
	s.network("bare", "shop", "")
	s.network("theirs", "other", "10.2.0.0/24")
	s.publicAddress("a1", "shop", "203.0.113.10", "NULL")
	s.publicAddress("a2", "other", "203.0.113.11", "NULL")
	apitest.Exec(t, s.k, `UPDATE vdc_vnets SET display_name = 'web' WHERE id = 'n1'`)
	id := s.created()
	runs := s.count(`SELECT count(*) FROM k8s_runs`)
	for _, path := range []string{mine, mine + "/" + id} {
		look := func(user, choice string) (int, obj) {
			t.Helper()
			return s.ask(user, "GET", path+"?allowed="+url.QueryEscape(choice), nil)
		}
		for choice, want := range map[string]string{
			`{"addresses":["a1"],"networks":["n1"],"shared":true}`: "[the public address 203.0.113.10 the network web (10.1.0.0/24) every machine behind a shared address of the provider, also those of other tenants]",
			`{"addresses":[],"networks":["n1"],"shared":false}`:    "[the network web (10.1.0.0/24)]",
			`{}`: "[nobody]",
		} {
			if status, out := look("ann", choice); status != http.StatusOK || fmt.Sprint(out["data"].(obj)["letsIn"]) != want {
				t.Errorf("%s %s: %d %v, want %s", path, choice, status, out, want)
			}
		}
		// What the order itself would be refused for.
		for choice, want := range map[string]int{
			`{"networks":["theirs"]}`: http.StatusNotFound, `{"networks":["none"]}`: http.StatusNotFound, `{"networks":["bare"]}`: http.StatusNotFound,
			`{"addresses":["a2"]}`: http.StatusNotFound, `{"addresses":["none"]}`: http.StatusNotFound,
			`{"network":["n1"]}`: http.StatusBadRequest, `[]`: http.StatusBadRequest, ``: http.StatusBadRequest,
		} {
			if status, out := look("ann", choice); status != want || strings.Contains(fmt.Sprint(out), "10.2.0.0") {
				t.Errorf("%s %s: %d %v, want %d", path, choice, status, out, want)
			}
		}
		if status, out := look("vic", `{"networks":["n1"]}`); status != http.StatusForbidden {
			t.Errorf("%s for somebody who only looks: %d %v", path, status, out)
		}
		status, out := s.ask("vic", "GET", path, nil)
		if _, there := out["data"].(obj)["letsIn"]; status != http.StatusOK || there {
			t.Errorf("%s without a choice: %d %v", path, status, out)
		}
	}
	if d := s.row(id); !d.Allowed.empty() || s.count(`SELECT count(*) FROM k8s_runs`) != runs {
		t.Errorf("reading changed %+v", d.Allowed)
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
			apitest.Exec(t, f.k, `DELETE FROM tenant_networks`, `UPDATE databases SET allowed_networks = '{}', ranges = '{}'`)
		}
		t.Log(first)
	})
}

// lets returns who comes through the Service of a database now.
func (s *stage) lets(d *database) string {
	s.Helper()
	return strings.Join(k8s.Strings(s.object(core+"/"+d.Namespace+"/services/"+d.Object+"-lb"), "spec", "loadBalancerSourceRanges"), " ")
}

const (
	notOwn  = "A database lets in networks with private addresses only, such as 10.1.0.0/24"
	wide    = "A database lets in networks of up to 4096 addresses, which is a /20"
	tooMuch = "All networks that the databases here let in may have 16384 addresses together. One that was taken off a list counts until that has reached the database"
)

// A tenant chooses its ranges itself, and no other one gets a range that a database lets
// in. So nobody opens a database to the internet, or takes the ranges of all others.
func TestRangesOfNetworks(t *testing.T) {
	s := serving(t)
	apitest.Exec(t, s.k, `UPDATE database_platforms SET nat_addresses = '{}'`)
	id := s.created()
	d := s.row(id)
	for name, c := range map[string]struct{ cidr, lets, says string }{
		"the widest one":                  {"10.16.0.0/20", "10.16.0.0/20", ""},
		"one that is wider":               {"10.32.0.0/19", "", wide},
		"a very wide one":                 {"10.0.0.0/8", "", wide},
		"all addresses":                   {"0.0.0.0/0", "", notOwn},
		"addresses of the internet":       {"198.51.100.0/24", "", notOwn},
		"half in the internet":            {"192.168.0.0/15", "", wide},
		"as Node took it, with a zero":    {"10.9.0.0/024", "10.9.0.0/24", ""},
		"as Node took it, with something": {"10.9.1.0/24 x", "10.9.1.0/24", ""},
	} {
		s.network("net", "shop", c.cidr)
		status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{"networks": []string{"net"}}})
		if c.says != "" && (status != http.StatusConflict || out["code"] != "RANGE" || out["error"] != c.says) || c.says == "" && status != http.StatusAccepted {
			t.Errorf("%s: %d %v", name, status, out)
		}
		if got := s.done(id); c.says == "" && (got["state"] != "ready" || s.lets(d) != c.lets) {
			t.Errorf("%s: it lets in %s, and is %v", name, s.lets(d), got)
		}
		s.runs.Wait()
		if status == http.StatusAccepted {
			s.changed(id, obj{"allowed": obj{}})
		}
		apitest.Exec(t, s.k, `DELETE FROM vdc_vnets`)
	}
}

// All databases of a virtual datacenter hold a limited number of addresses together.
func TestMostHeld(t *testing.T) {
	s := serving(t)
	for i := range 5 {
		s.network(fmt.Sprintf("n%d", i), "shop", fmt.Sprintf("10.1.%d.0/20", i*16))
	}
	id, other := s.created(), s.created(set("name", "other"))
	choose := func(id string, nets ...string) string {
		t.Helper()
		status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": obj{"networks": nets}})
		s.runs.Wait()
		if status == http.StatusConflict && out["code"] == "RANGE" && out["error"] == tooMuch {
			return "too much"
		}
		return fmt.Sprint(status)
	}
	for _, c := range []struct {
		id, want string
		nets     []string
	}{
		{id, "too much", []string{"n0", "n1", "n2", "n3", "n4"}},
		{id, "202", []string{"n0", "n1", "n2", "n3"}},
		{other, "202", []string{"n0", "n1"}}, // the same ones count once
		{other, "too much", []string{"n4"}},
		{id, "too much", []string{"n0", "n1", "n2", "n4"}}, // n3 may still get through meanwhile
		{id, "202", []string{"n0", "n1", "n2"}},
		{id, "202", []string{"n0", "n1", "n2", "n4"}},
		{other, "too much", []string{"n3"}},
	} {
		if got := choose(c.id, c.nets...); got != c.want {
			t.Errorf("%v: %s", c.nets, got)
		}
	}
	if status, out := s.ask("ann", "POST", mine, order(set("name", "third"), set("allowed", obj{"networks": []string{"n3"}}))); status != http.StatusConflict || out["error"] != tooMuch {
		t.Errorf("an order: %d %v", status, out)
	}
}

// What somebody else has stored stops no work on a database, whatever it looks like.
func TestRangesOfOthersStopNothing(t *testing.T) {
	s := serving(t)
	s.network("web", "shop", "10.1.0.0/24")
	s.network("odd", "other", "10.9.0.0/024")
	s.network("text", "other", "no range at all")
	id := s.created(set("allowed", obj{"networks": []string{"web"}}))
	d := s.row(id)
	s.changed(id, obj{"allowed": obj{}})
	s.changed(id, obj{"allowed": obj{"networks": []string{"web"}}})
	s.changed(id, obj{"storageGb": 30})
	if s.lets(d) != "10.1.0.0/24" {
		t.Errorf("it lets in %s", s.lets(d))
	}
	// One of its own that is no range any more lets nobody in.
	apitest.Exec(t, s.k, `UPDATE vdc_subnets SET cidr = 'x' WHERE vnet_id = 'web'`)
	s.changed(id, obj{"storageGb": 31})
	if s.lets(d) != nobody.String() {
		t.Errorf("without a range it lets in %s", s.lets(d))
	}
	if got := s.deleted(id, "name=shop"); got["state"] != "kept" {
		t.Errorf("%v\n%s", got, s.story())
	}
	// The odd one is a range all the same, and counts.
	s.network("same", "shop", "10.9.0.0/24")
	if status, out := s.ask("ann", "POST", mine, order(set("allowed", obj{"networks": []string{"same"}}))); status != http.StatusConflict || out["code"] != "RANGE" {
		t.Errorf("the range of another tenant: %d %v", status, out)
	}
}

// A filter cannot tell a machine in a network from one with the same public address.
func TestPublicAddressInNetworkOfAnother(t *testing.T) {
	s := serving(t)
	s.member("bob", "rival", mayView, manages)
	const theirs = "/api/v1/vdcs/other/databases"
	s.network("web", "shop", "10.50.0.0/24")
	s.publicAddress("ip2", "other", "10.50.0.11", "NULL") // of a pool that is not in the internet
	s.publicAddress("ip3", "other", "203.0.113.11", "NULL")
	web, ip := obj{"networks": []string{"web"}}, obj{"addresses": []string{"ip2"}}
	id := s.created(set("allowed", web))
	if status, out := s.ask("bob", "POST", theirs, order(set("allowed", ip))); status != http.StatusConflict || out["code"] != "RANGE" {
		t.Errorf("an address in the network of another tenant: %d %v", status, out)
	}
	s.changed(id, obj{"allowed": obj{}})
	// The network goes, and with it what stands against the address.
	apitest.Exec(t, s.k, `DELETE FROM vdc_vnets`)
	if status, out := s.ask("bob", "POST", theirs, order(set("allowed", ip))); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	s.runs.Wait()
	s.network("web", "shop", "10.50.0.0/24")
	if status, out := s.ask("ann", "PATCH", mine+"/"+id, obj{"allowed": web}); status != http.StatusConflict || out["code"] != "RANGE" {
		t.Errorf("a network with the address of another tenant: %d %v", status, out)
	}
	// Nobody makes such a network either, also not when the address is one of the internet.
	vdcnet.Register(s.k)
	if status, out := s.ask("bob", "POST", theirs, order(set("name", "second"), set("allowed", obj{"addresses": []string{"ip3"}}))); status != http.StatusAccepted {
		t.Fatalf("%d %v", status, out)
	}
	s.runs.Wait()
	for i, cidr := range []string{"10.50.0.0/16", "203.0.113.0/24"} {
		if status, out := s.ask("root", "POST", "/api/v1/admin/tenant-networks", obj{"tenantId": "acme", "name": fmt.Sprintf("wide%d", i), "subnet": obj{"cidr": cidr, "gateway": cidr[:len(cidr)-4] + "1"}}); status != http.StatusConflict {
			t.Errorf("making %s: %d %v", cidr, status, out)
		}
	}
}
