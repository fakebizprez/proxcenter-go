package client

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
)

// The provider's side of the domains of tenants, against a stand-in for PowerDNS.
func TestDNSServers(t *testing.T) {
	server, db := servertest.StartDB(t)
	way := servertest.NewShaky(t, server)
	c, ctx := trusted(t, way.Server), t.Context()
	if err := c.Setup(ctx, servertest.SetupToken, "Ada", "ada@example.test", password); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SignIn(ctx, "ada@example.test", password, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters}); err != nil {
		t.Fatal(err)
	}
	acme := theTenant(ctx, t, c, "acme")
	for _, sql := range []string{
		`WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt") VALUES ('lab', 'lab', 'pve', 'https://127.0.0.1:1', '', now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) SELECT 'shop', id, 'lab', 'Shop', 'shop', 'p' FROM tenants WHERE slug = 'acme'`,
	} {
		if _, err := db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}

	pdns := dnstest.New(t)
	pdns.Put("example.org", "")
	s := DNSServer{Name: "Main", Address: pdns.URL, NameServers: []string{"ns1.example.net", "ns2.example.net"}, Kind: "Native", Parents: []string{"customers.example.net"}, Reserved: []string{"shop"}, HoldDays: 30}
	s.Start.Contact, s.Keep.Least, s.Keep.Most = "hostmaster@example.net", 60, 86400
	refusedWith(t, c.SaveDNSServer(ctx, c.Once(nil), DNSServer{Name: "Main", Address: "http://192.0.2.1"}, "x"), http.StatusBadRequest, "The address of the API cannot be used")
	way.Loses("/dns-servers", 1, true)
	if err := c.SaveDNSServer(ctx, c.Once(nil), s, "wrong"); err != nil {
		t.Fatal(err)
	}
	all, err := c.DNSServers(ctx)
	if err != nil || len(all) != 1 || !all[0].HasKey || all[0].HoldDays != 30 || all[0].Start.Refresh == 0 || !slices.Equal(all[0].Parents, s.Parents) || all[0].Paused {
		t.Fatalf("%+v %v", all, err)
	}
	s = all[0]
	if version, checks, err := c.TestDNSServer(ctx, s); err != nil || version != "" || len(checks) != 1 || checks[0].State != "error" {
		t.Errorf("with a wrong key: %q %+v %v", version, checks, err)
	}
	if err := c.SaveDNSServer(ctx, nil, s, pdns.Key); err != nil {
		t.Fatal(err)
	}
	if version, checks, err := c.TestDNSServer(ctx, s); err != nil || version == "" || len(checks) < 2 || checks[0].State != "ok" {
		t.Errorf("a test: %q %+v %v", version, checks, err)
	}
	// Tenants name their addresses in the reverse zones, and whoever says nothing keeps them.
	s.ReverseZones = []string{"113.0.203.in-addr.arpa"}
	if err := c.SaveDNSServer(ctx, nil, s, ""); err != nil {
		t.Fatal(err)
	}
	silent := s
	silent.ReverseZones = nil
	if err := c.SaveDNSServer(ctx, nil, silent, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := c.DNSServer(ctx, s.ID); err != nil || !slices.Equal(got.ReverseZones, s.ReverseZones) {
		t.Errorf("the reverse zones are %q %v", got.ReverseZones, err)
	}
	for zones, says := range map[string]string{"example.org": "A reverse zone is that of a whole network", "0.203.in-addr.arpa": "have the same addresses"} {
		wrong := s
		wrong.ReverseZones = append([]string{zones}, s.ReverseZones...)
		refusedWith(t, c.SaveDNSServer(ctx, nil, wrong, ""), http.StatusBadRequest, says)
	}
	s.ReverseZones = []string{}
	if err := c.SaveDNSServer(ctx, nil, s, ""); err != nil {
		t.Fatal(err)
	}
	if got, err := c.DNSServer(ctx, s.ID); err != nil || len(got.ReverseZones) != 0 {
		t.Errorf("the reverse zones stay: %q %v", got.ReverseZones, err)
	}
	// The key stays, and does not go to another address.
	moved := s
	moved.Address = "http://127.0.0.1:1"
	refusedWith(t, c.SaveDNSServer(ctx, nil, moved, ""), http.StatusBadRequest, "Type the key again")

	if err := c.GrantDNS(ctx, s, DNSGrant{VDC: "shop", Most: 2, Parents: s.Parents}); err != nil {
		t.Fatal(err)
	}
	way.Loses("/zones", 1, true)
	if err := c.VouchForZone(ctx, c.Once(nil), s, "example.org", "shop", "They showed the bill of the registrar."); err != nil {
		t.Fatal(err)
	}
	if err := c.VouchForZone(ctx, c.Once(nil), s, "web.customers.example.net", "shop", "It was theirs before."); err != nil {
		t.Fatal(err)
	}
	refusedWith(t, c.VouchForZone(ctx, c.Once(nil), s, "third-example.org", "shop", "More."), http.StatusConflict, "")
	pdns.Put("example.com", "somebody")
	zones, err := c.DNSZones(ctx, s)
	if err != nil || zones.Problem != "" || len(zones.Zones) != 3 || len(zones.Held) != 0 {
		t.Fatalf("%+v %v", zones, err)
	}
	stray, old := zones.Zones[0], zones.Zones[1]
	if old.Name != "example.org" || old.VDCName != "Shop" || old.TenantName != "Acme" || old.State != "active" || old.Basis != "provider" || !old.OnServer || stray.Name != "example.com" || stray.ID != "" || stray.Account != "somebody" {
		t.Errorf("the zones are %+v", zones.Zones)
	}
	if got, err := c.DNSServer(ctx, s.ID); err != nil || len(got.Grants) != 1 || got.Grants[0].Used != 2 || got.Grants[0].Most != 2 || got.Grants[0].TenantName != "Acme" {
		t.Errorf("%+v %v", got, err)
	}
	refusedWith(t, c.RevokeDNS(ctx, s, "shop"), http.StatusConflict, "example.org")
	refusedWith(t, c.DeleteDNSServer(ctx, s), http.StatusConflict, "example.org")

	// A name below a parent domain is held after its deletion.
	web := zones.Zones[2]
	if err := c.DeleteZoneOf(ctx, DNSZone{ID: web.ID, VDC: web.VDC, Name: "other-example.org"}); err == nil || pdns.Zone("web.customers.example.net") == nil {
		t.Errorf("deleted by another name: %v", err)
	}
	for _, z := range []DNSZone{web, old} {
		if err := c.DeleteZoneOf(ctx, z); err != nil || pdns.Zone(z.Name) != nil {
			t.Errorf("deleting %s: %v", z.Name, err)
		}
	}
	if zones, err = c.DNSZones(ctx, s); err != nil || len(zones.Held) != 1 || zones.Held[0].Name != web.Name || zones.Held[0].TenantName != "Acme" || zones.Held[0].Until.IsZero() {
		t.Errorf("%+v %v", zones, err)
	}
	if err := c.EndHold(ctx, s, web.Name); err != nil {
		t.Error(err)
	}

	// While it rests, nobody changes it. While it does not answer, what is known shows.
	s.Paused = true
	if err := c.SaveDNSServer(ctx, nil, s, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.VouchForZone(ctx, c.Once(nil), s, "late-example.org", "shop", "x"); err == nil || pdns.Zone("late-example.org") != nil {
		t.Errorf("it rests: %v", err)
	}
	pdns.Down(true)
	if zones, err = c.DNSZones(ctx, s); err != nil || zones.Problem == "" || len(zones.Held) != 0 {
		t.Errorf("%+v %v", zones, err)
	}

	bob := memberOf(t, c, acme, "bob@example.test", "role_tenant_admin")
	_, err = bob.DNSServers(ctx)
	refusedWith(t, err, http.StatusForbidden, "")
	refusedWith(t, bob.DeleteDNSServer(ctx, s), http.StatusForbidden, "")
	if err := bob.VouchForZone(ctx, bob.Once(nil), s, "mine-example.org", "shop", "x"); !Forbidden(err) || errors.As(err, new(*Unsure)) {
		t.Errorf("a tenant vouches for itself: %v", err)
	}
	if err := errors.Join(c.RevokeDNS(ctx, s, "shop"), c.DeleteDNSServer(ctx, s)); err != nil {
		t.Error(err)
	}
	if text := strings.Join(pdns.Calls(), " "); strings.Contains(text, "example.com DELETE") || pdns.Zone("example.com") == nil {
		t.Errorf("a zone of somebody else: %q", text)
	}
}
