package publicips

import (
	"context"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns/dnstest"
)

// dnsZone gives v1 the zone shop.cust.net on a DNS server that nothing answers for but the
// API. It returns the path of the records.
func (s *stage) dnsZone() (*dnstest.Server, string) {
	s.Helper()
	dns := dnstest.New(s.T)
	tenantdns.Register(s.Kit)
	server := s.want(201, "root", "POST", "/admin/dns-servers", object{"name": "Main", "apiUrl": dns.URL, "apiKey": dns.Key, "nameServers": []string{"ns1.provider.com"},
		"soa": object{"contact": "hostmaster@provider.com"}, "parents": []string{"cust.net"}}).text("id")
	s.want(200, "root", "PUT", "/admin/dns-servers/"+server+"/grants/v1", object{"most": 1, "parents": []string{"cust.net"}})
	zone := s.want(201, "ann", "POST", "/vdcs/v1/dns/zones", object{"name": "shop.cust.net"}).text("id")
	return dns, "/vdcs/v1/dns/zones/" + zone + "/records/A/"
}

// A record can follow an address of its virtual datacenter. When that goes back, in either
// way, the record is due to go in the same transaction.
func TestRecordsFollow(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	dns, records := s.dnsZone()
	follows := func(name, id string) reply {
		t.Helper()
		seen := s.want(200, "ann", "GET", records+name, nil).text("seen")
		return s.ask("ann", "PUT", records+name, object{"follow": object{"kind": "public-ip", "id": id}, "seen": seen})
	}
	state := func(name string) string {
		t.Helper()
		f, _ := s.want(200, "ann", "GET", records+name, nil).body["follows"].(object)
		if f == nil {
			return ""
		}
		return f["state"].(string) + " " + f["address"].(string)
	}
	id := s.take(pool, "203.0.113.10")
	if r := follows("www", id); r.Code != 200 || state("www") != "ok 203.0.113.10" || dns.Contents("shop.cust.net", "www.shop.cust.net", "A")[0] != "203.0.113.10" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	theirs := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": pool, "address": "203.0.113.12"}).text("id")
	if r := follows("theirs", theirs); r.Code != 400 {
		t.Errorf("the address of somebody else: %d %s", r.Code, r.Body)
	}
	s.want(200, "ann", "DELETE", mine+"/"+id, nil)
	if got := state("www"); got != "due " {
		t.Errorf("after it was given back: %q", got)
	}
	if r := follows("late", id); r.Code != 400 {
		t.Errorf("one that rests: %d %s", r.Code, r.Body)
	}

	// One that an owner has, and that goes back with it.
	a, err := s.has(Wish{VDC: "v1", Pool: pool, IP: "203.0.113.14"}, front)
	if err != nil {
		t.Fatal(err)
	}
	if r := follows("lb", a.ID); r.Code != 200 {
		t.Errorf("%d %s", r.Code, r.Body)
	}
	if err := s.release(a.ID, front); err != nil {
		t.Fatal(err)
	}
	if got := state("lb"); got != "due " {
		t.Errorf("after its owner gave it back: %q", got)
	}
}

// The job hears at once that an address went back, and does not wait for its next minute.
func TestRecordGoesAtOnce(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	dns, records := s.dnsZone()
	id := s.take(pool, "203.0.113.10")
	s.want(200, "ann", "PUT", records+"www", object{"follow": object{"kind": "public-ip", "id": id}, "seen": s.want(200, "ann", "GET", records+"www", nil).text("seen")})
	ctx, stop := context.WithCancel(t.Context())
	over := make(chan struct{})
	go func() { defer close(over); s.Kit.Run(ctx) }()
	defer func() { stop(); <-over }()
	s.want(200, "ann", "DELETE", mine+"/"+id, nil)
	for range 100 {
		if dns.Contents("shop.cust.net", "www.shop.cust.net", "A") == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("the record is still there after five seconds")
}
