package publicips

import (
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/gateway"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const shop = "/vdcs/v1/public-ips"

// other is a second server on the same database.
func (s *stage) other() *stage {
	s.Helper()
	log := slog.New(slog.DiscardHandler)
	keys, err := keyring.New(s.DB, log, s.Getenv)
	if err != nil {
		s.Fatal(err)
	}
	sessions, err := session.New(s.DB, log, session.Config{Secret: "unit-secret"})
	if err != nil {
		s.Fatal(err)
	}
	k, err := api.New(api.Config{DB: s.DB, Log: log, Keys: keys, Sessions: sessions, Front: gateway.New(http.NotFoundHandler()), Getenv: s.Getenv})
	if err != nil {
		s.Fatal(err)
	}
	if err := k.Keys.Refresh(s.Context()); err != nil {
		s.Fatal(err)
	}
	Register(k)
	return &stage{s.T, k, s.lab}
}

// limit says how many addresses of a pool a vDC may have.
func (s *stage) limit(pool, vdc string, most int) {
	s.Helper()
	s.want(200, "root", "PUT", adminPools+"/"+pool+"/grants/"+vdc, object{"most": most})
}

// later moves what was given back, and the last look, into the past.
func (s *stage) later(d time.Duration) {
	s.Helper()
	by := ` - interval '` + d.String() + `'`
	s.exec(`UPDATE public_ips SET taken_at = taken_at`+by+`, given_back_at = given_back_at`+by+`, rest_until = rest_until`+by, `UPDATE public_ip_pools SET looked_at = looked_at`+by)
}

func TestTakeOne(t *testing.T) {
	t.Run("the lowest one", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(object{"cidr": "203.0.113.0/28", "gateway": "203.0.113.2", "first": "203.0.113.0", "last": "203.0.113.15", "reserved": []string{"203.0.113.3"}})
		s.limit(id, "v1", 20)
		var got []string
		for range 12 {
			r := s.want(201, "ann", "POST", shop, object{"pool": id, "note": "Web é"})
			if r.text("state") != "held" || r.text("note") != "Web é" || r.text("pool") != id || r.text("poolName") != "Main" || r.text("takenAt") == "" || r.body["restsUntil"] != nil {
				t.Errorf("the address is %s", r.Body)
			}
			got = append(got, strings.TrimPrefix(r.text("address"), "203.0.113."))
		}
		if fmt.Sprint(got) != "[1 4 5 6 7 8 9 10 11 12 13 14]" { // not the ends, the gateway and the reserved one
			t.Errorf("it gave out %v", got)
		}
		if r := s.want(409, "ann", "POST", shop, object{"pool": id}); r.text("code") != "PUBLIC_IP_NONE_LEFT" {
			t.Errorf("an empty pool: %s", r.Body)
		}
		list := s.want(200, "ann", "GET", shop, nil)
		if pools := fmt.Sprint(list.body["pools"]); pools != "[map[free:false id:"+id+" most:20 name:Main used:12]]" {
			t.Errorf("the pools are %s", pools)
		}
		if n := len(list.body["addresses"].([]any)); n != 12 {
			t.Errorf("the list has %d addresses", n)
		}
		if n := one[int](s, `SELECT count(DISTINCT mac) FROM public_ips WHERE mac LIKE 'BC:24:11:%'`); n != 12 {
			t.Errorf("there are %d MACs", n)
		}
	})

	t.Run("a wish", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(object{"reserved": []string{"203.0.113.12"}})
		s.want(201, "ann", "POST", shop, object{"pool": id, "address": "203.0.113.15"})
		var refusals []string
		for _, ip := range []string{"203.0.113.15", "203.0.113.12", "203.0.113.1", "203.0.113.21", "198.51.100.1", "2001:db8::1"} {
			r := s.want(409, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id, "address": ip})
			refusals = append(refusals, r.Body.String())
		}
		if len(slices.Compact(refusals)) != 1 { // it says nothing about others
			t.Errorf("the refusals differ: %v", refusals)
		}
		for name, body := range map[string]any{"no pool": object{}, "no address": object{"pool": id, "address": "web"}, "a long note": object{"pool": id, "note": strings.Repeat("é", 201)}, "two lines": object{"pool": id, "note": "a\nb"}, "an unknown field": object{"pool": id, "mac": "x"}, "no JSON": "{"} {
			if r := s.ask("ann", "POST", shop, body); r.Code != 400 {
				t.Errorf("%s: %d %s", name, r.Code, r.Body)
			}
		}
		if r := s.ask("ann", "POST", shop, object{"pool": id, "address": "web"}); r.text("field") != "address" || !r.says("such as 203.0.113.10") {
			t.Errorf("an address that is none: %s", r.Body)
		}
		s.want(404, "ann", "POST", shop, object{"pool": "none"})
		far := s.want(201, "root", "POST", adminPools, with(object{"name": "Not theirs", "first": "203.0.113.40", "last": "203.0.113.41"})).text("id")
		a, b := s.ask("ann", "POST", shop, object{"pool": far}), s.ask("ann", "POST", shop, object{"pool": "none"})
		if a.Code != 404 || a.Body.String() != b.Body.String() {
			t.Errorf("a pool without a grant: %d %s", a.Code, a.Body)
		}
	})

	t.Run("50 at once for the last one", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(object{"first": "203.0.113.10", "last": "203.0.113.10"})
		s.limit(id, "v1", 60)
		s.limit(id, "v2", 60)
		servers := []*stage{s, s.other()}
		codes := make([]int, 50)
		var work sync.WaitGroup
		for i := range codes {
			work.Go(func() {
				user, vdc := "ann", "v1"
				if i%4 < 2 {
					user, vdc = "bob", "v2"
				}
				codes[i] = servers[i%2].ask(user, "POST", "/vdcs/"+vdc+"/public-ips", object{"pool": id}).Code
			})
		}
		work.Wait()
		slices.Sort(codes)
		if codes[0] != 201 || codes[1] != 409 || codes[49] != 409 {
			t.Errorf("the answers are %v", codes)
		}
		if n := one[int](s, `SELECT count(*) FROM public_ips`); n != 1 {
			t.Errorf("there are %d rows", n)
		}
	})

	t.Run("a limit, at once", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(nil)
		s.limit(id, "v1", 3)
		servers := []*stage{s, s.other()}
		var work sync.WaitGroup
		for i := range 20 { // each wants another one, so only the count can refuse
			work.Go(func() {
				servers[i%2].ask("ann", "POST", shop, object{"pool": id, "address": fmt.Sprintf("203.0.113.%d", 10+i%11)})
			})
		}
		work.Wait()
		if n := one[int](s, `SELECT count(*) FROM public_ips WHERE vdc_id = 'v1'`); n != 3 {
			t.Errorf("a limit of 3 gave %d", n)
		}
		if r := s.want(409, "ann", "POST", shop, object{"pool": id}); r.text("code") != "PUBLIC_IP_LIMIT" || r.body["until"] != nil {
			t.Errorf("a full limit: %s", r.Body)
		}
		s.limit(id, "v1", 2) // takes nothing away
		if n := len(s.want(200, "ann", "GET", shop, nil).body["addresses"].([]any)); n != 3 {
			t.Errorf("a lower limit left %d", n)
		}
		s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id}) // has one of its own

		// Who has no wish gets one, also when many ask at the same time.
		s.exec(`DELETE FROM public_ips`)
		s.limit(id, "v1", 11)
		codes := make([]int, 11)
		for i := range codes {
			work.Go(func() { codes[i] = servers[i%2].ask("ann", "POST", shop, object{"pool": id}).Code })
		}
		work.Wait()
		if slices.Max(codes) != 201 {
			t.Errorf("11 at once for 11 addresses: %v", codes)
		}
	})

	t.Run("a rest", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(object{"first": "203.0.113.10", "last": "203.0.113.11"})
		s.limit(id, "v1", 2)
		a := s.want(201, "ann", "POST", shop, object{"pool": id})
		b := s.want(201, "ann", "POST", shop, object{"pool": id})
		mac := one[string](s, `SELECT mac FROM public_ips WHERE id = $1`, b.text("id"))
		r := s.want(200, "ann", "DELETE", shop+"/"+b.text("id"), nil)
		if r.text("state") != "resting" || r.text("restsUntil") == "" {
			t.Errorf("given back it is %s", r.Body)
		}
		until := r.text("restsUntil")
		s.later(time.Hour)
		if r := s.want(200, "ann", "DELETE", shop+"/"+b.text("id"), nil); r.text("restsUntil") == until || r.text("state") != "resting" {
			t.Errorf("given back twice it is %s", r.Body) // an hour less, and not a new rest
		}
		if n := one[int](s, `SELECT count(*) FROM audit_logs WHERE action = 'give_back'`); n != 1 {
			t.Errorf("the log has it %d times", n)
		}
		// Nobody else gets it, and it counts for the limit.
		if r := s.want(409, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id}); r.text("code") != "PUBLIC_IP_NONE_LEFT" {
			t.Errorf("an address that rests: %s", r.Body)
		}
		s.want(409, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id, "address": b.text("address")})
		if r := s.saved(id, object{"first": "203.0.113.10", "last": "203.0.113.15"}); r.Code != 200 {
			t.Fatal(r.Body)
		}
		full := s.want(409, "ann", "POST", shop, object{"pool": id, "address": "203.0.113.14"})
		if full.text("code") != "PUBLIC_IP_LIMIT" || full.text("until") != r2(s, b.text("id")) || !full.says("counts until") {
			t.Errorf("the limit is full because one rests: %s", full.Body)
		}
		// Its own holder gets it back, with the same MAC, also without naming it.
		back := s.want(201, "ann", "POST", shop, object{"pool": id})
		if back.text("address") != b.text("address") || back.text("id") == b.text("id") || one[string](s, `SELECT mac FROM public_ips WHERE id = $1`, back.text("id")) != mac {
			t.Errorf("taken back: %s", back.Body)
		}
		s.want(404, "ann", "GET", shop+"/"+b.text("id"), nil)
		s.want(200, "ann", "DELETE", shop+"/"+back.text("id"), nil)
		s.want(201, "ann", "POST", shop, object{"pool": id, "address": b.text("address")})
		s.want(200, "ann", "DELETE", shop+"/"+a.text("id"), nil)
		s.limit(id, "v1", 1)
		if r := s.want(409, "ann", "POST", shop, object{"pool": id}); r.body["until"] != nil {
			t.Errorf("the end of the rest does not help: %s", r.Body)
		}

		// After the rest it is free, with another MAC.
		s.later(25 * time.Hour)
		s.want(200, "root", "POST", adminPools+"/"+id+"/look", nil)
		if n := len(s.want(200, "ann", "GET", shop, nil).body["addresses"].([]any)); n != 1 {
			t.Errorf("after the rest the list has %d", n)
		}
		s.want(404, "ann", "DELETE", shop+"/"+a.text("id"), nil)
		next := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id})
		if next.text("address") != a.text("address") || one[int](s, `SELECT count(DISTINCT mac) FROM public_ips WHERE address = $1`, a.text("address")) != 2 {
			t.Errorf("the next holder got %s", next.Body)
		}
	})

	t.Run("a rest of no time, and one of a pool that is gone", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(object{"restHours": 0})
		a := s.want(201, "ann", "POST", shop, object{"pool": id})
		if r := s.want(200, "ann", "DELETE", shop+"/"+a.text("id"), nil); r.text("state") != "over" {
			t.Errorf("given back it is %s", r.Body)
		}
		if b := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id}); b.text("address") != a.text("address") {
			t.Errorf("the next one is %s", b.Body)
		}
		s.exec(`DELETE FROM public_ips`)
		if r := s.saved(id, object{"restHours": 2}); r.Code != 200 {
			t.Fatal(r.Body)
		}
		a = s.want(201, "ann", "POST", shop, object{"pool": id})
		s.want(200, "ann", "DELETE", shop+"/"+a.text("id"), nil)
		s.want(200, "root", "DELETE", adminPools+"/"+id, nil)
		if r := s.want(200, "ann", "GET", shop, nil); len(r.body["addresses"].([]any)) != 1 || len(r.body["pools"].([]any)) != 0 {
			t.Errorf("without the pool: %s", r.Body)
		}
		id = s.pool(object{"name": "Again"})
		if b := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id}); b.text("address") != "203.0.113.11" {
			t.Errorf("an address that rests came back with a new pool: %s", b.Body)
		}
		s.later(3 * time.Hour)
		if b := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": id}); b.text("address") != a.text("address") {
			t.Errorf("after the rest: %s", b.Body)
		}
	})

	t.Run("300 times", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(nil)
		s.limit(id, "v1", 1)
		for i := range 300 {
			a := s.want(201, "ann", "POST", shop, object{"pool": id})
			if i%3 == 0 { // one that names another address gets none
				s.want(409, "ann", "POST", shop, object{"pool": id, "address": "203.0.113.17"})
			}
			s.want(200, "ann", "DELETE", shop+"/"+a.text("id"), nil)
			if n := one[int](s, `SELECT count(*) FROM public_ips WHERE busy`); n != 1 {
				t.Fatalf("after %d times %d addresses are busy", i+1, n)
			}
		}
		if n := one[int](s, `SELECT count(DISTINCT address) FROM public_ips`); n != 1 {
			t.Errorf("it had %d addresses", n)
		}
	})

	t.Run("nothing without a look", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(nil)
		s.later(25 * time.Hour)
		if r := s.want(503, "ann", "POST", shop, object{"pool": id}); r.text("code") != "PUBLIC_IP_PAUSED" {
			t.Errorf("an old look: %s", r.Body)
		}
		if r := s.want(200, "ann", "GET", shop, nil); r.body["pools"].([]any)[0].(object)["free"] != false {
			t.Errorf("the list says %s", r.Body)
		}
		s.want(200, "root", "POST", adminPools+"/"+id+"/look", nil)
		a := s.want(201, "ann", "POST", shop, object{"pool": id})
		s.later(25 * time.Hour)
		s.want(200, "ann", "DELETE", shop+"/"+a.text("id"), nil) // that always works
	})

	t.Run("something relies on it", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(nil)
		a := s.want(201, "ann", "POST", shop, object{"pool": id}).text("id")
		s.exec(`INSERT INTO settings (key, tenant_id, value) VALUES ('test.holds.` + a + `', 'default', '"orders"')`)
		if r := s.want(409, "ann", "DELETE", shop+"/"+a, nil); r.text("code") != "IN_USE" || !r.says("orders") {
			t.Errorf("a database lets it in: %s", r.Body)
		}
		// It is stored while the address is given back.
		s.exec(`DELETE FROM settings`)
		err := apitest.Behind(t, s.Kit, []string{`SELECT FROM public_ips WHERE id = '` + a + `' FOR SHARE`, `INSERT INTO settings (key, tenant_id, value) VALUES ('test.holds.` + a + `', 'default', '"orders"')`}, func() error {
			if r := s.ask("ann", "DELETE", shop+"/"+a, nil); r.Code != 409 {
				return fmt.Errorf("%d %s", r.Code, r.Body)
			}
			return nil
		})
		if err != nil {
			t.Error(err)
		}
		s.exec(`DELETE FROM settings`, `INSERT INTO public_ip_cards (id, ip_id, connection_id, vmid, kind, identity, card, mac, state, way, created_at, updated_at) VALUES ('c', '`+a+`', 'c1', 100, 'qemu', 'x', 'net1', 'x', 'detaching', 'public', now(), now())`)
		if r := s.want(200, "ann", "GET", shop+"/"+a, nil); r.text("state") != "detaching" {
			t.Errorf("on a guest it is %s", r.Body)
		}
		if r := s.want(409, "ann", "DELETE", shop+"/"+a, nil); r.text("code") != "PUBLIC_IP_ON_GUEST" {
			t.Errorf("on a guest: %s", r.Body)
		}
		s.exec(`DELETE FROM public_ip_cards`, `UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b'`)
		if r := s.want(409, "ann", "DELETE", shop+"/"+a, nil); r.text("code") != "PUBLIC_IP_OWNED" {
			t.Errorf("of a balancer: %s", r.Body)
		}
		if r := s.want(200, "ann", "GET", shop, nil); r.body["pools"].([]any)[0].(object)["used"] != 1.0 {
			t.Errorf("that of a balancer does not count: %s", r.Body)
		}
	})

	t.Run("sent twice", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(nil)
		a := s.want(201, "ann", "POST", shop, object{"pool": id}, "Idempotency-Key", "k1")
		b := s.want(201, "ann", "POST", shop, object{"pool": id}, "Idempotency-Key", "k1")
		if a.text("id") != b.text("id") || b.Header().Get("Idempotency-Replayed") != "true" || one[int](s, `SELECT count(*) FROM public_ips`) != 1 {
			t.Errorf("%s and %s", a.Body, b.Body)
		}
		s.limit(id, "v1", 1)
		s.want(409, "ann", "POST", shop, object{"pool": id}, "Idempotency-Key", "k2")
		s.limit(id, "v1", 2)
		s.want(201, "ann", "POST", shop, object{"pool": id}, "Idempotency-Key", "k2") // a refusal leaves the key free
	})

	t.Run("a vDC that goes", func(t *testing.T) {
		s := newStage(t)
		id := s.pool(nil)
		err := apitest.Behind(t, s.Kit, []string{`SELECT FROM vdcs WHERE id = 'v1' FOR UPDATE`, `DELETE FROM vdcs WHERE id = 'v1'`}, func() error {
			if r := s.ask("ann", "POST", shop, object{"pool": id}); r.Code != 404 {
				return fmt.Errorf("%d %s", r.Code, r.Body)
			}
			return nil
		})
		if n := one[int](s, `SELECT count(*) FROM public_ips`); err != nil || n != 0 {
			t.Errorf("a vDC that was deleted got %d addresses: %v", n, err)
		}

		// The other way round: the deletion waits for an address that is being taken.
		s = newStage(t)
		id = s.pool(nil)
		gone := make(chan reply, 1)
		if err := pgx.BeginFunc(t.Context(), s.DB, func(tx pgx.Tx) error {
			if _, err := take(t.Context(), tx, wish{VDC: "v1", Pool: id}); err != nil {
				return err
			}
			go func() { gone <- s.ask("root", "DELETE", "/admin/vdcs/v1", nil) }()
			for one[int](s, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`) == 0 {
				time.Sleep(5 * time.Millisecond)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if r := <-gone; r.Code != 409 || !r.says("203.0.113.10") || one[int](s, `SELECT count(*) FROM vdcs WHERE id = 'v1'`) != 1 {
			t.Errorf("a vDC that just got an address: %d %s", r.Code, r.Body)
		}
	})
}

func r2(s *stage, id string) string {
	return one[time.Time](s, `SELECT rest_until FROM public_ips WHERE id = $1`, id).UTC().Format("2006-01-02T15:04:05.000Z")
}

// Something of another feature that needs an address, as these tests play it.
func init() {
	vdc.Holds("address", "testThings", `SELECT value #>> '{}' FROM settings WHERE key = 'test.holds.' || $1`)
}

func TestWhoTakes(t *testing.T) {
	s := newStage(t)
	pool := s.pool(object{"last": "203.0.113.200"})
	s.limit(pool, "v1", 100)
	far := s.want(201, "root", "POST", adminPools, with(object{"name": "Far", "connectionId": "c2", "network": "vmbr9", "vlan": nil, "first": "203.0.113.210", "last": "203.0.113.220"})).text("id")
	s.limit(far, "v3", 2)
	s.role("addresses", "publicip.view", "publicip.manage")
	s.role("else", "sdn.vnet.view", "sdn.vnet.create", "vm.config", "vm.view")
	for user, on := range map[string][4]string{
		"whole": {"acme", "addresses", "global"}, "cluster": {"acme", "addresses", "connection", "c1"}, "elsewhere": {"acme", "addresses", "connection", "c2"},
		"pool": {"acme", "addresses", "pool", "vdc-acme-shop"}, "foreignpool": {"acme", "addresses", "pool", "vdc-beta-two"}, "guest": {"acme", "addresses", "vm", "c1:pve1:qemu:100"}, "node": {"acme", "addresses", "node", "c1:pve1"},
		"helper": {"default", "addresses", "pool", "vdc-acme-shop"}, "otherhelper": {"default", "addresses", "pool", "vdc-beta-two"}, "network": {"acme", "else", "global"},
	} {
		s.user(user, on[0], on[1], on[2], on[3])
	}
	mine := s.want(201, "ann", "POST", shop, object{"pool": pool, "note": "mine"}).text("id")
	theirs := s.want(201, "bob", "POST", "/vdcs/v2/public-ips", object{"pool": pool}).text("id")
	lab := s.want(201, "ann", "POST", "/vdcs/v3/public-ips", object{"pool": far}).text("id")

	const no, none = 403, 404
	for user, want := range map[string][2]int{ // looking, and changing
		"ann": {200, 200}, "olga": {200, no}, "vic": {200, no}, "whole": {200, 200}, "cluster": {200, 200}, "pool": {200, 200},
		"elsewhere": {no, no}, "foreignpool": {no, no}, "guest": {no, no}, "node": {no, no}, "network": {no, no},
		"bob": {none, none}, "root": {200, 200}, "helper": {200, 200}, "otherhelper": {no, no}, "": {401, 401},
	} {
		check := func(what string, r reply, want int) {
			t.Helper()
			if ok := r.Code == 200 || r.Code == 201; ok != (want == 200) || !ok && r.Code != want {
				t.Errorf("%s by %q: %d %s, want %d", what, user, r.Code, r.Body, want)
			}
		}
		check("list", s.ask(user, "GET", shop, nil), want[0])
		check("one", s.ask(user, "GET", shop+"/"+mine, nil), want[0])
		taken := s.ask(user, "POST", shop, object{"pool": pool})
		check("take", taken, want[1])
		id := taken.text("id")
		if want[1] != 200 {
			id = mine
		}
		check("give back", s.ask(user, "DELETE", shop+"/"+id, nil), want[1])
	}
	if n := one[int](s, `SELECT count(*) FROM public_ips WHERE given_back_at IS NULL`); n != 3 {
		t.Errorf("%d addresses are left, and not the first three", n)
	}

	t.Run("an address of another vDC", func(t *testing.T) {
		nothing := s.want(none, "ann", "GET", shop+"/nothing", nil).Body.String()
		for _, id := range []string{theirs, lab, "nothing"} {
			for _, method := range []string{"GET", "DELETE"} {
				if r := s.ask("ann", method, shop+"/"+id, nil); r.Code != none || r.Body.String() != nothing {
					t.Errorf("%s of a foreign address: %d %s", method, r.Code, r.Body)
				}
			}
		}
		if a, b := s.ask("ann", "GET", "/vdcs/v2/public-ips", nil), s.ask("ann", "GET", "/vdcs/nothing/public-ips", nil); a.Code != none || a.Body.String() != b.Body.String() {
			t.Errorf("a foreign vDC: %d %s", a.Code, a.Body)
		}
		if r := s.want(200, "ann", "GET", shop, nil); strings.Contains(r.Body.String(), theirs) || strings.Contains(r.Body.String(), lab) {
			t.Errorf("the list of v1 has addresses of others: %s", r.Body)
		}
		s.want(no, "pool", "GET", "/vdcs/v3/public-ips", nil)
		s.want(no, "pool", "POST", "/vdcs/v3/public-ips", object{"pool": far})
		s.want(none, "ann", "POST", shop, object{"pool": far}) // a pool of her other vDC
	})
	t.Run("what a tenant is not told", func(t *testing.T) {
		raw := s.want(200, "ann", "GET", shop, nil).Body.String() + s.want(200, "ann", "GET", shop+"/"+mine, nil).Body.String()
		for _, secret := range []string{"vmbr1", "Beta", "gateway", "taken_by", "takenBy", "root", "found", `"problem":`, "mac"} {
			if strings.Contains(raw, secret) {
				t.Errorf("a tenant reads %q: %s", secret, raw)
			}
		}
	})
	t.Run("a vDC that is off", func(t *testing.T) {
		s.exec(`UPDATE vdcs SET enabled = false WHERE id = 'v1'`)
		s.want(none, "ann", "GET", shop, nil)
		s.want(none, "ann", "POST", shop, object{"pool": pool})
		s.want(none, "ann", "DELETE", shop+"/"+mine, nil)
		s.want(200, "root", "GET", shop, nil)
		s.want(200, "root", "DELETE", shop+"/"+mine, nil)
	})
	t.Run("the log", func(t *testing.T) {
		if got := one[string](s, `SELECT concat_ws(' ', action, resource_name, tenant_id, user_email, details->>'vdc', details->>'pool') FROM audit_logs WHERE resource_id = $1 AND action = 'take'`, mine); got != "take 203.0.113.10 acme ann@example.test Shop Main" {
			t.Errorf("the log says %q", got)
		}
	})
}

// A report of abuse names an address and a time.
func TestWhoHadIt(t *testing.T) {
	s := newStage(t)
	id := s.pool(object{"restHours": 1})
	at := adminPools + "/" + id + "/addresses"
	const row = `INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, note, taken_at, taken_by, given_back_at, given_back_by, rest_until, busy) VALUES `
	s.exec(row + `('first', '203.0.113.10', '` + id + `', 'Main', 'gone', 'Old shop', 'left', 'Left Ltd', 'x', 'my note', '2026-03-01 10:00', 'bob', '2026-04-01 10:00', 'somebody', '2026-04-01 11:00', false),
		('older', '203.0.113.10', 'before', 'Before', 'v2', 'Two', 'beta', 'Beta', 'x', '', '2026-01-01', 'bob', '2026-02-01', NULL, '2026-02-01', false),
		('second', '203.0.113.10', '` + id + `', 'Main', 'v1', 'Shop', 'acme', 'Acme', 'x', '', '2026-04-01 11:00', 'ann', NULL, NULL, NULL, true),
		('beside', '203.0.113.11', '` + id + `', 'Main', 'v2', 'Two', 'beta', 'Beta', 'x', '', '2026-03-05', NULL, now() AT TIME ZONE 'UTC', NULL, now() AT TIME ZONE 'UTC' + interval '1 hour', true),
		('else', '198.51.100.7', 'before', 'Before', 'v2', 'Two', 'beta', 'Beta', 'x', '', '2026-03-05', NULL, NULL, NULL, NULL, true)`)
	who := func(query string) string {
		t.Helper()
		r := s.want(200, "root", "GET", at+query, nil)
		var all struct{ Data []object }
		decode(t, r, &all)
		var out []string
		for _, v := range all.Data {
			out = append(out, fmt.Sprint(v["id"], ":", v["state"]))
		}
		return strings.Join(out, " ")
	}
	for query, want := range map[string]string{
		"":                 "second:held beside:resting",
		"?ip=203.0.113.10": "second:held first:over older:over", // also from before this pool
		"?ip=203.0.113.10&at=2026-03-15T00:00:00Z":        "first:over",
		"?ip=203.0.113.10&at=2026-01-15T00:00:00Z":        "older:over",
		"?ip=203.0.113.10&at=2026-04-01T10:00:00Z":        "", // it rested
		"?ip=203.0.113.10&at=2026-04-01T13:00:00%2B02:00": "second:held",
		"?ip=203.0.113.10&at=2025-01-01T00:00:00Z":        "",
		"?at=2026-03-15T00:00:00Z":                        "first:over beside:resting",
		"?ip=203.0.113.12":                                "",
	} {
		if got := who(query); got != want {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
	r := s.want(200, "root", "GET", at+"?ip=203.0.113.10&at=2026-03-15T00:00:00Z", nil)
	var all struct{ Data []object }
	decode(t, r, &all)
	if got := fmt.Sprint(all.Data[0]); got != "map[address:203.0.113.10 cards:[] givenBackAt:2026-04-01T10:00:00.000Z givenBackBy:somebody holder:<nil> id:first note:my note poolName:Main restsUntil:2026-04-01T11:00:00.000Z state:over takenAt:2026-03-01T10:00:00.000Z takenBy:bob@example.test tenantId:left tenantName:Left Ltd vdcId:gone vdcName:Old shop]" {
		t.Errorf("the row is %s", got)
	}
	for _, query := range []string{"?ip=web", "?at=yesterday", "?ip=203.0.113.10&at="} {
		if r := s.ask("root", "GET", at+query, nil); (r.Code != 400) != strings.HasSuffix(query, "at=") {
			t.Errorf("%s: %d %s", query, r.Code, r.Body)
		}
	}
	// It says when there are more than it tells.
	more := func() any { return s.want(200, "root", "GET", at+"?ip=198.51.100.9", nil).body["more"] }
	s.exec(row+`('m0', '198.51.100.9', 'before', 'Before', 'v2', 'Two', 'beta', 'Beta', 'x', '', '2026-03-05', NULL, NULL, NULL, NULL, true)`,
		`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, given_back_at, rest_until, busy)
			SELECT 'm' || n, '198.51.100.9', 'before', 'Before', 'v2', 'Two', 'beta', 'Beta', 'x', '2025-01-01', '2025-01-02', '2025-01-02', false FROM generate_series(1, 999) n`)
	if got := more(); got != false {
		t.Errorf("with 1000 there are more: %v", got)
	}
	s.exec(`INSERT INTO public_ips (id, address, pool_id, pool_name, vdc_id, vdc_name, tenant_id, tenant_name, mac, taken_at, given_back_at, rest_until, busy) VALUES ('m1000', '198.51.100.9', 'before', 'Before', 'v2', 'Two', 'beta', 'Beta', 'x', '2025-01-01', '2025-01-02', '2025-01-02', false)`)
	if got := more(); got != true || strings.Count(who("?ip=198.51.100.9"), ":") != mostTold {
		t.Errorf("with 1001 there are more: %v", got)
	}
	s.want(404, "root", "GET", adminPools+"/none/addresses", nil)
	s.role("looks", "admin.settings.view")
	s.role("not", "admin.settings.vdcs", "publicip.view", "publicip.manage")
	s.user("looks", "default", "looks", "global", "")
	s.user("not", "default", "not", "global", "")
	s.want(200, "looks", "GET", at, nil)
	for _, user := range []string{"ann", "bob", "not"} {
		s.want(403, user, "GET", at, nil)
		s.want(403, "looks", "POST", adminPools+"/"+id+"/look", nil)
	}
}

// A database that lets an address in keeps it from being given back, also until the filters
// in front of it are known to be new. Its next holder would get through.
func TestAddressInUse(t *testing.T) {
	s := newStage(t)
	pool := s.pool(nil)
	id, other := s.take(pool, "203.0.113.10"), s.take(pool, "203.0.113.11")
	s.exec(`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, created_at)
		VALUES ('d', 'v1', 'acme', 'p', 'k', 'pxc-db-x', 'shop', 'db-x', 'x', 'small', 1, 1024, 10, 'x', 1, now())`)
	refused := func(what string) {
		t.Helper()
		if r := s.ask("ann", "DELETE", mine+"/"+id, nil); r.Code != 409 || r.text("code") != "IN_USE" || !r.says("in use by shop") {
			t.Errorf("%s: %d %s", what, r.Code, r.Body)
		}
	}
	for what, sql := range map[string]string{
		"on the list": `UPDATE databases SET allowed_addresses = '{` + id + `}', leaving_addresses = '{}'`,
		"leaving it":  `UPDATE databases SET allowed_addresses = '{}', leaving_addresses = '{` + id + `}'`,
	} {
		s.exec(sql)
		refused(what)
	}
	// A balancer that chose the address by itself keeps it too.
	s.exec(`UPDATE public_ips SET owner_kind = 'balancer', owner_id = 'b1', picked = true WHERE id = '` + id + `'`)
	if err := s.release(id, front); code(err) != "IN_USE" {
		t.Errorf("its owner gave it back: %v", err)
	}
	s.exec(`UPDATE public_ips SET owner_kind = '', owner_id = '', picked = false`)
	s.want(200, "ann", "DELETE", mine+"/"+other, nil) // one that is on no list

	// One is let in while somebody gives it back.
	s.exec(`UPDATE databases SET leaving_addresses = '{}'`)
	var r reply
	if err := apitest.Behind(t, s.Kit, []string{`SELECT FROM public_ips WHERE id = '` + id + `' FOR SHARE`, `UPDATE databases SET allowed_addresses = '{` + id + `}'`}, func() error {
		r = s.ask("ann", "DELETE", mine+"/"+id, nil)
		return nil
	}); err != nil || r.Code != 409 || r.text("code") != "IN_USE" {
		t.Errorf("let in meanwhile: %d %s, %v", r.Code, r.Body, err)
	}
	// The backups of a deleted one hold only the virtual datacenter.
	s.exec(`UPDATE databases SET kept_until = now()`)
	s.want(200, "ann", "DELETE", mine+"/"+id, nil)
}
