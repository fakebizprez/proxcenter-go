package apitoken

import (
	"encoding/json"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
)

// catalogue returns every permission there is, and those of Tenant Admin.
func catalogue(t *testing.T) (known []string, tenantAdmin authz.Grants) {
	t.Helper()
	raw, err := os.ReadFile("../seed/catalogue.json")
	if err != nil {
		t.Fatal(err)
	}
	var all struct {
		Permissions []struct{ ID string }
		Roles       []struct {
			ID          string
			Permissions []string
		}
	}
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	for _, p := range all.Permissions {
		known = append(known, p.ID)
	}
	for _, r := range all.Roles {
		if r.ID == "role_tenant_admin" {
			tenantAdmin.Add(authz.Scope{Type: authz.ScopeGlobal}, r.Permissions...)
		}
	}
	return known, tenantAdmin
}

// What each scope stands for is fixed in docs/mcp.md. One that has more would
// give a token rights that its name does not say, so this is the whole list
// once more.
func TestOwnScopes(t *testing.T) {
	want := []scope{
		{"costs:read", "", adminData, "costs.view"},
		{"publicips:read", "", adminData, "publicip.view"},
		{"publicips:write", "", write | adminData, "publicip.view publicip.manage"},
		{"balancers:read", "", adminData, "balancer.view"},
		{"balancers:write", "", write | adminData, "balancer.view balancer.manage vm.view"},
		{"dns:read", "", adminData, "dns.view"},
		{"dns:write", "", write | adminData, "dns.view dns.manage"},
		{"databases:read", "", adminData, "database.view"},
		{"databases:write", "", write | adminData, "database.view database.manage"},
		{"walls:write", "", write | adminData, "vm.view vm.walls"},
	}
	if len(ownScopes) != len(want) {
		t.Fatalf("there are %d scopes, want %d", len(ownScopes), len(want))
	}
	for i, w := range want {
		if ownScopes[i] != w {
			t.Errorf("scope %d is %+v, want %+v", i, ownScopes[i], w)
		}
	}
	known, tenantAdmin := catalogue(t)
	limited := Offered("t1", principal.Connections{IDs: []string{"c1"}})
	for _, s := range ownScopes {
		if slices.ContainsFunc(scopes, func(n scope) bool { return n.id == s.id }) {
			t.Errorf("Node has %s too", s.id)
		}
		if !slices.Contains(limited, s.id) {
			t.Errorf("a tenant cannot give %s to a token for one connection", s.id)
		}
		if !is(s.id, adminData) {
			t.Errorf("%s does not check the maker of the token on each call", s.id)
		}
		if reads := strings.HasSuffix(s.id, ":read"); reads == is(s.id, write) {
			t.Errorf("%s writes: %v", s.id, is(s.id, write))
		}
		if !holdsScope(tenantAdmin, s.id, principal.Connections{All: true}) {
			t.Errorf("a tenant administrator cannot give %s", s.id)
		}
		for _, p := range strings.Fields(s.permissions) {
			if !slices.Contains(known, p) {
				t.Errorf("%s has %s, which does not exist", s.id, p)
			}
			if !is(s.id, write) && !strings.HasSuffix(p, ".view") {
				t.Errorf("%s only reads, and has %s", s.id, p)
			}
			if p == "vm.firewall" || p == "costs.manage" {
				t.Errorf("%s has %s, which is not for tokens", s.id, p)
			}
		}
	}
}

// guestIn returns the names of the segments after "/guests/": those of the kind,
// the node and the number, or that of one key for all of it.
func guestIn(pattern string) (names []string) {
	_, after, _ := strings.Cut(pattern, "/guests/")
	for part := range strings.SplitSeq(after, "/") {
		if !strings.HasPrefix(part, "{") {
			break
		}
		names = append(names, strings.Trim(part, "{}"))
	}
	return names[:min(len(names), 3)]
}

// sample is a path that an entry takes, on the connection c1 and for its guest
// 100.
func sample(e entry) string {
	parts, guest := strings.Split(e.pattern, "/"), guestIn(e.pattern)
	for i, part := range parts {
		name := strings.Trim(part, "{}")
		at := slices.Index(guest, name)
		switch {
		case name == part:
		case name == e.connection:
			parts[i] = "c1"
		case name == e.vmKey:
			parts[i] = "c1:qemu:n1:100"
		case len(guest) == 3 && at >= 0:
			parts[i] = []string{"qemu", "n1", "100"}[at]
		default:
			parts[i] = append(slices.Clone(e.only[name]), "x1")[0]
		}
	}
	return strings.Join(parts, "/")
}

func own(id string) bool {
	return slices.ContainsFunc(ownScopes, func(s scope) bool { return s.id == id })
}

// checksGuest reports whether an entry checks the guest that its path names, and
// not one from somewhere else in the request.
func checksGuest(e entry) bool {
	names := guestIn(e.pattern)
	if len(names) == 0 {
		return !strings.Contains(e.pattern, "{vmid}")
	}
	if e.guest == nil {
		return false
	}
	checked := *e.guest
	checked.mayMove = false
	if len(names) == 3 {
		return checked == guestSource{connection: e.connection, kind: names[0], node: names[1], vmid: names[2]}
	}
	return names[0] == e.vmKey && checked == guestSource{key: names[0]}
}

// wrong returns what is wrong with an entry of ours.
func wrong(e entry, known []string) (found []string) {
	say := func(is bool, what string) {
		if is {
			found = append(found, what)
		}
	}
	say(e.id == "", "it has no id")
	say(!slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, e.method), "it has no such method")
	say(!strings.HasPrefix(e.pattern, "/api/v1/"), "it is outside the API")
	say(strings.HasPrefix(e.pattern, "/api/v1/admin/"), "tokens do not reach the routes of the provider")
	say(slices.ContainsFunc(e.scopes, func(id string) bool { return scopesByID[id].id == "" }), "it has an unknown scope")
	say(!slices.ContainsFunc(e.scopes, own), "it has no scope of ours")
	say(e.writes() && slices.ContainsFunc(e.scopes, func(id string) bool { return !own(id) || !is(id, write) }),
		"it changes something for a token that was not made for it")
	say(slices.ContainsFunc(e.otherPermissions, func(p string) bool { return !slices.Contains(known, p) }), "it has an unknown permission")
	say(slices.ContainsFunc(e.otherPermissions, func(p string) bool { return carrier(p) == "" }), "no scope has its other permission")
	say(e.connection == "" && e.vmKey == "" && e.connectionField.name == "" && e.perimeter == 0, "it does not say who looks at the connections of the token")
	say(strings.HasPrefix(e.pattern, "/api/v1/connections/{") && e.connection == "", "it does not check the connection in its path")
	say(!checksGuest(e), "it does not check the guest in its path")

	// A request must find this entry, and not an earlier one that has the same
	// path or a name in the place of a fixed part.
	got, _ := find(sample(e), e.method)
	say(got == nil || got.id != e.id, "another entry takes its requests")
	same := 0
	for other := range eachEntry {
		if other.id == e.id {
			same++
		}
	}
	say(same != 1, "its id is there twice")
	return found
}

// carrier returns a scope that has a permission, or "".
func carrier(permission string) string {
	i := slices.IndexFunc(allScopes, func(s scope) bool {
		return principal.Principal{Kind: principal.Token, Permissions: strings.Fields(s.permissions)}.Holds(permission)
	})
	if i < 0 {
		return ""
	}
	return allScopes[i].id
}

// opens tries an entry with each of our scopes: with the scope and without it,
// and with a maker who holds everything, a part of it and nothing. When its path
// names a guest, it must be asked whether a tenant with virtual datacenters has
// exactly this one.
func (f *fixture) opens(e entry) {
	f.Helper()
	call := func(secret string) answer {
		f.Helper()
		f.now = f.now.Add(time.Minute) // what the maker holds is remembered that long
		return f.call(secret, e.method, sample(e), "")
	}
	lost := func(what, name string) string { return `{"error":"` + creatorLost + `","` + what + `":"` + name + `"}` }
	_, without := f.token("t1", "root", nil, "alerts:read")
	if a := call(without); a.Code != 403 || a.caller != nil {
		f.Errorf("%s: a token without the scope got %d %s", e.id, a.Code, a.Body)
	}
	for _, id := range slices.DeleteFunc(slices.Clone(e.scopes), func(id string) bool { return !own(id) }) {
		carried := []string{id}
		for _, p := range e.otherPermissions {
			carried = append(carried, carrier(p))
		}
		_, secret := f.token("t1", "ann", nil, carried...)
		_, elsewhere := f.token("t1", "ann", []string{"pbs1"}, carried...)
		f.exec(`DELETE FROM rbac_user_permissions`)
		f.want(call(secret), 403, lost("scope", id))
		f.grant("ann", "t1", "global", "", id)
		if len(e.otherPermissions) > 0 {
			f.want(call(secret), 403, lost("permission", e.otherPermissions[0]))
		}
		f.grant("ann", "t1", "global", "", carried...)
		f.want(call(secret), 200, "{}")
		if a := call(elsewhere); e.perimeter != byHandler && a.caller != nil {
			f.Errorf("%s: a token for another connection got %d", e.id, a.Code)
		}

		if len(guestIn(e.pattern)) == 0 {
			continue
		}
		_, limited := f.token("vdc", "ann", nil, carried...)
		f.grant("ann", "vdc", "global", "", carried...)
		f.guests = nil
		f.want(call(limited), 200, "{}")
		want := []Guests{{Tenant: "vdc", Connection: "c1", Type: "qemu", Node: "n1", VMIDs: []string{"100"}, MayMove: e.guest.mayMove}}
		if !reflect.DeepEqual(f.guests, want) {
			f.Errorf("%s: asked about the guests %+v, want %+v", e.id, f.guests, want)
		}
		f.guestsErr = &Refusal{Status: http.StatusForbidden, Message: guestOutside}
		f.want(call(limited), 403, `{"error":"Guest outside your vDC scope"}`)
		f.guestsErr = nil
	}
	if f.Failed() {
		f.Fatal("the entry was " + e.id)
	}
}

// with adds entries for one test.
func with(t *testing.T, entries ...entry) {
	before := slices.Clone(ownEntries)
	t.Cleanup(func() { ownEntries = before })
	add(entries...)
}

// TestOwnEntries checks every entry that a feature added, so a feature has
// nothing to write here.
func TestOwnEntries(t *testing.T) {
	known, _ := catalogue(t)
	example := func() entry {
		return entry{id: "own-detach", method: "POST", pattern: "/api/v1/own/{id}/items/{item}/detach", scopes: []string{"publicips:write"},
			perimeter: byHandler, otherPermissions: []string{"vm.config.nic"}}
	}
	costs := entry{id: "own-costs", method: "GET", pattern: "/api/v1/own/{id}/costs", scopes: []string{"costs:read"}, perimeter: byHandler}
	walls := entry{id: "own-walls", method: "GET", pattern: "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/own",
		scopes: append([]string{"walls:write"}, vmReaders...), connection: "id", guest: &movedGuest}
	change := walls
	change.id, change.method, change.scopes, change.guest = "own-walls-change", "PUT", []string{"walls:write"}, &pathGuest
	key := entry{id: "own-key", method: "GET", pattern: "/api/v1/guests/{vmid}/own", scopes: []string{"walls:write"}, vmKey: "vmid", guest: &keyGuest}

	for want, change := range map[string]func(*entry){
		"it has no id":                                              func(e *entry) { e.id = "" },
		"it has no such method":                                     func(e *entry) { e.method = "post" },
		"it is outside the API":                                     func(e *entry) { e.pattern = "/own/{id}" },
		"tokens do not reach the routes of the provider":            func(e *entry) { e.pattern = "/api/v1/admin/own/{id}" },
		"it has an unknown scope":                                   func(e *entry) { e.scopes = []string{"publicips:write", "nope"} },
		"it has no scope of ours":                                   func(e *entry) { e.method, e.scopes = "GET", []string{"vms:read"} },
		"it changes something for a token that was not made for it": func(e *entry) { e.scopes = []string{"publicips:write", "vms:write"} },
		"it has an unknown permission":                              func(e *entry) { e.otherPermissions = []string{"vm.config.nic", "vm.nic"} },
		"no scope has its other permission":                         func(e *entry) { e.otherPermissions = []string{"node.console"} },
		"it does not say who looks at the connections of the token": func(e *entry) { e.perimeter = 0 },
		"it does not check the connection in its path":              func(e *entry) { e.pattern = "/api/v1/connections/{id}/own" },
		"it does not check the guest in its path":                   func(e *entry) { e.pattern = "/api/v1/connections/{id}/guests/{vmid}/own" },
		"another entry takes its requests":                          func(e *entry) { e.pattern = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/clone" },
		"its id is there twice":                                     func(e *entry) { e.id = "vms-list" },
	} {
		t.Run(want, func(t *testing.T) {
			e := example()
			change(&e)
			with(t, e)
			if got := wrong(e, known); !slices.Contains(got, want) {
				t.Errorf("found %q", got)
			}
		})
	}
	by := func(e entry, guest *guestSource) entry { e.guest = guest; return e }
	swapped, elsewhere := pathGuest, pathGuest
	swapped.node, swapped.kind, elsewhere.connection = pathGuest.kind, pathGuest.node, "node"
	number := entry{id: "own-number", method: "GET", pattern: "/api/v1/vdcs/{id}/own/{vmid}", scopes: []string{"costs:read"}, perimeter: byHandler}
	for name, e := range map[string]entry{
		"no guest": by(change, nil), "the guest in the body": by(change, &bodyGuest), "a key that is not there": by(change, &keyGuest),
		"node and kind swapped": by(change, &swapped), "another segment as connection": by(change, &elsewhere),
		"the body instead of the key": by(key, &bodyGuest), "a number at another place": number,
	} {
		t.Run(name, func(t *testing.T) {
			with(t, e)
			if got := wrong(e, known); !slices.Equal(got, []string{"it does not check the guest in its path"}) {
				t.Errorf("found %q", got)
			}
		})
	}
	t.Run("a name in the place of a fixed part", func(t *testing.T) {
		with(t, entry{id: "own-item", method: "GET", pattern: "/api/v1/own/{id}/{item}", scopes: []string{"costs:read"}, perimeter: byHandler}, costs)
		if got := wrong(costs, known); !slices.Equal(got, []string{"another entry takes its requests"}) {
			t.Errorf("found %q", got)
		}
	})

	with(t, example(), costs, walls, change, key)
	f := setup(t)
	for _, e := range slices.Clone(ownEntries) {
		if got := wrong(e, known); got != nil {
			t.Errorf("%s: %q", e.id, got)
			continue
		}
		f.opens(e)
	}

	// The rest of the package knows them as it knows those of Node.
	if got := Entries("POST", "/api/v1/own/{vdc}/items/{ip}/detach"); !slices.Equal(got, []string{"own-detach"}) {
		t.Errorf("the route finds %v", got)
	}
	if got := allowed(sample(costs)); got != "GET, HEAD" {
		t.Errorf("Allow is %q", got)
	}
	f.tokens.Guard("own-detach", http.NotFoundHandler(), http.NotFoundHandler())

	// A token that never had the other permission goes on to the handler, which
	// refuses it.
	_, half := f.token("t1", "ann", nil, "publicips:write")
	f.grant("ann", "t1", "global", "", "publicips:write")
	if a := f.call(half, "POST", sample(example()), ""); a.Code != 200 || a.caller.Holds("vm.config.nic") {
		t.Errorf("a token without the other permission got %d %s", a.Code, a.Body)
	}
	if len(f.events) != 1 || f.events[0].Details["entry"] != "own-detach" {
		t.Errorf("recorded %+v", f.events)
	}
}

// An entry without its route promises something that is not there.
func TestUnserved(t *testing.T) {
	with(t, entry{id: "own-first", method: "GET", pattern: "/api/v1/own/first"}, entry{id: "own-second", method: "GET", pattern: "/api/v1/own/second"})
	tokens := &Tokens{served: map[string]bool{}}
	for _, e := range ownEntries {
		if e.id != "own-second" {
			tokens.Guard(e.id, http.NotFoundHandler(), http.NotFoundHandler())
		}
	}
	if left := tokens.Unserved(); !slices.Equal(left, []string{"own-second"}) {
		t.Errorf("without a route: %q", left)
	}
	tokens.Guard("own-second", http.NotFoundHandler(), http.NotFoundHandler())
	if left := tokens.Unserved(); left != nil {
		t.Errorf("without a route: %q", left)
	}
}
