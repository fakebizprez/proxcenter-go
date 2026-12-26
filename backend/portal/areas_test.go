package portal

import (
	"cmp"
	"net/http"
	"slices"
	"testing"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// BreakAPart lets one part of the first page crash.
var BreakAPart bool

// init adds pages that only the tests of this package have, one for each way in
// which an area can show.
func init() {
	says := func(text string) func(*visit) templ.Component {
		return func(v *visit) templ.Component {
			return templ.Join(ui.Head{Title: v.area.title}, ui.Text(text+" in "+v.vdc.Name+" ("+v.vdc.ID+")"))
		}
	}
	form := func(v *visit) templ.Component {
		return templ.Join(ui.Head{Title: "Stars"}, ui.Text("Stars in "+v.vdc.Name), around(ui.Form{Post: v.sends(""), Wrong: v.wrong(), Do: ui.Button{Word: "Give it a star"}}.With(),
			v.field(ui.Field{Name: "number", Label: "Number"})))
	}
	star := func(v *visit) templ.Component {
		_, no := ask[none](v, post("/api/v1/favorites").with(map[string]any{"connectionId": v.vdc.Connection, "node": "pve1", "vmType": "qemu", "vmid": v.typed("number")}))
		if no != nil {
			return v.again(no)
		}
		return v.done(address("test-stars"), "It has a star.", "")
	}
	stars := []string{"POST /api/v1/favorites"}
	add(area{path: "test-stars", title: "Stars", menu: network, order: 991, needs: "publicip.view", pages: []page{
		{show: form, send: star, asks: stars}, {at: "{vdc}/one", show: form, send: star, asks: append([]string{"GET /api/v1/favorites"}, stars...)},
	},
		overview: func(v *visit) templ.Component { return ui.Text("The part about stars in " + v.vdc.Name + ".") },
		machine: func(v *visit, g guest) templ.Component {
			// Another page of the area lists this route.
			if _, no := ask[none](v, get("/api/v1/favorites")); no != nil {
				return no
			}
			return ui.Text("Stars of " + g.Name + ".")
		},
	})
	add(area{path: "test-stars/new", title: "New star", pages: []page{{show: says("New star"), send: func(v *visit) templ.Component {
		return v.again(&problem{status: http.StatusConflict, kind: asUnknown, say: "Nobody knows.", instead: "Make it"})
	}}}})
	add(area{path: "test-wide", title: "Wide", menu: network, order: 992, needs: "sdn.vnet.view", wide: true, pages: []page{{show: says("Wide")}},
		overview: func(*visit) templ.Component {
			if BreakAPart {
				panic("a part that breaks")
			}
			return nil
		}})
	add(area{path: "test-people", title: "Staff", menu: account, order: 991, needs: "admin.users", in: customers, pages: []page{{show: says("Staff")}},
		machine: func(*visit, guest) templ.Component { return ui.Text("Only who may see people sees this.") }})
	add(area{path: "test-keys", title: "Keys", menu: account, order: 992, needs: "admin.apitokens", in: customers, pages: []page{{show: says("Keys")}},
		when: func(v *visit) bool { return v.tenant.APISelfService }})
	add(area{path: "test-machine", title: "Machine", pages: []page{{show: func(v *visit) templ.Component {
		return templ.Join(ui.Head{Title: "web-01"}, v.partsOfMachine(guest{Name: "web-01", Connection: "lab", Kind: "qemu", ID: cmp.Or(v.query("number"), "100")}))
	}}}})
}

// TestRegister plants mistakes. Each of them ends the server at its start, so
// nobody finds it on a page.
func TestRegister(t *testing.T) {
	show := func(*visit) templ.Component { return nil }
	good := area{path: "a", title: "A", menu: network, asks: []string{"GET /api/v1/vms/{id}"}, pages: []page{{show: show, asks: []string{"GET /api/v1/vdcs/{id}/public-ips/{ipId}"}}, {at: "{b}/c", send: show}}}
	if a := good.ready(); a.pages[0].asks[0] != "GET /api/v1/vdcs/{}/public-ips/{}" || good.pages[0].asks[0] != "GET /api/v1/vdcs/{id}/public-ips/{ipId}" {
		t.Errorf("the routes are %q, and were %q", a.pages[0].asks, good.pages[0].asks)
	} else if want := []string{"GET /api/v1/vms/{}", "GET /api/v1/vdcs/{}/public-ips/{}"}; !slices.Equal(a.everything(), want) {
		t.Errorf("its parts may ask %q, want %q", a.everything(), want)
	}
	for what, change := range map[string]func(*area){
		"no title":          func(a *area) { a.title = "" },
		"an unknown group":  func(a *area) { a.menu = "Networks" },
		"nothing to open":   func(a *area) { a.pages = a.pages[1:] },
		"a page of nothing": func(a *area) { a.pages = append(a.pages[:2:2], page{at: "x"}) },
		"no route":          func(a *area) { a.pages = []page{{show: show, asks: []string{"/api/v1/vdcs"}}} },
		"a relative route":  func(a *area) { a.pages = []page{{show: show, asks: []string{"GET vdcs"}}} },
		"no route of parts": func(a *area) { a.asks = []string{"GET vdcs"} },
	} {
		a := good
		change(&a)
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: nobody noticed", what)
				}
			}()
			a.ready()
		}()
	}

	a := area{path: "machines", pages: []page{{show: show}, {at: "{c}/{n}", show: show}, {at: "{c}/{n}/start", send: show}, {at: "{c}/{n}/disks/{d}/grow", send: show}, {at: "new/now", send: show}}}
	for i, want := range map[int][2]string{2: {"/portal/machines/a%2Fb/7/start", "/portal/machines/a%2Fb/7"}, 3: {"/portal/machines/a/7/disks/1/grow", "/portal/machines/a/7"}, 4: {"/portal/machines/new/now", "/portal/machines"}} {
		if got := a.above(&a.pages[i], want[0]); got != want[1] {
			t.Errorf("above %s is %s, want %s", want[0], got, want[1])
		}
	}
	if got := address("a/b", "ü ?"); got != "/portal/a%2Fb/%C3%BC%20%3F" {
		t.Errorf("an address: %s", got)
	}
}
