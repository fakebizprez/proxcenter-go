// Package portal is the web interface for the people of a tenant, see
// docs/portal.md. The server makes the pages itself. The parts they are built
// from are in ui, and the files they need in static.
//
// The portal has no rights, no rules and no data of its own. Each page asks
// routes of the API with the cookie of the visitor, so every check, limit and
// audit row is that of the route.
//
// # Adding pages
//
// An area is a part of the portal, such as public addresses. It owns the first
// part of its path and is three files: publicips.go, publicips.templ and
// publicips_test.go. Nobody edits a list.
//
//	func init() {
//		add(area{
//			path: "public-ips", title: "Public addresses", menu: network, order: 30,
//			needs: "publicip.view", // only for the menu
//			pages: []page{
//				{show: publicIPs, asks: []string{"GET /api/v1/vdcs/{id}/public-ips"}},
//				{at: "{vdc}/{ip}/attach", show: askAttach, send: attach, asks: []string{
//					"GET /api/v1/vdcs/{id}/public-ips/{ipId}/plan",
//					"POST /api/v1/vdcs/{id}/public-ips/{ipId}/attach"}},
//			},
//			words: map[string]words{"PUBLIC_ADDRESS": {say: "This machine has a public address.", do: "Take it off first."}},
//		})
//	}
//
// A page that shows something asks its routes, and says in the place of what
// could not be read why:
//
//	func publicIPs(v *visit) templ.Component {
//		list, no := ask[data[[]address]](v, get("/api/v1/vdcs/", v.vdc.ID, "/public-ips"))
//		return publicIPsPage(v, list.Data, no)
//	}
//
//	templ publicIPsPage(v *visit, list []address, no *problem) {
//		@ui.Head{Title: "Public addresses"}
//		if no != nil {
//			@no
//		} else {
//			@ui.Table{Columns: …, Rows: addressRows(v, list)}
//		}
//	}
//
// The frame with the menu is around it already. When a page is about one thing
// that is not there, it returns v.failed(no) instead, and is that answer.
//
// A page with a form has two functions. show makes it, and send does what was
// sent. After a refusal, again shows the form as it was typed, or what the answer
// asks for in its place, such as a question. After a success, done leads to a
// page and says there what was started.
//
//	templ attachPage(v *visit, p plan) {
//		@ui.Head{Title: "Attach " + v.param("ip"), Back: ui.Link{Word: "Public addresses", To: address("public-ips")}}
//		@ui.Form{Post: v.sends(ui.Value{Name: "seen", Value: p.Seen}), Wrong: v.wrong(), Do: ui.Button{Word: "Attach"}}.With() {
//			@v.field(ui.Field{Name: "vmid", Label: "Machine", Options: p.machines()})
//		}
//	}
//
//	func attach(v *visit) templ.Component {
//		_, no := ask[none](v, post("/api/v1/vdcs/", v.vdc.ID, "/public-ips/", v.param("ip"), "/attach").
//			with(map[string]any{"vmid": v.number("vmid"), "seen": v.typed("seen")}))
//		if no != nil {
//			return v.again(no)
//		}
//		return v.done(address("public-ips"), "The address is being attached.", "It takes about a minute.")
//	}
//
// The rest is in the comments of these types: area and page say what there is to
// register, question how a route is asked, visit what a page knows, problem what
// becomes of a refusal, and words how an area words its own. The package
// portaltest runs the whole server for the test of an area.
package portal

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
)

// Register adds the pages and the files.
func Register(k *api.Kit) {
	files(k)
	newPortal(k, areas).register(k)
}

func files(k *api.Kit) {
	file := func(path string, serve func(*api.Call)) {
		k.Path(path, map[string]api.Route{"GET": {Public: "the page for signing in needs it", NoKeys: true, Do: func(c *api.Call) error {
			guard(c.W.Header())
			serve(c)
			return nil
		}}})
	}
	file(static.Folder+"{version}/{file...}", func(c *api.Call) { static.Serve(c.W, c.R, c.Param("version"), c.Param("file")) })
	file(static.ColorFolder+"{file}", func(c *api.Call) { static.ServeColor(c.W, c.R, c.Param("file")) })
}

// portal answers the pages. It keeps three functions of the server and nothing
// else of it, so no page has a way to the database or to a cluster.
type portal struct {
	ask    func(context.Context, *http.Request, api.Question) *api.Answered
	seal   func(purpose string, claims map[string]any, life time.Duration) (string, error)
	unseal func(purpose, token string) (map[string]any, error)
	log    *slog.Logger
	areas  []*area
	public string // the address of the server in its settings
	told   told

	// How long a page waits for a route that reads, and for one that changes
	// something. An apply of networks takes up to two minutes.
	reading, changing time.Duration
}

func newPortal(k *api.Kit, areas []area) *portal {
	p := &portal{
		ask: k.Ask, seal: k.Sessions.Seal, unseal: k.Sessions.Unseal, log: k.Log, public: k.Getenv("NEXTAUTH_URL"),
		reading: 30 * time.Second, changing: 3 * time.Minute,
	}
	for _, a := range areas {
		p.areas = append(p.areas, a.ready())
	}
	return p
}

func (p *portal) register(k *api.Kit) {
	for _, a := range p.areas {
		for i := range a.pages {
			g := &a.pages[i]
			do := func(c *api.Call) error { return p.serve(c.W, c.R, a, g) }
			const why = "the page finds out itself who is there"
			routes := map[string]api.Route{"GET": {Public: why, NoKeys: true, Do: do}}
			if g.send != nil {
				routes["POST"] = api.Route{Public: why, NoKeys: true, NoAudit: "each route that the page asks writes its own row", Do: do}
			}
			k.Path(a.pattern(g), routes)
		}
	}
}

// policy is what a browser may do on a page. There is no exception for scripts
// or styles inside of one.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// guard sets the headers of everything the portal answers. They are stricter
// than those of the API.
func guard(h http.Header) {
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Frame-Options", "DENY")
	// With no-referrer a browser sends "Origin: null" with a form, and the
	// server refuses that over plain HTTP.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}
