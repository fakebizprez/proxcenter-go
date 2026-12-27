package portal

import (
	"cmp"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/a-h/templ"
)

// home is the address of the first page.
const home = "/portal"

// area is a part of the portal, see the comment of the package.
type area struct {
	// path is the first part of its address, such as "public-ips". An area can lie
	// below another one, as "machines/new" does. It belongs to its entry in the menu
	// then.
	path  string
	title string // in the menu, in the tab, and for the way back
	menu  menu   // the group it stands in. Without one it is not in the menu.
	order int    // smaller ones come first in their group

	// needs is the right that its routes ask for. It only decides what shows: the
	// menu and the parts on other pages. The routes check it themselves. A role
	// that holds for the open virtual datacenter alone is enough, unless wide says
	// that the routes ask for the whole connection or for a node.
	needs string
	wide  bool
	in    tenants
	when  func(*visit) bool // what else has to be so, such as a switch of the tenant

	// open lets in people who are not signed in. Their pages have no menu, and
	// v.title is the heading.
	open bool

	pages []page
	words map[string]words
	// lost says what to do when nobody knows whether a change was made. Without it,
	// that is to look at the area itself. See also problem.lost.
	lost string

	// These are parts on pages of others: on that of one machine, and on the
	// first one. They may ask what any page of the area asks, and asks besides.
	machine  func(*visit, guest) templ.Component
	overview func(*visit) templ.Component
	asks     []string
}

// page is one address of an area.
type page struct {
	// at is the rest of the address. A parameter is a whole part of it, such as
	// "{vdc}/{ip}/attach", and v.param returns it. {vdc} opens that virtual
	// datacenter, so that v.vdc is the one the page is about, and {connection} the
	// one on that cluster. Two pages may fit the same address only when one of them
	// is the more exact one.
	at string
	// show makes the page. Without it the address only takes what a button sends,
	// and whoever opens it gets to the page above.
	show func(*visit) templ.Component
	// send does what a form or a button on any page sent here.
	send func(*visit) templ.Component
	// asks are the routes that show and send may ask, as the list of routes names
	// them: "POST /api/v1/vdcs/{id}/public-ips/{ipId}/attach".
	asks []string
	// usage says that it shows or checks what the virtual datacenters use. Only then is
	// that counted anew, because it asks the cluster about each of their machines.
	usage bool
}

// menu is a group of the menu, by its title.
type menu string

const (
	first    menu = "first" // it shows without a title
	compute  menu = "Compute"
	network  menu = "Network"
	services menu = "Services"
	ofTenant menu = "Tenant" // not “Account”, which is that of the person
)

var groups = []menu{first, compute, network, services, ofTenant}

// tenants says who has an area.
type tenants int

const (
	withVDCs   tenants = iota // tenants with virtual datacenters
	customers                 // also those with clusters of their own
	everywhere                // also the provider
)

// guest is the machine that a part on its page is about.
type guest struct {
	Connection, Kind, Node, ID string // Kind is qemu or lxc, and ID its number
	Name, Status               string
}

var areas []area

// add registers an area. Call it from init.
func add(a area) { areas = append(areas, a) }

// value is a parameter in a pattern.
var value = regexp.MustCompile(`\{[^}]*\}`)

// ready checks an area and brings its routes into the form that questions have.
// A mistake ends the server at its start.
func (a area) ready() *area {
	wrong := func(format string, about ...any) {
		panic(fmt.Sprintf("portal: the area %q %s", a.path, fmt.Sprintf(format, about...)))
	}
	if a.title == "" {
		wrong("has no title")
	}
	if a.menu != "" && !slices.Contains(groups, a.menu) {
		wrong("is in the group %q, which is not there", a.menu)
	}
	if a.menu != "" && !slices.ContainsFunc(a.pages, func(g page) bool { return g.at == "" && g.show != nil }) {
		wrong("is in the menu and has no page at its own address")
	}
	routes := func(all []string) []string {
		asks := make([]string, len(all))
		for i, route := range all {
			if method, path, _ := strings.Cut(route, " "); method == "" || !strings.HasPrefix(path, "/api/") {
				wrong("asks %q, which is no route", route)
			}
			asks[i] = value.ReplaceAllString(route, "{}")
		}
		return asks
	}
	a.asks = routes(a.asks)
	a.pages = slices.Clone(a.pages)
	for i, g := range a.pages {
		if g.show == nil && g.send == nil {
			wrong("has the page %q, which does nothing", g.at)
		}
		a.pages[i].asks = routes(g.asks)
	}
	return &a
}

// address is where the area begins.
func (a *area) address() string {
	if a.path == "" {
		return home
	}
	return home + "/" + a.path
}

func (a *area) pattern(g *page) string {
	if g.at == "" {
		return a.address()
	}
	return a.address() + "/" + g.at
}

// everything are the routes that any of its pages may ask, and its parts.
func (a *area) everything() (asks []string) {
	asks = slices.Clone(a.asks)
	for _, g := range a.pages {
		asks = append(asks, g.asks...)
	}
	return asks
}

// above returns the address of the nearest page that shows something, from the
// address of one that does not.
func (a *area) above(g *page, path string) string {
	best := 0
	parts := strings.Split(g.at, "/")
	for _, other := range a.pages {
		if n := len(strings.Split(other.at, "/")); other.show != nil && other.at != "" && n > best && n < len(parts) && slices.Equal(strings.Split(other.at, "/"), parts[:n]) {
			best = n
		}
	}
	here := strings.Split(path, "/")
	return strings.Join(here[:min(len(here), strings.Count(a.address(), "/")+1+best)], "/")
}

// address is the address of a page below /portal. Each part is escaped, also
// one with a slash in it.
func address(parts ...string) string {
	out := home
	for _, part := range parts {
		out += "/" + url.PathEscape(part)
	}
	return out
}

// sorted returns the areas in the order of the menu.
func (p *portal) sorted() []*area {
	return slices.SortedStableFunc(slices.Values(p.areas), func(a, b *area) int {
		return cmp.Or(cmp.Compare(slices.Index(groups, a.menu), slices.Index(groups, b.menu)), cmp.Compare(a.order, b.order), cmp.Compare(a.title, b.title))
	})
}

// Pages returns the address of every page that shows something to people who are
// signed in, for the test that has tried each of them in every role.
func Pages() (all []string) {
	for _, a := range areas {
		for i := range a.pages {
			if g := &a.pages[i]; !a.open && g.show != nil {
				all = append(all, a.pattern(g))
			}
		}
	}
	return all
}

// Asks returns every route that a page may ask, for the test that all of them
// are there. Values are written as {}.
func Asks() []string {
	all := slices.Clone(everyPage)
	for _, a := range areas {
		all = append(all, a.ready().everything()...)
	}
	slices.Sort(all)
	return slices.Compact(all)
}
