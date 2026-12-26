package portal

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
	tenancy "github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// everyPage are the routes that the frame around a page asks.
var everyPage = []string{
	"GET /api/auth/session", "GET /api/v1/auth/me/tenants", "GET /api/v1/rbac/effective", "GET /api/v1/vdcs",
	"GET /api/v1/settings/branding/public", "GET /api/v1/broadcasts/active",
}

// who is what a page knows about its visitor.
type who struct {
	person  person
	tenant  tenant   // where they work now
	tenants []tenant // where they may work
	guest   bool     // a super admin of the provider who entered this tenant

	// vdc is the virtual datacenter that is open. It is empty in a tenant without
	// any, and for who may see none.
	vdc    vdc
	vdcs   []vdc
	off    []vdc    // those that the provider switched off, for their names
	noVDCs *problem // why they could not be read

	rights authz.Grants

	brand  ui.Brand
	line   string    // of the provider, for a page without a menu
	help   []ui.Link // and where it helps
	banner []string  // what it tells everybody
}

type person struct {
	ID, Email, Name string
	AuthProvider    string
	MustEnroll2FA   bool
}

// session is what the server says about who is signed in.
type session struct{ User *person }

type tenant struct {
	ID, Name       string
	OperatingModel string
	APISelfService bool // it may make keys for the API
	CostsShown     bool // it sees what its virtual datacenters cost
}

func (t tenant) isProvider() bool { return t.ID == authz.DefaultTenant }

// ownsClusters is a tenant with clusters of its own instead of virtual
// datacenters.
func (t tenant) ownsClusters() bool { return t.OperatingModel == "msp" }

// vdc is a virtual datacenter. Areas add what they need of the route
// /api/v1/vdcs.
type vdc struct {
	ID, Name   string
	Connection string `json:"connectionId"`
	Pool       string `json:"pvePoolName"`
	Nodes      []string
	Storages   []string
	Networks   []vdcNetwork                     `json:"vnets"`
	Shared     []struct{ Bridge, Label string } `json:"sharedBridges"`
	Backups    []vault                          `json:"pbsBindings"` // see backups.go
	Enabled    bool
	Offers     []string // what else the provider has opened for it, such as "dns"
	Quota      struct{ MaxVCPUs, MaxRAMMB, MaxStorageMB, MaxVMs, MaxVNets, MaxBackups *float64 }
	Usage      *struct {
		UsedVCPUs, UsedRAMMB, UsedStorageMB, UsedVMs, UsedBackups float64
		UsedStorageByStorage                                      map[string]float64
		LastSyncedAt                                              time.Time
	}
	room // for new machines

	// What networks can be made, see networks.go.
	Zone       string      `json:"sdnZoneName"`
	SharedZone string      `json:"evpnZoneId"`
	Edge       string      `json:"edgeModel"`
	VLANs      []vlanRange `json:"vlanPools"`
}

// vdcNetwork is a network of a virtual datacenter. Machines know it by Key.
type vdcNetwork struct {
	ID     string
	Key    string `json:"pveName"`
	Name   string `json:"displayName"`
	Subnet *struct {
		CIDR, Gateway string
		DNSServers    []string
		IPAMEnabled   bool
	}
}

// cookie is the value of the cookie from which the routes know the open one.
func (d vdc) cookie() string { return url.PathEscape(d.ID) }

// enter finds out who is there, where they work and what they may use. It returns
// true when the page ends with what it returns.
func (v *visit) enter() (instead templ.Component, stop bool) {
	var (
		f                                      = &visit{v.journey, v.area, everyPage}
		signed                                 session
		mine                                   membership
		held                                   data[rightsHeld]
		all                                    data[[]vdc]
		banners                                data[[]struct{ Message string }]
		noSession, noTenants, noRights, noVDCs *problem
	)
	places := get("/api/v1/vdcs")
	if !v.page.usage {
		places = places.where("usage", "stored")
	}
	atOnce(
		func() { signed, noSession = ask[session](f, get("/api/auth/session")) },
		func() { mine, noTenants = ask[membership](f, get("/api/v1/auth/me/tenants")) },
		func() { held, noRights = ask[data[rightsHeld]](f, get("/api/v1/rbac/effective")) },
		func() { all, noVDCs = ask[data[[]vdc]](f, places) },
		func() { banners, _ = ask[data[[]struct{ Message string }]](f, get("/api/v1/broadcasts/active")) },
		func() { v.lookUp() },
	)
	if noSession == nil && signed.User == nil {
		v.stop = &problem{kind: asSignIn, status: http.StatusUnauthorized, sure: true}
		return nil, true
	}
	if noSession == nil && signed.User.MustEnroll2FA {
		v.stop = &problem{kind: asFactor, status: http.StatusForbidden, sure: true}
		return nil, true
	}
	if v.stop != nil { // the session has ended since
		return nil, true
	}
	alone := func(no *problem) (templ.Component, bool) {
		v.alone = true
		return v.failed(no), true
	}
	if noSession != nil {
		return alone(noSession)
	}
	v.person = *signed.User
	v.cameBack()
	if noTenants != nil {
		return alone(noTenants)
	}
	i := slices.IndexFunc(mine.Data, func(t tenant) bool { return t.ID == mine.Current })
	if i < 0 {
		v.alone, v.status, v.title = true, http.StatusForbidden, "Your account belongs to no tenant"
		return noTenantPage(v), true
	}
	if noRights != nil {
		return alone(noRights)
	}
	v.tenant, v.tenants = mine.Data[i], mine.Data
	v.rights = held.Data.grants()
	v.guest = held.Data.SuperAdmin && !v.tenant.isProvider()
	for _, b := range banners.Data {
		v.banner = append(v.banner, b.Message)
	}
	for _, d := range all.Data {
		if d.Enabled {
			v.vdcs = append(v.vdcs, d)
		} else {
			v.off = append(v.off, d)
		}
	}
	if noVDCs != nil && noVDCs.status != http.StatusForbidden { // who may see none has none
		v.noVDCs = noVDCs
	}
	return v.place()
}

// place opens a virtual datacenter, and keeps out of a page what does not belong
// to it.
func (v *visit) place() (instead templ.Component, stop bool) {
	named, onCluster := strings.Contains(v.page.at, "{vdc}"), strings.Contains(v.page.at, "{connection}")
	find := func(id string) int { return slices.IndexFunc(v.vdcs, func(d vdc) bool { return d.ID == id }) }
	i := find(v.param("vdc"))
	if made := v.madeFor(); !named && made != "" {
		// Nothing takes the place of one that is gone, except where a form is about none.
		i, named = find(made), v.form == nil || v.area.in == withVDCs
	}
	if !named && i < 0 {
		chosen, _ := url.PathUnescape(v.cookie(tenancy.ContextCookie))
		i = find(chosen)
	}
	if onCluster { // a tenant has one virtual datacenter on a cluster at most
		named = true
		i = slices.IndexFunc(v.vdcs, func(d vdc) bool { return d.Connection == v.param("connection") })
	}
	if len(v.vdcs) > 0 {
		v.vdc = v.vdcs[max(i, 0)]
	}
	if v.form.Has("person") && v.form.Get("person") != v.person.ID {
		v.status, v.title = http.StatusConflict, "This form belongs to somebody else"
		return otherPersonPage(v), true
	}
	// A form of another tenant is about none of the things here.
	if v.form != nil && v.form.Get("tenant") != v.tenant.ID {
		v.status, v.title = http.StatusConflict, "This form belongs to another tenant"
		return v.formOfAnother(v.form.Get("tenant")), true
	}
	if len(v.vdcs) > 1 && v.cookie(tenancy.ContextCookie) != v.vdc.cookie() && (i >= 0 || !named) {
		v.setCookie(tenancy.ContextCookie, v.vdc.cookie(), "/", 0)
	}
	switch {
	case v.area.in == withVDCs && (v.tenant.isProvider() || v.tenant.ownsClusters()), v.area.in == customers && v.tenant.isProvider():
		return v.goTo(home), true
	case v.area.in == withVDCs && v.noVDCs != nil:
		return v.failed(v.noVDCs), true
	case v.area.in == withVDCs && len(v.vdcs) == 0:
		v.status = http.StatusNotFound
		return noVDCPage(v), true
	case named && i < 0:
		return v.failed(&problem{status: http.StatusNotFound, say: "This is gone, or it is not yours.", link: v.back()}), true
	}
	return nil, false
}

// madeFor is the virtual datacenter that was open when the form was made that was
// sent, or the page that the script reads again. Another tab can have opened another
// one since.
func (v *visit) madeFor() string {
	if v.form != nil {
		return v.form.Get("in")
	}
	if !v.live() {
		return ""
	}
	in, _ := url.PathUnescape(v.r.Header.Get("X-Portal-In"))
	return in
}

func (v *visit) formOfAnother(id string) templ.Component {
	var from tenant
	if i := slices.IndexFunc(v.tenants, func(t tenant) bool { return t.ID == id }); i >= 0 {
		from = v.tenants[i]
	}
	return otherTenantPage(v, from)
}

// membership is where somebody may work.
type membership struct {
	Data    []tenant
	Current string `json:"currentTenantId"`
}

// rightsHeld are the rights of somebody in the tenant where they work now, each
// with where it holds.
type rightsHeld struct {
	SuperAdmin bool `json:"is_super_admin"`
	Details    []struct {
		Name   string
		Scope  string  `json:"scope_type"`
		Target *string `json:"scope_target"`
	} `json:"permission_details"`
}

// grants are the rights in the form in which the routes check them.
func (h rightsHeld) grants() (g authz.Grants) {
	if h.SuperAdmin {
		return authz.SuperAdmin()
	}
	for _, d := range h.Details {
		target := ""
		if d.Target != nil {
			target = *d.Target
		}
		g.Add(authz.Scope{Type: d.Scope, Target: target}, d.Name)
	}
	return g
}

// may reports whether somebody holds a right in the open virtual datacenter. It is
// only for what a page offers: the route decides. Rights of administration count
// only over the whole tenant.
func (v *visit) may(right string) bool {
	if strings.HasPrefix(right, "admin.") {
		return v.rights.CanGlobally(right)
	}
	return v.rights.Can(right, authz.Resource{Kind: authz.KindConnection, ID: v.vdc.Connection, Pool: v.vdc.Pool})
}

// mayWide is may for routes that ask for the right on the connection or on a node,
// as those for networks and new machines do. A role that holds for one virtual
// datacenter is not enough there.
func (v *visit) mayWide(right string) bool {
	return v.rights.Can(right, authz.Connection(v.vdc.Connection)) ||
		slices.ContainsFunc(v.vdc.Nodes, func(node string) bool { return v.rights.Can(right, authz.Node(v.vdc.Connection, node)) })
}

// shows reports whether an area is there for the visitor.
func (a *area) shows(v *visit) bool {
	switch {
	case a.open:
		return false
	case a.in == withVDCs && v.vdc.ID == "", a.in == customers && v.tenant.isProvider():
		return false
	case a.needs != "" && a.wide && !v.mayWide(a.needs), a.needs != "" && !a.wide && !v.may(a.needs):
		return false
	}
	return a.when == nil || a.when(v)
}

// lookUp reads how the provider presents the portal. Without an answer it looks
// as it does without settings.
func (v *visit) lookUp() {
	b, no := ask[struct{ AppName, LogoURL, LoginLogoURL, FaviconURL, PrimaryColor, LoginTagline, DocsURL, SupportURL string }](&visit{v.journey, v.area, everyPage}, get("/api/v1/settings/branding/public"))
	if no != nil {
		return
	}
	v.brand = ui.Brand{Name: b.AppName, Logo: b.LogoURL, Icon: b.FaviconURL, Color: b.PrimaryColor}
	v.line = b.LoginTagline
	if v.alone && b.LoginLogoURL != "" {
		v.brand.Logo = b.LoginLogoURL
	}
	v.help = nil
	for _, link := range []ui.Link{{Word: "Documentation", To: b.DocsURL}, {Word: "Support", To: b.SupportURL}} {
		if u, err := url.Parse(link.To); err == nil && slices.Contains([]string{"https", "http", "mailto"}, u.Scheme) {
			v.help = append(v.help, link)
		}
	}
}

func (v *visit) frame() ui.Frame {
	f := ui.Frame{Title: v.title, Brand: v.brand, Look: v.look(), Home: home, Here: v.entry().address(), Tenant: v.tenant.Name, Account: address("account"), Person: v.person.Email}
	for _, a := range v.p.sorted() {
		if a.menu == "" || !a.shows(v) {
			continue
		}
		title := string(a.menu)
		if a.menu == first {
			title = ""
		}
		if len(f.Menu) == 0 || f.Menu[len(f.Menu)-1].Title != title {
			f.Menu = append(f.Menu, ui.Group{Title: title})
		}
		group := &f.Menu[len(f.Menu)-1]
		group.Links = append(group.Links, ui.Link{Word: a.title, To: a.address()})
	}
	if len(v.help) > 0 {
		f.Menu = append(f.Menu, ui.Group{Title: "Help", Links: v.help})
	}
	f.Places = ui.Places{Post: v.sends(address("vdc"), ui.Value{Name: "to", Value: v.area.address()}), Here: v.vdc.ID}
	for _, d := range v.vdcs {
		f.Places.List = append(f.Places.List, ui.Option{Value: d.ID, Word: d.Name})
	}
	return f
}

// entry is the area whose place in the menu this page belongs to: that of the
// machines for "machines/new", and mostly its own.
func (v *visit) entry() *area {
	for _, a := range v.p.areas {
		if a.path != "" && strings.HasPrefix(v.area.path, a.path+"/") {
			return a
		}
	}
	return v.area
}

// back leads to the page above this one.
func (v *visit) back() ui.Link { return ui.Link{Word: v.entry().title, To: v.entry().address()} }

// leaveFor leads to the sign-in or to the second factor, and from there back.
func (v *visit) leaveFor(no *problem) {
	where, query := "sign-in", []string(nil)
	if here := v.here(); here != home {
		query = append(query, "to="+url.QueryEscape(here))
	}
	if no.kind == asFactor {
		where = "second-factor"
	} else if v.r.Method == http.MethodPost {
		v.note(ui.Note{Kind: ui.Care, Title: "You were signed out.", Text: v.unchanged(no)})
		query = append(query, "stay=1") // see askSignIn
	}
	if v.to = address(where); len(query) > 0 {
		v.to += "?" + strings.Join(query, "&")
	}
}

// partsOfMachine are what other areas add to the page of a machine.
func (v *visit) partsOfMachine(g guest) templ.Component {
	return v.parts(func(a *area) func(*visit) templ.Component {
		if a.machine == nil {
			return nil
		}
		return func(v *visit) templ.Component { return a.machine(v, g) }
	})
}

// parts makes what other areas add to a page, all at once and in the order of the
// menu. One that breaks does not take the page with it.
func (v *visit) parts(of func(*area) func(*visit) templ.Component) templ.Component {
	var (
		made []templ.Component
		work []func()
	)
	for _, a := range v.p.sorted() {
		show := of(a)
		if show == nil || !a.shows(v) {
			continue
		}
		i := len(made)
		made = append(made, &problem{say: "This could not be shown.", do: "It belongs to “" + a.title + "”."})
		work = append(work, func() {
			defer func() {
				if p := recover(); p != nil {
					v.p.log.Error("a part of a page broke", "area", a.path, "panic", p)
				}
			}()
			made[i] = show(&visit{v.journey, a, a.everything()})
		})
	}
	atOnce(work...)
	return templ.Join(slices.DeleteFunc(made, func(c templ.Component) bool { return c == nil })...)
}

// lookCookie remembers a choice between light and dark.
const lookCookie = "pc_portal_look"

func (v *visit) look() ui.Look { return ui.Look(v.cookie(lookCookie)) }
