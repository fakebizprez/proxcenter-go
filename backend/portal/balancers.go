package portal

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// Load balancers, see docs/load-balancers.md. This file has the list, the page of one, and
// what is done with all of it. balancers_ports.go has the forms for new ones and for their
// ports, and balancers_certificates.go the certificates.

// changeBalancers is the right to make, change and delete them.
const changeBalancers = "balancer.manage"

const (
	balancersRoute    = "/api/v1/vdcs/{id}/balancers"
	balancerRoute     = balancersRoute + "/{balancer}"
	certificatesRoute = "/api/v1/vdcs/{id}/balancer-certificates"
	certificateRoute  = certificatesRoute + "/{certificate}"
)

var toBalancers = ui.Link{Word: "Load balancers", To: address("balancers")}

func init() {
	const (
		all, one, certificates = "GET " + balancersRoute, "GET " + balancerRoute, "GET " + certificatesRoute
		machines, addresses    = "GET /api/v1/vms", "GET /api/v1/vdcs/{id}/public-ips"
		at, paper              = "{vdc}/balancers/{balancer}", "{vdc}/certificates"
	)
	change := []string{one, certificates, machines, "PUT " + balancerRoute}
	add(area{path: "balancers", title: toBalancers.Word, menu: network, order: 40, needs: "balancer.view",
		when: (*visit).offersBalancers,
		pages: []page{
			{show: showBalancers, asks: []string{all}},
			{at: "{vdc}/new", show: askBalancer, send: orderBalancer, asks: []string{all, certificates, machines, addresses, "POST " + balancersRoute}},
			{at: at, show: showBalancer, asks: []string{one, certificates, one + "/health"}},
			{at: at + "/name", show: askBalancerName, send: renameBalancer, asks: change},
			{at: at + "/ports/new", show: askNewPort, send: addPort, asks: change},
			{at: at + "/ports/{port}", show: askPort, send: changePort, asks: change},
			{at: at + "/ports/{port}/delete", show: askPortGone, send: closePort, asks: change},
			{at: at + "/renew", show: askRenewBalancer, send: renewBalancer, asks: []string{one, all, "POST " + balancerRoute + "/renew"}},
			{at: at + "/continue", send: continueBalancer, asks: []string{one, "POST " + balancerRoute + "/continue"}},
			{at: at + "/delete", show: askBalancerGone, send: deleteBalancer, asks: []string{one, "DELETE " + balancerRoute}},
			{at: paper, show: showCertificates, asks: []string{certificates}},
			{at: paper + "/new", show: askCertificate, send: bringCertificate, asks: []string{"POST " + certificatesRoute}},
			{at: paper + "/{certificate}", show: askCertificateChange, send: changeCertificate, asks: []string{certificates, "PUT " + certificateRoute}},
			{at: paper + "/{certificate}/delete", show: askCertificateGone, send: deleteCertificate, asks: []string{certificates, "DELETE " + certificateRoute}},
		},
		words: balancerWords})
}

// offersBalancers reports whether the provider offers load balancers here, or some are left.
func (v *visit) offersBalancers() bool { return slices.Contains(v.vdc.Offers, "balancers") }

// balancerWords are for the codes of backend/balancers and of the public addresses that they
// take. TestBalancersAreWorded finds one that is missing.
var balancerWords = map[string]words{
	"NAME_TAKEN":           {say: "There is one of this name already.", sure: true, field: "name"},
	"CHANGED":              {say: "Somebody changed this load balancer meanwhile.", do: "Look at it again, and send the form once more.", sure: true, kind: asChanged},
	"BUSY":                 {say: "Work on this load balancer still goes on.", do: "Wait for its end.", sure: true, kind: asPaused},
	"DELETING":             {say: "This load balancer is being deleted.", sure: true, kind: asPage, link: toBalancers},
	"NOT_MADE":             {say: "This load balancer never served, so it cannot be changed yet.", do: "Let its making go on first, or delete it.", sure: true, kind: asPage, link: toBalancers},
	"NOTHING_TO_CONTINUE":  {say: "No work on this load balancer has stopped.", do: "Look at it again.", sure: true, kind: asPage, link: toBalancers},
	"NOT_OFFERED":          {say: "The provider makes no new load balancers here.", do: "Ask the provider.", sure: true, kind: asPage, link: toBalancers},
	"NOT_READY":            {say: "There is no place for a load balancer at the moment.", do: "Ask the provider.", sure: true, kind: asPaused},
	"CLUSTER_AWAY":         {say: "The cluster does not answer.", do: "Try again later.", sure: true, kind: asPaused},
	"CLUSTER_FIREWALL_OFF": {say: "The firewall of the whole cluster is off, so nothing would protect a load balancer.", do: "Only the provider can switch it on.", sure: true, kind: asPage, link: toBalancers},
	"BALANCER_LIMIT":       {say: "You have as many load balancers here as you may have.", do: "Delete one, or ask the provider for more.", sure: true, kind: asPage, link: toBalancers},
	"PUBLIC_IP_NONE_LEFT":  {say: "There is no public address left here.", do: "Choose another one, or ask the provider.", sure: true, field: "address"},
	"PUBLIC_IP_NOT_FREE":   {say: "This address is not free any more.", do: "Choose another one.", sure: true, field: "address"},
	"PUBLIC_IP_ON_GUEST":   {say: "A machine has this address.", do: "Take it off there first, or choose another one.", sure: true, field: "address"},
	"PUBLIC_IP_OWNED":      {say: "Something else uses this address.", do: "Choose another one.", sure: true, field: "address"},
	"PUBLIC_IP_LIMIT":      {say: "You have as many public addresses as you may have here.", do: "Choose one that you have already, or ask the provider for more.", sure: true, field: "address"},
	"PUBLIC_IP_PAUSED":     {say: "No public address can be taken at the moment.", do: "Ask the provider.", sure: true, kind: asPaused},
	"CERTIFICATE_LIMIT":    {say: "There are as many certificates here as there may be.", do: "Delete one that nobody uses.", sure: true},
	"IN_USE":               {sure: true},
}

// balancer is one as the route shows it. Its machines belong to the provider, so nothing
// here names one.
type balancer struct {
	ID, Name, Note string
	Version        int
	State, Problem string
	Public         struct{ ID, Address string } `json:"publicAddress"`
	Network        balancerNetwork
	Private        []string `json:"privateAddresses"`
	Size           string
	Machines       int
	Serving        int
	SameHost       bool
	Newer          bool
	Checked        time.Time `json:"checkedAt"`
	Work           *balancerWork
	Ports          []balancerPort                    `json:"listeners"`
	Change         *struct{ Before, After []string } // for a question with other ports
}

type balancerNetwork struct{ ID, Name, CIDR string }

// balancerWork is the last work on one.
type balancerWork struct {
	Title, Status string
	CanContinue   bool
	Steps         []struct{ Title, Status string }
}

// balancerPort is a listener. What the route showed goes back to it with a change.
type balancerPort struct {
	ID            string           `json:"id"`
	Port          int              `json:"port"`
	Protocol      string           `json:"protocol"`
	Certificates  []string         `json:"certificates"`
	Redirect      bool             `json:"redirect"`
	Sources       []string         `json:"sources"`
	Limit         int              `json:"limit"`
	IdleSeconds   int              `json:"idleSeconds"`
	Method        string           `json:"method"`
	ProxyProtocol bool             `json:"proxyProtocol"`
	Check         balancerCheck    `json:"check"`
	Targets       []balancerTarget `json:"targets"`
}

type balancerCheck struct {
	Type  string `json:"type"` // tcp for a connection, or http for a page
	Path  string `json:"path"`
	Host  string `json:"host"`
	Every int    `json:"every"`
	Fall  int    `json:"fall"`
	Rise  int    `json:"rise"`
}

type balancerTarget struct {
	ID      string `json:"id,omitempty"`
	VMID    int    `json:"vmid,omitempty"`
	Name    string `json:"name,omitempty"`
	Address string `json:"address,omitempty"`
	Port    int    `json:"port"`
	Weight  int    `json:"weight,omitempty"`
	State   string `json:"state,omitempty"`
	Why     string `json:"why,omitempty"`
}

// allBalancers is the list of a virtual datacenter, with what a new one can be.
type allBalancers struct {
	Balancers []balancer
	Limit     int
	Sizes     []balancerSize
	Networks  []balancerNetwork
	Offered   bool
	Why       string // it is not offered
	Price     *balancerPrice
	Order     *struct {
		Network string
		Public  string `json:"publicAddress"`
		Opens   []string
	}
}

type balancerSize struct {
	Name                                string
	Cores, MemoryMB, Connections, Units int
}

// balancerPrice is what a month costs. It is there only for who sees costs.
type balancerPrice struct {
	Unit     float64
	Address  *float64
	Currency string
}

func (p *balancerPrice) of(s balancerSize, machines int) string {
	if p == nil {
		return ""
	}
	return money(p.Unit*float64(s.Units*machines), p.Currency) + " a month"
}

func (a allBalancers) size(name string) balancerSize {
	i := slices.IndexFunc(a.Sizes, func(s balancerSize) bool { return s.Name == name })
	if i < 0 {
		return balancerSize{Name: name}
	}
	return a.Sizes[i]
}

func (v *visit) balancers(query ...string) (allBalancers, *problem) {
	answer, no := ask[data[allBalancers]](v, get("/api/v1/vdcs/", v.vdc.ID, "/balancers").where(query...))
	return answer.Data, no
}

// balancer returns the one that a page is about.
func (v *visit) balancer(query ...string) (balancer, *problem) {
	answer, no := ask[data[balancer]](v, get("/api/v1/vdcs/", v.vdc.ID, "/balancers/", v.param("balancer")).where(query...))
	return answer.Data, no
}

func (v *visit) balancerPath(rest ...string) []string {
	return append([]string{"/api/v1/vdcs/", v.vdc.ID, "/balancers/", v.param("balancer")}, rest...)
}

func (b balancer) at(v *visit, more ...string) string {
	return address(append([]string{"balancers", v.vdc.ID, "balancers", b.ID}, more...)...)
}

func (b balancer) link(v *visit, word string) ui.Link { return ui.Link{Word: word, To: b.at(v)} }

// onBalancer is for the pages behind the buttons on the page of one.
func (v *visit) onBalancer(title string, show func(balancer) templ.Component) templ.Component {
	if !v.may(changeBalancers) {
		return v.failed(v.lacks(changeBalancers))
	}
	b, no := v.balancer()
	if no != nil {
		return v.failed(no)
	}
	v.title = strings.ReplaceAll(title, "%s", b.Name)
	return show(b)
}

func (b balancer) state() templ.Component {
	switch b.State {
	case "serving":
		return ui.State(ui.On, "Serves")
	case "building":
		return ui.State(ui.Busy, "Is being made")
	case "changing":
		return ui.State(ui.Busy, "Is being changed")
	case "deleting":
		return ui.State(ui.Busy, "Is being deleted")
	case "degraded":
		return ui.State(ui.Care, "Serves, but not as it should")
	case "waiting":
		return ui.State(ui.Care, "Serves, without the last change")
	case "down":
		return ui.State(ui.Wrong, "Does not serve")
	case "failed":
		return ui.State(ui.Wrong, "Its work stopped")
	}
	return ui.State(ui.Care, "Not known at the moment")
}

func (b balancer) busy() bool {
	return b.State == "building" || b.State == "changing" || b.State == "deleting"
}

// stands reports whether it can be changed. One that never served can only be continued or
// deleted, and one that goes only be deleted.
func (b balancer) stands() bool { return !b.busy() && b.State != "failed" }

func (b balancer) goes() bool {
	return b.State == "deleting" || b.State == "failed" && b.Work != nil && b.Work.Title == "Delete the balancer"
}

// trouble is what is the matter with it, in the words of the route.
func (b balancer) trouble() ui.Note {
	kind := ui.Care
	if b.State == "down" || b.State == "failed" {
		kind = ui.Wrong
	}
	text := b.Problem
	if b.Work != nil { // it names the step as the route does
		for _, s := range b.Work.Steps {
			if says := balancerDeeds[b.Work.Title+": "+s.Title]; says != "" {
				text = strings.ReplaceAll(text, "“"+s.Title+"”", "“"+says+"”")
			}
		}
	}
	return ui.Note{Kind: kind, Title: text}
}

// balancerDeeds are the works on a balancer with their steps, as a person reads them. The
// route has short titles, which also stand in the log of the provider.
var balancerDeeds = map[string]string{
	"Make the balancer": "Make it", "Change the balancer": "Change it", "Renew the balancer": "Renew it", "Delete the balancer": "Delete it",
	"Make the balancer: Addresses": "Reserve two private addresses", "Make the balancer: Machines": "Make its machines", "Make the balancer: Start": "Start them", "Make the balancer: Configuration": "Tell them what to serve",
	"Change the balancer: Configuration": "Tell its machines what to serve", "Change the balancer: Clean up": "Close what nobody needs any more",
	"Renew the balancer: New machines": "Make new machines, which take over", "Renew the balancer: Old machines": "Delete the old ones",
	"Delete the balancer: Machines": "Delete its machines", "Delete the balancer: Addresses": "Give its addresses back",
}

func (w *balancerWork) title() string { return cmp.Or(balancerDeeds[w.Title], w.Title) }

func (w *balancerWork) steps() (out ui.Steps) {
	for _, s := range w.Steps {
		step := ui.Step{Is: ui.Wrong, Word: "Stopped", What: cmp.Or(balancerDeeds[w.Title+": "+s.Title], s.Title)}
		switch s.Status {
		case "waiting":
			step.Is, step.Word = ui.Off, "Waits"
		case "running":
			step.Is, step.Word = ui.Busy, "Runs"
		case "done":
			step.Is, step.Word = ui.On, "Done"
		}
		out = append(out, step)
	}
	return out
}

// over reports whether nothing of the work is of interest any more.
func (w *balancerWork) over() bool { return w == nil || w.Status == "done" }

func showBalancers(v *visit) templ.Component {
	all, no := v.balancers()
	if no != nil {
		return v.failed(no)
	}
	return balancersPage(v, all)
}

func showBalancer(v *visit) templ.Component {
	var noCheck *problem
	if v.query("check") != "" && !v.live() {
		_, noCheck = ask[none](v, get(v.balancerPath("/health")...))
	}
	var (
		b            balancer
		papers       []certificate
		no, noPapers *problem
	)
	atOnce(func() { b, no = v.balancer() }, func() { papers, noPapers = v.certificates() })
	if no != nil {
		return v.failed(no)
	}
	v.title = b.Name
	if noPapers != nil {
		papers = nil
	}
	return balancerPage(v, b, papers, noCheck)
}

// lately says where to look when nobody knows what became of a change of a balancer.
func (no *problem) lately(b balancer, v *visit) *problem { return no.lost(b.link(v, b.Name)) }

func askBalancerName(v *visit) templ.Component {
	return v.onBalancer("Name of %s", func(b balancer) templ.Component { return balancerNamePage(v, b) })
}

func renameBalancer(v *visit) templ.Component {
	return v.onBalancer("Name of %s", func(b balancer) templ.Component {
		name := strings.TrimSpace(v.typed("name"))
		_, no := ask[none](v, put(v.balancerPath()...).with(map[string]any{"version": v.number("version"), "name": name, "note": v.lines("note")}))
		if no != nil {
			return v.again(no.lately(b, v))
		}
		return v.done(b.at(v), "It is called "+name+".", "It served all the time.")
	})
}

func askRenewBalancer(v *visit) templ.Component {
	return v.onBalancer("Renew %s", func(b balancer) templ.Component {
		all, no := v.balancers()
		if no != nil {
			return v.failed(no)
		}
		return renewBalancerPage(v, b, all)
	})
}

func renewBalancer(v *visit) templ.Component {
	return v.onBalancer("Renew %s", func(b balancer) templ.Component {
		if _, no := ask[none](v, post(v.balancerPath("/renew")...).with(map[string]any{"size": v.typed("size"), "machines": v.number("machines")})); no != nil {
			return v.again(no.lately(b, v))
		}
		return v.done(b.at(v), b.Name+" gets new machines.", "This page follows the work. It goes on, also when you leave.")
	})
}

func continueBalancer(v *visit) templ.Component {
	return v.onBalancer("%s", func(b balancer) templ.Component {
		if _, no := ask[none](v, post(v.balancerPath("/continue")...)); no != nil {
			return v.again(no.lately(b, v))
		}
		return v.done(b.at(v), "The work goes on.", "This page follows it.")
	})
}

func askBalancerGone(v *visit) templ.Component {
	return v.onBalancer("Delete %s", func(b balancer) templ.Component { return balancerGonePage(v, b) })
}

func deleteBalancer(v *visit) templ.Component {
	return v.onBalancer("Delete %s", func(b balancer) templ.Component {
		if !v.named(b.Name) {
			return balancerGonePage(v, b)
		}
		if _, no := ask[none](v, del(v.balancerPath()...).where("name", b.Name)); no != nil {
			return v.again(no.lately(b, v))
		}
		return v.done(toBalancers.To, b.Name+" is being deleted.", "It is in the list until nothing of it is left.")
	})
}

// everybody is the network that everybody comes from.
const everybody = "0.0.0.0/0"

// from says who may come in.
func (p balancerPort) from() string {
	if slices.Contains(p.Sources, everybody) {
		return "everybody"
	}
	return listed(p.Sources)
}

var balancerProtocols = map[string]string{"http": "HTTP", "https": "HTTPS", "passthrough": "TLS that ends at the targets", "tcp": "TCP"}

func (p balancerPort) kind() string {
	if p.Redirect {
		return "Send to HTTPS"
	}
	return cmp.Or(balancerProtocols[p.Protocol], p.Protocol)
}

func (p balancerPort) title() string { return "Port " + strconv.Itoa(p.Port) }

func (p balancerPort) isUsual() bool {
	return p.Limit == 0 && p.IdleSeconds == usualPort.IdleSeconds && !p.ProxyProtocol
}

var balancerMethods = map[string]string{"roundrobin": "To one after the other", "leastconn": "To the one with the fewest connections", "source": "Each client always to the same one"}

func (c balancerCheck) words() string {
	what := "A connection"
	if c.Type == "http" {
		what = "The page " + c.Path
		if c.Host != "" {
			what += " of " + c.Host
		}
	}
	return what + ", every " + count(c.Every, "second") + ". Down after " + count(c.Fall, "failure") + ", up again after " + count(c.Rise, "answer") + "."
}

// besides are the settings that are seldom another one than usual.
func (p balancerPort) besides() string {
	var out []string
	if p.Limit > 0 {
		out = append(out, "At most "+grouped(strconv.Itoa(p.Limit))+" connections.")
	}
	if p.IdleSeconds != usualPort.IdleSeconds {
		out = append(out, "An idle connection ends after "+count(p.IdleSeconds, "second")+".")
	}
	if p.ProxyProtocol {
		out = append(out, "The targets get the address of the client in a PROXY header.")
	}
	return strings.Join(out, " ")
}

func (t balancerTarget) name() string {
	switch {
	case t.VMID == 0:
		return t.Address
	case t.Name == "":
		return "Machine " + strconv.Itoa(t.VMID)
	}
	return t.Name
}

// answering says how many targets answer, or nothing when there are none.
func (b balancer) answering() templ.Component {
	up, known, all := 0, 0, 0
	for _, p := range b.Ports {
		for _, t := range p.Targets {
			all++
			if t.State == "up" {
				up++
			}
			if t.State == "up" || t.State == "down" {
				known++
			}
		}
	}
	switch {
	case all == 0:
		return ui.Text("There are none")
	case known == 0:
		return ui.Unknown()
	}
	return ui.Text(strconv.Itoa(up) + " of " + strconv.Itoa(all))
}

// numbers are the ports of a balancer for the list.
func (b balancer) numbers() templ.Component {
	var out []string
	for _, p := range b.Ports {
		out = append(out, strconv.Itoa(p.Port))
	}
	return said(strings.Join(out, ", "))
}

// noBalancer is why a page cannot make one.
func (a allBalancers) noBalancer() *problem {
	switch {
	case !a.Offered:
		return &problem{status: http.StatusConflict, kind: asPage, say: "No load balancer can be made here now.", do: sentence(a.Why), sure: true, link: toBalancers}
	case len(a.Balancers) >= a.Limit:
		return &problem{status: http.StatusConflict, kind: asPage, say: "You have as many load balancers here as you may have.", do: "Delete one, or ask the provider for more.", sure: true, link: toBalancers}
	}
	return nil
}
