package portal

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
	"golang.org/x/net/publicsuffix"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The domains that a tenant has on the name servers of the provider, see
// docs/tenant-dns.md. Its routes call them zones. The records are in records.go.

const (
	zonesRoute = "/api/v1/vdcs/{id}/dns/zones"
	zoneRoute  = zonesRoute + "/{zoneId}"
	setsRoute  = zoneRoute + "/records"
	setRoute   = setsRoute + "/{type}/{name}"

	changeDNS = "dns.manage"
)

func init() {
	one := "GET " + zoneRoute
	add(area{path: "dns", title: "DNS", menu: network, order: 50, needs: "dns.view", when: func(v *visit) bool { return slices.Contains(v.vdc.Offers, "dns") },
		pages: append([]page{
			{show: domains, asks: []string{"GET " + zonesRoute}},
			{at: "{vdc}/new", show: askDomain, send: makeDomain, asks: []string{"GET " + zonesRoute, "POST " + zonesRoute}},
			{at: "{vdc}/{zone}", show: oneDomain, send: checkDomain, asks: []string{one, "GET " + setsRoute, "POST " + zoneRoute + "/prove", "POST " + zoneRoute + "/look"}},
			{at: "{vdc}/{zone}/file", show: domainFile, asks: []string{one, "GET " + zoneRoute + "/file"}},
			{at: "{vdc}/{zone}/delete", show: askDomainGone, send: deleteDomain, asks: []string{one, "DELETE " + zoneRoute}},
		}, setPages()...), words: map[string]words{
			"DNS_NOT_ALLOWED":  noDNS,
			"DNS_LIMIT":        {say: "You have as many domains as you may have here.", do: "Delete one, or ask the provider for more. Names that are held for you count too.", sure: true},
			"DNS_TOO_MANY":     {sure: true},
			"DNS_NOT_PROVEN":   {sure: true},
			"DNS_PROOF_OVER":   {say: "Its time is over.", do: "Ask for the domain again. You get another record.", sure: true},
			"DNS_POINTS_HERE":  {say: "The domain points to the name servers here already, so nobody can publish the record.", do: "Ask the provider to give the domain to you.", sure: true},
			"DNS_NOT_FOUND":    {sure: true},
			"DNS_BUSY":         {say: "Work on this domain still goes on.", do: "Look again in two minutes.", sure: true},
			"DNS_PAUSED":       {sure: true, kind: asPaused},
			"DNS_NO_ANSWER":    {say: "The DNS server does not answer.", do: "Try again in some minutes.", sure: true, kind: asPaused},
			"DNS_NOT_SURE":     {say: "Nobody knows yet whether this was done, because the DNS server gave no answer.", do: "Look again in two minutes.", kind: asPage},
			"DNS_NOT_MADE":     {say: "The domain could not be made.", do: "Try again. If it stays so, ask the provider."},
			"DNS_NOT_REMOVED":  {say: "The domain was not deleted.", do: "Try again. If it stays so, ask the provider."},
			"DNS_ZONE_MISSING": {say: "The domain is not on the DNS server any more.", do: "Nobody gets an answer for it from there. Deleting it here takes only the entry away.", sure: true},
			"DNS_ZONE_FOREIGN": {say: "Somebody replaced this domain on the DNS server by another one.", do: "It is neither shown nor changed here. Ask the provider.", sure: true},
			"DNS_NOT_THERE":    {say: "This domain is not on the name servers yet.", sure: true, kind: asPage},
			"DNS_NOT_WRITABLE": {sure: true, kind: asPage},
			"LOOK_FIRST":       {say: "Somebody changed these records meanwhile.", do: "Look what is there now, and send the form once more.", sure: true, kind: asChanged},
		}})
}

var noDNS = words{say: "The provider has not opened DNS for this virtual datacenter.", do: "Ask the provider for it.", sure: true, kind: asPage}

// domain is one on the name servers of the provider, or on its way there.
type domain struct {
	ID, Name string
	Shown    string `json:"unicode"` // as people write it
	State    string // waiting, making, active or removing
	Basis    string // proof, parent or provider
	Proof    *struct {
		Record, Value string
		Until         time.Time
	}
	Problem     *struct{ Code string }
	NameServers []string
	Made        time.Time `json:"createdAt"`
}

func (d domain) at(v *visit, more ...string) string {
	return address(append([]string{"dns", v.vdc.ID, d.ID}, more...)...)
}

func (d domain) link(v *visit) ui.Link { return ui.Link{Word: d.Shown, To: d.at(v)} }

// route has the pieces of the path to its routes.
func (d domain) route(v *visit, more ...string) []string {
	path := []string{"/api/v1/vdcs/", v.vdc.ID, "/dns/zones/", d.ID}
	return append(path, more...)
}

func (d domain) isBusy() bool  { return d.State == "making" || d.State == "removing" }
func (d domain) waits() bool   { return d.State == "waiting" }
func (d domain) ranOut() bool  { return d.Proof != nil && d.Proof.Until.Before(time.Now()) }
func (d domain) isBelow() bool { return d.Basis == "parent" }

// wrong is the code of what does not fit, or "".
func (d domain) wrong() string {
	if d.Problem == nil {
		return ""
	}
	return d.Problem.Code
}

// isLost says that the domain on the DNS server is gone, or another one.
func (d domain) isLost() bool {
	return d.wrong() == "DNS_ZONE_MISSING" || d.wrong() == "DNS_ZONE_FOREIGN"
}

func (d domain) state() templ.Component {
	switch d.State {
	case "making":
		return ui.State(ui.Busy, "Being made")
	case "removing":
		return ui.State(ui.Busy, "Being deleted")
	case "waiting":
		switch {
		case d.ranOut():
			return ui.State(ui.Off, "Its time is over")
		case d.Proof != nil:
			return ui.State(ui.Care, "Waits for the proof")
		}
		return ui.State(ui.Wrong, "Not made")
	}
	switch d.wrong() {
	case "DNS_ZONE_MISSING":
		return ui.State(ui.Wrong, "Not on the DNS server")
	case "DNS_ZONE_FOREIGN":
		return ui.State(ui.Wrong, "Replaced by another one")
	}
	return ui.State(ui.On, "Ready")
}

// allDomains are those of a virtual datacenter, with what it may have.
type allDomains struct {
	Most, Used  int
	Held        []heldName
	Parents     []string
	NameServers []string // none when the provider has not opened DNS
	Paused      bool
	Zones       []domain
}

// heldName is one below a domain of the provider that was deleted. Nobody else gets it
// for a while.
type heldName struct {
	Name  string
	Until time.Time
}

func (a allDomains) areOpen() bool { return len(a.NameServers) > 0 }

func (a allDomains) isBusy() bool { return slices.ContainsFunc(a.Zones, domain.isBusy) }

func (v *visit) domains() (allDomains, *problem) {
	return ask[allDomains](v, get("/api/v1/vdcs/", v.vdc.ID, "/dns/zones"))
}

func domains(v *visit) templ.Component {
	all, no := v.domains()
	if no != nil {
		return v.failed(no)
	}
	return domainsPage(v, all)
}

// domain returns the one that a page is about.
func (v *visit) domain() (domain, *problem) {
	return ask[domain](v, get(domain{ID: v.param("zone")}.route(v)...))
}

// domainToChange is domain for a page that changes it.
func (v *visit) domainToChange() (domain, *problem) {
	d, no := v.domain()
	if no == nil && !v.may(changeDNS) {
		no = v.lacks(changeDNS)
	}
	return d, no
}

// ofDomain gives a refusal without a way out a link to the domain, and one while the DNS
// server is away the link that tries again.
func (no *problem) ofDomain(v *visit, d domain) *problem {
	switch {
	case no == nil || no.link.To != "":
	case no.kind == asPaused && v.form == nil:
		no.link = ui.Link{Word: "Try again", To: v.here()}
	case no.kind == asPage:
		no.link = d.link(v)
	}
	return no.lost(d.link(v))
}

func askDomain(v *visit) templ.Component {
	if !v.may(changeDNS) {
		return v.failed(v.lacks(changeDNS))
	}
	all, no := v.domains()
	if no == nil && !all.areOpen() {
		no = &problem{status: http.StatusConflict, kind: noDNS.kind, say: noDNS.say, do: noDNS.do, sure: noDNS.sure}
	}
	if no != nil {
		return v.failed(no)
	}
	v.title = "New domain"
	return newDomainPage(v, all)
}

// domainSentences are what the routes say about the name of a domain. The code for one
// that is taken has no words above, so that it stands at its field here.
var domainSentences = []reading{
	{like: regexp.MustCompile(`^(That is not the name of a domain.*)$`), fields: []string{"name"}, say: "$1."},
	{like: regexp.MustCompile(`^A name below a parent domain (has .*)$`), fields: []string{"name"}, say: "A name below a domain of the provider $1."},
	{like: isTaken, fields: []string{"name"}, say: "This name cannot be used here.",
		do: "Look whether it is typed right. If a domain above it is here already, write the name into that one as a record."},
}

var isTaken = regexp.MustCompile(`^This name cannot be used here`)

func makeDomain(v *visit) templ.Component {
	name := v.typed("name")
	made, no := ask[domain](v, post("/api/v1/vdcs/", v.vdc.ID, "/dns/zones").with(map[string]string{"name": name}).once())
	if no == nil {
		if made.waits() {
			return v.goTo(made.at(v)) // its page says what to do
		}
		return v.ready(made)
	}
	if no.kind == asUnknown {
		// The list has it, also when it could not be made. Its page knows more than the
		// answer that got lost.
		if all, unread := v.domains(); unread == nil {
			if i := slices.IndexFunc(all.Zones, func(d domain) bool { return d.isCalled(name) }); i >= 0 {
				if d := all.Zones[i]; d.isBusy() {
					v.note(ui.Note{Kind: ui.Care, Title: "Nobody knows yet whether " + d.Shown + " was made, because the DNS server gave no answer.", Text: "This page says it as soon as somebody knows."})
				}
				return v.goTo(all.Zones[i].at(v))
			}
		}
	}
	return v.again(no.read(domainSentences).lost(v.back()))
}

// isCalled reports whether somebody means this domain with what they typed.
func (d domain) isCalled(typed string) bool {
	typed = strings.TrimSuffix(strings.TrimSpace(typed), ".")
	return strings.EqualFold(typed, d.Name) || strings.EqualFold(typed, d.Shown)
}

func (v *visit) ready(d domain) templ.Component {
	more := "Fill in its records next."
	if !d.isBelow() {
		more += " Only then enter the name servers at the registrar."
	}
	return v.done(d.at(v), "The domain "+d.Shown+" is there.", more)
}

// pointing is where a domain leads, as the zone above it says.
type pointing struct {
	Here  bool     `json:"pointsHere"`
	Found []string // the name servers that it names
}

// asked is what a name server said about the proof.
type asked struct{ Server, Text string }

func (a asked) state() templ.Component {
	kind := ui.Wrong
	switch a.Text {
	case "shows the record":
		kind = ui.On
	case "gives no answer that counts":
		kind = ui.Care
	}
	return ui.State(kind, strings.TrimSuffix(sentence(a.Text), "."))
}

func oneDomain(v *visit) templ.Component { return v.showDomain(nil, nil) }

// showDomain is the page of a domain, also with what somebody just wanted to know.
func (v *visit) showDomain(to *pointing, answers []asked) templ.Component {
	d, no := v.domain()
	if no != nil {
		return v.failed(no)
	}
	v.title = d.Shown
	switch {
	case d.isBusy():
		return wholeDomain(d, busyDomainPage(v, d))
	case d.waits():
		return wholeDomain(d, waitingDomainPage(v, d, answers))
	}
	sets, d, no := v.sets(d)
	return wholeDomain(d, domainPage(v, d, sets, no, to))
}

// checkDomain looks whether the proof is there, or where the domain points.
func checkDomain(v *visit) templ.Component {
	d, no := v.domain()
	if no != nil {
		return v.failed(no)
	}
	if v.typed("do") == "look" {
		to, no := ask[pointing](v, post(d.route(v, "/look")...))
		if no != nil {
			return v.again(no)
		}
		return v.showDomain(&to, nil)
	}
	made, no := ask[domain](v, post(d.route(v, "/prove")...))
	if no == nil {
		return v.ready(made)
	}
	if no.code != "DNS_NOT_PROVEN" {
		return v.again(no.read([]reading{{like: isTaken, say: "This name cannot be used here any more.", do: "Ask the provider."}}).ofDomain(v, d))
	}
	var said struct{ Asked []asked }
	no.tells(&said)
	v.no, v.status = no, no.status
	return v.showDomain(nil, said.Asked)
}

// short is the name of the proof for those who write names without the domain that
// somebody registered.
func (d domain) short() string {
	registered, err := publicsuffix.EffectiveTLDPlusOne(d.Name)
	if err != nil {
		return d.Proof.Record
	}
	return strings.TrimSuffix(d.Proof.Record, "."+registered)
}

// line is the record as a file of a zone has it.
func (d domain) line() string {
	return d.Proof.Record + ". 300 IN TXT " + strconv.Quote(d.Proof.Value)
}

func domainFile(v *visit) templ.Component {
	d, no := v.domain()
	if no != nil {
		return v.failed(no)
	}
	file, no := ask[[]byte](v, get(d.route(v, "/file")...))
	if no != nil {
		return v.failed(no.ofDomain(v, d))
	}
	return v.saves(d.Name+".zone", "text/plain; charset=utf-8", file)
}

func askDomainGone(v *visit) templ.Component {
	d, no := v.domainToChange()
	if no != nil {
		return v.failed(no)
	}
	v.title = d.removal()
	return domainGonePage(v, d)
}

// removal is how the button is called that deletes a domain.
func (d domain) removal() string {
	if d.waits() {
		return "Give up " + d.Shown
	}
	return "Delete " + d.Shown
}

func deleteDomain(v *visit) templ.Component {
	d, no := v.domainToChange()
	if no != nil {
		return v.failed(no)
	}
	if !d.isCalled(v.typed("name")) {
		v.status = http.StatusUnprocessableEntity
		return askDomainGone(v)
	}
	// What the question said goes for this state only: an attempt that somebody has
	// finished meanwhile is a domain in use.
	if v.typed("was") != d.State {
		return v.again(changed())
	}
	if _, no := ask[none](v, del(d.route(v)...).where("name", d.Name)); no != nil {
		return v.again(no.ofDomain(v, d))
	}
	if d.waits() {
		return v.done(v.area.address(), d.Shown+" is given up.", "")
	}
	more := ""
	if d.isBelow() {
		more = "The name is held for you for a while."
	}
	return v.done(v.area.address(), "The domain "+d.Shown+" is deleted.", more)
}

// spelled is the name in the form that DNS has, when people write it another way.
func (d domain) spelled() string {
	if d.Shown == d.Name {
		return ""
	}
	return d.Name
}

func (a allDomains) summary(v *visit) []templ.Component {
	if !a.areOpen() {
		return nil
	}
	out := []templ.Component{ui.Text(strconv.Itoa(a.Used) + " of " + count(a.Most, "domain") + " in " + v.vdc.Name)}
	wait := 0
	for _, d := range a.Zones {
		if d.waits() {
			wait++
		}
	}
	if wait > 0 {
		out = append(out, ui.Text(count(wait, "domain waits", "domains wait")+" and "+map[bool]string{true: "does", false: "do"}[wait == 1]+" not count yet"))
	}
	return out
}

// asksFor is the address of the form for a new domain, with a name in it.
func (v *visit) asksFor(name string) string {
	return address("dns", v.vdc.ID, "new") + "?" + url.Values{"name": {name}}.Encode()
}
