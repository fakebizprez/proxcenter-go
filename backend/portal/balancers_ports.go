package portal

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// The forms for a new load balancer and for one port of it. Both have the same fields for
// a port, called as the route calls them. Each has a second page that says in words what
// it does, and the route writes these words. Only that page changes anything.
//
// A port has a kind instead of a protocol, because sending people to HTTPS is a choice of
// its own there, and "who" may come in is asked before the networks. Nothing is chosen for
// that, so that nobody opens a port to everybody by leaving a field alone.

const (
	portList     = "listeners"
	mostPorts    = 20
	mostTargets  = 50
	toHTTPS      = "redirect" // the kind of a port that sends people to HTTPS
	whoEverybody = "everybody"
	whoThese     = "these"

	settled = "go" // the second page was shown, and its button pressed
	onePort = "more"
)

// usualPort has the values that the route takes for what is left out.
var usualPort = balancerPort{Protocol: "http", Method: "roundrobin", IdleSeconds: 60, Check: balancerCheck{Type: "tcp", Every: 5, Fall: 3, Rise: 2}}

// portForm is what the fields for a port need.
type portForm struct {
	machines []machine // that can be a target
	partial  bool      // there may be more
	papers   []certificate
	whole    bool // with the fields that seldom matter
}

func portField(i int, name string) string { return numbered(portList, i, name) }

func (v *visit) portForm(whole bool) (f portForm, no *problem) {
	var noMachines, noPapers *problem
	atOnce(
		func() { f.machines, f.partial, noMachines = v.list() },
		func() { f.papers, noPapers = v.certificates() },
	)
	// A container is a target by its address only.
	f.machines = slices.DeleteFunc(f.machines, func(m machine) bool { return m.Template || m.container() })
	f.whole = whole
	return f, cmp.Or(noMachines, noPapers)
}

// options are the machines to choose for a target. One that was chosen before stays, also
// when it is not there any more or not for the eyes of this person.
func (f portForm) options(now balancerTarget) []ui.Option {
	out := []ui.Option{{Value: "", Word: "By address"}}
	known := false
	for _, m := range f.machines {
		known = known || m.ID == strconv.Itoa(now.VMID)
		out = append(out, ui.Option{Value: m.ID, Word: m.Name})
	}
	if now.VMID != 0 && !known {
		out = append(out, ui.Option{Value: strconv.Itoa(now.VMID), Word: now.name() + ", which you do not have here"})
	}
	return out
}

// protocol is what the form has for one.
func (p balancerPort) protocol() string {
	if p.Redirect {
		return toHTTPS
	}
	return p.Protocol
}

// whole reads a number that may be left out.
func (w wish) whole(field string) int {
	text := w.text(field)
	if text == "" {
		return 0
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 0 {
		w.refuse(field, "Type a whole number.")
	}
	return n
}

// some is whole for a number that cannot be 0. The route takes a 0 for the usual value, and
// whoever types one means something else.
func (w wish) some(field, why string) int {
	n := w.whole(field)
	if n == 0 && w.text(field) != "" {
		w.refuse(field, why)
	}
	return n
}

// networksIn reads who may come in. The route takes networks only, so an address becomes
// one.
func (w wish) networksIn(field string) (out []string) {
	for _, one := range strings.FieldsFunc(w.typed(field), func(r rune) bool { return r == ',' || r == ';' || r <= ' ' }) {
		if ip, err := netip.ParseAddr(one); err == nil && ip.Is4() {
			one += "/32"
		}
		p, err := netip.ParsePrefix(one)
		if err != nil || !p.Addr().Is4() {
			w.refuse(field, "“"+one+"” is no network. Write them like 198.51.100.0/24, 192.0.2.7. Only IPv4 is possible.")
			return nil
		}
		out = append(out, p.Masked().String())
	}
	if len(out) == 0 {
		w.refuse(field, "Name at least one network, or let everybody in.")
	}
	return out
}

// port reads the fields of a port. now is how it is, and new ones begin as usual. What the
// form does not have stays.
func (w wish) port(i int, f portForm, now balancerPort) balancerPort {
	at := func(name string) string { return portField(i, name) }
	p := now
	if p.Port = w.whole(at("port")); p.Port == 0 {
		w.refuse(at("port"), "Type the number of a port, such as 443.")
	}
	kind := w.typed(at("protocol"))
	p.Protocol, p.Redirect, p.Certificates = kind, kind == toHTTPS, []string{}
	switch kind {
	case toHTTPS:
		p.Protocol = "http"
	case "https":
		if p.Certificates = inOrder(now.Certificates, w.chosen(at("certificates"))); len(f.papers) == 0 {
			w.refuse(at("protocol"), "HTTPS needs a certificate, and there is none yet. Add it first, or choose something else.")
		} else if len(p.Certificates) == 0 {
			w.refuse(at("certificates"), "Choose the certificate that it shows.")
		}
	case "":
		w.refuse(at("protocol"), "Choose what comes in.")
	}
	switch w.typed(at("who")) {
	case whoEverybody:
		p.Sources = []string{everybody}
		if w.text(at("sources")) != "" {
			w.refuse(at("sources"), "Empty this, or choose “Only from these networks”.")
		}
	case whoThese:
		p.Sources = w.networksIn(at("sources"))
	default:
		w.refuse(at("who"), "Say who may come in.")
	}
	p.Targets = w.targets(i, now.Targets)
	if p.Redirect && len(p.Targets) > 0 {
		w.refuse(at("protocol"), "Who is sent to HTTPS reaches no target here. Empty the targets, or choose something else.")
	}
	if f.whole {
		p.Method, p.Limit, p.IdleSeconds = w.typed(at("method")), w.whole(at("limit")), w.some(at("idleSeconds"), "From 10 to 86400.")
		p.ProxyProtocol = w.typed(at("proxyProtocol")) != ""
		p.Check = balancerCheck{Type: w.typed(at("check.type")), Every: w.some(at("check.every"), "From 2 to 60."), Fall: w.some(at("check.fall"), "From 1 to 10."), Rise: w.some(at("check.rise"), "From 1 to 10.")}
		if p.Check.Type == "http" {
			p.Check.Path, p.Check.Host = cmp.Or(w.text(at("check.path")), "/"), strings.ToLower(w.text(at("check.host")))
		} else if w.text(at("check.host")) != "" || strings.Trim(w.text(at("check.path")), "/") != "" {
			w.refuse(at("check.path"), "Empty this and the host, or choose “A page”.")
		}
	}
	return p
}

// inOrder returns what was chosen, and first what was there before, as it was. The first
// certificate is the one that answers when no name fits, so none may take its place by
// itself.
func inOrder(before, chosen []string) []string {
	out := slices.DeleteFunc(slices.Clone(before), func(id string) bool { return !slices.Contains(chosen, id) })
	for _, id := range chosen {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

var targetNames = []string{"vmid", "address", "port", "weight"}

// targets reads the lines for targets. One that is the same machine or address as before
// is the same target, so that its clients stay with it.
func (w wish) targets(i int, before []balancerTarget) []balancerTarget {
	list := portField(i, "targets")
	out := []balancerTarget{}
	for j, line := range w.several(list, mostTargets, targetNames, func(line map[string]string) bool {
		return line["vmid"]+line["address"]+line["port"]+line["weight"] != ""
	}) {
		at := func(name string) string { return numbered(list, j, name) }
		t := balancerTarget{Address: line["address"], Port: w.whole(at("port")), Weight: w.some(at("weight"), "From 1 to 100. To take a target out, empty its line.")}
		t.VMID, _ = strconv.Atoi(line["vmid"]) // one of our options, or refused by the route
		if t.Port == 0 {
			w.refuse(at("port"), "Type the port of the target, such as 8080.")
		}
		ip, err := netip.ParseAddr(t.Address)
		switch {
		case t.VMID != 0 && t.Address != "":
			w.refuse(at("address"), "Empty this, or choose no machine.")
		case t.VMID == 0 && t.Address == "":
			w.refuse(at("vmid"), "Choose a machine, or type an address. Or empty the whole line.")
		case t.VMID == 0 && (err != nil || !ip.Is4()):
			w.refuse(at("address"), "This is no address. Write it like 10.20.0.11.")
		}
		out = append(out, t)
	}
	left := slices.Clone(before)
	for _, samePort := range []bool{true, false} {
		for j, t := range out {
			at := slices.IndexFunc(left, func(old balancerTarget) bool {
				return t.ID == "" && old.VMID == t.VMID && (t.VMID != 0 || old.Address == t.Address) && (old.Port == t.Port || !samePort)
			})
			if at >= 0 {
				out[j].ID = left[at].ID
				left = slices.Delete(left, at, at+1)
			}
		}
	}
	return out
}

// none reports whether nobody touched the fields of a port.
func (v *visit) none(i int) bool {
	all := v.typed(portField(i, "port")) + v.typed(portField(i, "who")) + v.typed(portField(i, "sources"))
	for j := range mostTargets {
		for _, name := range targetNames {
			all += v.typed(numbered(portField(i, "targets"), j, name))
		}
	}
	return strings.TrimSpace(all) == ""
}

// problem is what is wrong with what was typed, or nil.
func (w wish) problem() *problem {
	if len(w.wrong) == 0 {
		return nil
	}
	return &problem{status: http.StatusUnprocessableEntity, sure: true, fields: w.wrong}
}

var inList = regexp.MustCompile(`^listeners\[(\d+)\]\.?(.*)$`)

// targetSentences are what the route says about a target, as a person reads it.
var targetSentences = []reading{
	{like: regexp.MustCompile(`^There is no such guest`), say: "This machine has no address in the network of the load balancer.", do: "Choose another one, or type an address of it there."},
	{like: regexp.MustCompile(`^This guest is a target already`), say: "You do not see this machine, so you cannot open it further.", do: "Leave the port as it is, empty this line, or close the port."},
	{like: regexp.MustCompile(`^(\S+) is not in the network of the balancer, (\S+)`), say: "$1 is not in the network of the load balancer, $2.", do: "A target has to be in it."},
	{like: regexp.MustCompile(`^(\S+) belongs to a balancer, or`), say: "$1 belongs to a load balancer, or to a machine that is just being made."},
}

// atPorts puts what the route says about a port at its field. The route counts all ports,
// and forms has the number of each in the form. What is wrong with another one stands on
// top, with its number.
func (no *problem) atPorts(all []balancerPort, forms map[int]int) *problem {
	if no == nil || no.kind != asForm {
		return no
	}
	fields := map[string]string{}
	top := func(text string) { no.say = strings.TrimSpace(no.say + " " + text) }
	for name, text := range no.fields {
		for _, r := range targetSentences {
			if r.like.MatchString(text) {
				text = strings.TrimSpace(string(r.like.ReplaceAllString(text, r.say)) + " " + r.do)
				break
			}
		}
		m := inList.FindStringSubmatch(name)
		if m == nil {
			if name == portList || name == "certificates" {
				top(text)
			} else {
				fields[name] = text
			}
			continue
		}
		i, _ := strconv.Atoi(m[1])
		rest := strings.NewReplacer("[", ".", "]", "").Replace(m[2])
		if strings.HasPrefix(rest, "targets.") && strings.Count(rest, ".") == 1 {
			rest += ".vmid"
			if j, _ := strconv.Atoi(strings.Split(rest, ".")[1]); i < len(all) && j < len(all[i].Targets) && all[i].Targets[j].VMID == 0 {
				rest = strings.TrimSuffix(rest, "vmid") + "address"
			}
		}
		if form, there := forms[i]; there {
			fields[portField(form, rest)] = text
		} else if i < len(all) {
			top(all[i].title() + ": " + text)
		} else {
			top(text)
		}
	}
	no.fields = fields
	return no
}

// confirmed is the form of a second page: what was typed on the first one, and that this
// one was read. It keeps the key.
func (v *visit) confirmed(hidden ...ui.Value) ui.Post {
	values := maps.Clone(v.form)
	values.Set(settled, "yes")
	return v.sealed(values, hidden...)
}

// changeTyped leads back from a second page to the first one, as it was typed. With more it
// has the fields for one more port.
func (v *visit) changeTyped(more bool) ui.Post {
	values := maps.Clone(v.form)
	values.Set("change", "yes")
	if values.Del(onePort); more {
		values.Set(onePort, "yes")
	}
	return v.sealed(values)
}

// backToForm is again for a second page. What is wrong with a value shows on the first one,
// and all else asks for the same change once more.
func (v *visit) backToForm(no *problem) templ.Component {
	if no.kind == asForm || no.kind == asChanged {
		v.form.Del(settled)
	}
	return v.again(no)
}

// newBalancer is what the form for a new one needs besides the ports.
type newBalancer struct {
	portForm
	all   allBalancers
	pools []addressPool
	free  []heldAddress
}

// addressPool is one of public addresses that the virtual datacenter may use, and
// heldAddress one that it has already.
type addressPool struct {
	ID, Name   string
	Free       bool
	Most, Used int
}

type heldAddress struct {
	ID, Address, Note, State string
	On                       *struct{ VMID int }
	Holder                   *string
	Rests                    *string `json:"restsUntil"`
}

func (v *visit) newBalancer() (n newBalancer, no *problem) {
	var (
		noForm, noAddresses *problem
		has                 data[struct {
			Pools     []addressPool
			Addresses []heldAddress
		}]
	)
	atOnce(
		func() { n.all, no = v.balancers() },
		func() { n.portForm, noForm = v.portForm(false) },
		func() {
			has, noAddresses = ask[data[struct {
				Pools     []addressPool
				Addresses []heldAddress
			}]](v, get("/api/v1/vdcs/", v.vdc.ID, "/public-ips"))
		},
	)
	if no = cmp.Or(no, n.all.noBalancer(), noForm, noAddresses); no != nil {
		return n, no
	}
	n.pools = has.Data.Pools
	n.free = slices.DeleteFunc(has.Data.Addresses, func(a heldAddress) bool {
		return a.State != "held" || a.On != nil || a.Holder != nil || a.Rests != nil
	})
	return n, nil
}

func askBalancer(v *visit) templ.Component {
	if !v.may(changeBalancers) {
		return v.failed(v.lacks(changeBalancers))
	}
	n, no := v.newBalancer()
	if no != nil {
		return v.failed(no)
	}
	v.title = "New load balancer"
	return newBalancerPage(v, n)
}

// sections are how many ports the form for a new balancer has.
func (v *visit) sections() int {
	n := 1
	for v.form.Has(portField(n, "port")) {
		n++
	}
	if v.typed(onePort) != "" {
		n++
	}
	return min(n, mostPorts)
}

// The values of the field for a public address begin with these.
const (
	fromPool = "pool "
	already  = "address "
)

// balancerOrder is a new balancer as the route takes it.
type balancerOrder struct {
	Name     string         `json:"name"`
	Network  string         `json:"networkId"`
	Pool     string         `json:"publicPool,omitempty"`
	Address  string         `json:"publicAddressId,omitempty"`
	Machines int            `json:"machines"`
	Size     string         `json:"size"`
	Ports    []balancerPort `json:"listeners"`
}

// orderBalancer takes the first page and answers with the second one, or takes that one and
// makes the balancer.
func orderBalancer(v *visit) templ.Component {
	if !v.may(changeBalancers) {
		return v.failed(v.lacks(changeBalancers))
	}
	if v.form.Has("change") {
		v.form.Del("change")
		return askBalancer(v)
	}
	n, no := v.newBalancer()
	if no != nil && v.typed(settled) == "" { // with a key, the route knows whether it was made
		return v.failed(no)
	}
	w := wish{v, map[string]string{}}
	o := balancerOrder{Name: w.text("name"), Network: w.typed("networkId"), Machines: w.whole("machines"), Size: w.typed("size"), Ports: []balancerPort{}}
	if o.Name == "" {
		w.refuse("name", "Give it a name.")
	}
	if o.Network == "" {
		w.refuse("networkId", "Choose the network of its targets.")
	}
	at := w.typed("address")
	if o.Pool, _ = strings.CutPrefix(at, fromPool); o.Pool == at {
		if o.Pool, o.Address = "", strings.TrimPrefix(at, already); o.Address == "" {
			w.refuse("address", "Choose the address that people reach it at.")
		}
	}
	forms := map[int]int{}
	for i := range v.sections() {
		if i > 0 && v.none(i) {
			continue
		}
		forms[len(o.Ports)] = i
		o.Ports = append(o.Ports, w.port(i, n.portForm, usualPort))
	}
	if no := w.problem(); no != nil && v.typed(settled) == "" {
		return v.backToForm(no)
	}
	if v.typed(settled) == "" {
		return v.reviewBalancer(o, n, forms)
	}
	made, no := ask[data[balancer]](v, post("/api/v1/vdcs/", v.vdc.ID, "/balancers").with(o).once())
	if no != nil {
		return v.backToForm(no.atPorts(o.Ports, forms).publicly())
	}
	return v.done(made.Data.at(v), o.Name+" is being made.", "It takes a few minutes. This page follows the work, which goes on when you leave.")
}

// publicly puts what is wrong with the public address at its field. Of all that an order
// names, only that or its pool is not found. Anything else is refused at its own field.
func (no *problem) publicly() *problem {
	if no.status == http.StatusNotFound {
		return wrongField("address", "This address cannot be used any more. Choose another one.")
	}
	if text, wrong := no.fields["publicPool"]; wrong {
		delete(no.fields, "publicPool")
		no.fields["address"] = text
	}
	return no
}

func (v *visit) reviewBalancer(o balancerOrder, n newBalancer, forms map[int]int) templ.Component {
	ports, _ := json.Marshal(o.Ports) // these values always can
	all, no := v.balancers("name", o.Name, "networkId", o.Network, "publicPool", o.Pool, "publicAddressId", o.Address, "machines", strconv.Itoa(o.Machines), "size", o.Size, "listeners", string(ports))
	if no != nil {
		return v.backToForm(no.atPorts(o.Ports, forms).publicly())
	}
	if all.Order == nil {
		return v.failed(v.silent("What this would make could not be read."))
	}
	v.title = "Make " + o.Name + "?"
	return balancerReviewPage(v, o, all)
}

// onPort is onBalancer for a page about one port, whose identifier is in the address.
func (v *visit) onPort(title string, show func(balancer, int) templ.Component) templ.Component {
	return v.onBalancer(title, func(b balancer) templ.Component {
		at := slices.IndexFunc(b.Ports, func(p balancerPort) bool { return p.ID == v.param("port") })
		if at < 0 {
			no := v.gone()
			no.link = b.link(v, b.Name)
			return v.failed(no)
		}
		v.title = strings.ReplaceAll(v.title, "%p", strconv.Itoa(b.Ports[at].Port))
		return show(b, at)
	})
}

func askNewPort(v *visit) templ.Component {
	return v.onBalancer("New port of %s", func(b balancer) templ.Component { return v.portPage(b, nil) })
}

func askPort(v *visit) templ.Component {
	return v.onPort("Port %p of %s", func(b balancer, at int) templ.Component { return v.portPage(b, &b.Ports[at]) })
}

// portPage has the form for a port. now is nil for a new one.
func (v *visit) portPage(b balancer, now *balancerPort) templ.Component {
	f, no := v.portForm(true)
	if no != nil {
		return v.failed(no)
	}
	return portFormPage(v, b, f, now)
}

func addPort(v *visit) templ.Component {
	return v.onBalancer("New port of %s", func(b balancer) templ.Component { return v.setPort(b, len(b.Ports), usualPort) })
}

func changePort(v *visit) templ.Component {
	return v.onPort("Port %p of %s", func(b balancer, at int) templ.Component { return v.setPort(b, at, b.Ports[at]) })
}

// setPort puts what was typed in the place of a port, or behind the last one.
func (v *visit) setPort(b balancer, at int, now balancerPort) templ.Component {
	if v.form.Has("change") {
		v.form.Del("change")
		return v.page.show(v)
	}
	if no := b.outdated(v); no != nil { // before a mistake, which is about what the person saw
		return v.backToForm(no)
	}
	f, no := v.portForm(true)
	if no != nil {
		return v.failed(no)
	}
	w := wish{v, map[string]string{}}
	p := w.port(0, f, now)
	if no := w.problem(); no != nil {
		return v.backToForm(no)
	}
	all := slices.Clone(b.Ports)
	if at == len(all) {
		all = append(all, p)
	} else {
		all[at] = p
	}
	if slices.ContainsFunc(b.Ports, func(o balancerPort) bool { return o.Port == p.Port && o.ID != p.ID }) {
		return v.backToForm(wrongField(portField(0, "port"), b.Name+" has port "+strconv.Itoa(p.Port)+" already."))
	}
	return v.setPorts(b, all, map[int]int{at: 0})
}

// setPorts asks what other ports would change, and brings them once somebody has read that.
func (v *visit) setPorts(b balancer, all []balancerPort, forms map[int]int) templ.Component {
	if v.typed(settled) == "" {
		before, after, no := v.portsAhead(all)
		switch {
		case no != nil:
			return v.backToForm(no.atPorts(all, forms).lately(b, v))
		case len(before)+len(after) == 0:
			return v.again(&problem{status: http.StatusUnprocessableEntity, say: "This is how it is already.", sure: true})
		}
		v.title = "Change " + b.Name + "?"
		return portsReviewPage(v, b, before, after)
	}
	return v.sendPorts(b, all, forms, "The change of "+b.Name+" is on its way.")
}

func (v *visit) sendPorts(b balancer, all []balancerPort, forms map[int]int, said string) templ.Component {
	if _, no := ask[none](v, put(v.balancerPath()...).with(map[string]any{"version": b.Version, "listeners": all})); no != nil {
		return v.backToForm(no.atPorts(all, forms).lately(b, v))
	}
	return v.done(b.at(v), said, "Its machines take it one after the other. Open connections go on.")
}

// portsAhead says in words what is open now and not later, and the other way round. What
// stays as it is is left out.
func (v *visit) portsAhead(all []balancerPort) (before, after []string, no *problem) {
	ports, _ := json.Marshal(all) // these values always can
	b, no := v.balancer("listeners", string(ports))
	if no != nil {
		return nil, nil, no
	}
	if b.Change == nil {
		return nil, nil, v.silent("What this would change could not be read.")
	}
	without := func(list, other []string) []string {
		return slices.DeleteFunc(slices.Clone(list), func(line string) bool { return slices.Contains(other, line) })
	}
	return without(b.Change.Before, b.Change.After), without(b.Change.After, b.Change.Before), nil
}

func askPortGone(v *visit) templ.Component {
	return v.onPort("Close port %p of %s", func(b balancer, at int) templ.Component { return portGonePage(v, b, b.Ports[at]) })
}

func closePort(v *visit) templ.Component {
	return v.onPort("Close port %p of %s", func(b balancer, at int) templ.Component {
		if no := b.outdated(v); no != nil {
			return v.again(no)
		}
		all := slices.Delete(slices.Clone(b.Ports), at, at+1)
		return v.sendPorts(b, all, nil, b.Ports[at].title()+" of "+b.Name+" is being closed.")
	})
}
