package portal

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/a-h/templ"
)

// A record can follow a public address or a load balancer: it changes with it, and goes when
// the address is given back or the load balancer is deleted.

// followPages belong to the area of the domains.
func followPages() []page {
	one, set, write := "GET "+zoneRoute, "GET "+setRoute, "PUT "+setRoute
	return []page{
		{at: "{vdc}/{zone}/follow", show: askFollow, send: startFollow, asks: []string{one, set, write, "GET " + ipsRoute, "GET " + balancersRoute}},
		{at: "{vdc}/{zone}/records/{type}/{name}/let-go", show: askLetGo, send: letGo, asks: []string{one, set, write}},
	}
}

// followed is what a set follows.
type followed struct{ Kind, ID, Name, Address, State string }

// called is what a sentence says of it.
func (f followed) called() string {
	switch {
	case f.Kind == "balancer" && f.Name != "":
		return "the load balancer " + f.Name
	case f.Kind == "balancer":
		return "a load balancer that is gone"
	case f.Address != "":
		return "the public address " + f.Address
	}
	return "a public address that you do not have any more"
}

// what is a short word for it.
func (f followed) what() string {
	if f.Kind == "balancer" {
		return "the load balancer"
	}
	return "the address"
}

// trouble says what is wrong with it, or "".
func (f followed) trouble() string {
	switch {
	case f.State == "due" && f.Address == "":
		return "They can still lead to its address. They are taken out as soon as the DNS server takes it."
	case f.State == "due":
		return "It is not written yet. That is done as soon as the DNS server takes it."
	case f.State == "changed" && f.Address == "":
		return "Somebody changed these records elsewhere, so they stay, and can still lead to its address. Let go, then change or delete them."
	case f.State == "changed":
		return "Somebody changed these records elsewhere, so nothing keeps them right now. Let go, or choose it again."
	case f.State == "gone":
		return "What they follow is gone. Let go of it, then change or delete them."
	}
	return ""
}

// followsIPs and followsBalancers report whether somebody can choose one of them here.
func (v *visit) followsIPs() bool { return v.offersPublicIPs() && v.may("publicip.view") }
func (v *visit) followsBalancers() bool {
	return slices.Contains(v.vdc.Offers, "balancers") && v.may("balancer.view")
}

func (v *visit) mayFollow() bool { return v.followsIPs() || v.followsBalancers() }

// followAt is the page to choose an address for a name.
func (d domain) followAt(v *visit, name string) string {
	if name == "" {
		return d.at(v, "follow")
	}
	return d.at(v, "follow") + "?" + url.Values{"name": {name}}.Encode()
}

// leader is something that a record can follow.
type leader struct {
	followed
	word string // in the list to choose from
}

// short is what a sentence calls it.
func (l leader) short() string {
	if l.Kind == "balancer" {
		return l.called()
	}
	return l.Address
}

// ends says when its records go.
func (l leader) ends() string {
	if l.Kind == "balancer" {
		return "you delete " + l.called()
	}
	return "you give " + l.Address + " back"
}

// toFollow are the addresses that a record can follow.
func (all allIPs) toFollow() (out []leader) {
	for _, a := range all.Addresses {
		if a.isResting() {
			continue
		}
		word := a.Address
		if on := a.guestName(); on != "" {
			word += " (" + on + ")"
		} else if a.Holder != nil {
			word += " (load balancer " + *a.Holder + ")"
		} else if a.Note != "" {
			word += " (" + a.Note + ")"
		}
		out = append(out, leader{followed{Kind: "public-ip", ID: a.ID, Address: a.Address}, word})
	}
	return out
}

// toFollow are the load balancers that a record can follow.
func (all allBalancers) toFollow() (out []leader) {
	for _, b := range all.Balancers {
		if b.Public.Address != "" && !b.goes() {
			out = append(out, leader{followed{Kind: "balancer", ID: b.ID, Name: b.Name, Address: b.Public.Address}, "Load balancer " + b.Name + " (" + b.Public.Address + ")"})
		}
	}
	return out
}

// leaders are what a record can follow, of what the visitor may see.
func (v *visit) leaders() (out []leader, no *problem) {
	if v.followsIPs() {
		all, no := v.publicIPs()
		if no != nil {
			return nil, no
		}
		out = all.toFollow()
	}
	if v.followsBalancers() {
		all, no := v.balancers()
		if no != nil {
			return nil, no
		}
		out = append(out, all.toFollow()...)
	}
	return out, nil
}

func askFollow(v *visit) templ.Component {
	d, no := v.domainToChange()
	if no != nil {
		return v.failed(no)
	}
	if d.State != "active" {
		return v.goTo(d.at(v))
	}
	all, no := v.leaders()
	if no != nil {
		return v.failed(no.back(v, d.link(v)))
	}
	v.title = "Follow a public address"
	return followPage(v, d, all)
}

func startFollow(v *visit) templ.Component {
	d, no := v.domainToChange()
	if no != nil {
		return v.failed(no)
	}
	name, id := strings.TrimSpace(v.typed("name")), v.typed("address")
	if strings.Trim(name, ".") == "" {
		return v.again(wrongField("name", "Write a name such as www, or @ for the domain itself."))
	}
	all, no := v.leaders()
	if no != nil {
		return v.failed(no.back(v, d.link(v)))
	}
	i := slices.IndexFunc(all, func(l leader) bool { return l.ID == id })
	if i < 0 {
		return v.again(wrongField("address", "Choose one."))
	}
	to := all[i]
	set, no := v.readSet(d, "A", name)
	if no != nil {
		return v.again(no.read(recordSentences("name")).back(v, d.link(v)))
	}
	if set.stays() != "" && set.Follows == nil {
		return v.again(&problem{status: http.StatusConflict, sure: true, say: set.stays()})
	}
	// Whoever has seen what goes sends its digest along.
	if set.isThere() && v.typed("seen") != set.Seen {
		v.title, v.status = "Let "+set.whole(d)+" follow "+to.short(), http.StatusConflict
		return followInsteadPage(v, d, set, to)
	}
	if no := v.follow(d, set, map[string]string{"kind": to.Kind, "id": to.ID}); no != nil {
		return v.again(no.read(recordSentences("name")).back(v, d.link(v)))
	}
	return v.done(d.at(v), set.whole(d)+" follows "+to.short()+" from now on.", "The record goes when "+to.ends()+".")
}

// follow says what a set follows from now on. Nothing stands for letting go.
func (v *visit) follow(d domain, set recordSet, what map[string]string) *problem {
	_, no := ask[recordSet](v, put(d.route(v, "/records/", set.Type, "/", set.Name)...).with(map[string]any{"follow": what, "seen": set.Seen}))
	return no
}

// following returns the set that a page lets go of something, for who may.
func (v *visit) following() (domain, recordSet, *problem) {
	d, no := v.domainToChange()
	if no != nil {
		return d, recordSet{}, no
	}
	set, no := v.readSet(d, v.param("type"), v.param("name"))
	if no == nil && set.Follows == nil {
		no = &problem{status: http.StatusNotFound, kind: asPage, say: "These records follow nothing."}
	}
	return d, set, no.back(v, d.link(v))
}

func askLetGo(v *visit) templ.Component {
	d, set, no := v.following()
	if no != nil {
		return v.failed(no)
	}
	v.title = "Let go of " + set.Follows.called()
	return letGoPage(v, d, set)
}

func letGo(v *visit) templ.Component {
	d, set, no := v.following()
	if no != nil {
		return v.failed(no)
	}
	set.Seen = v.typed("seen")
	if no := v.follow(d, set, nil); no != nil {
		return v.again(no.back(v, d.link(v)))
	}
	return v.done(d.at(v), "T"+strings.TrimPrefix(set.called(d), "t")+" follow nothing any more.", "They stay as they are, and you can change them.")
}
