package portal

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// A record can follow a public address or a load balancer: it changes with it, and goes when
// that is given back or deleted.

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

// trouble says what is wrong with it, or "".
func (f followed) trouble() string {
	switch {
	case f.State == "due" && f.Address == "":
		return "They can still lead to an address that is not yours any more. They are taken out as soon as the DNS server takes it."
	case f.State == "due":
		return "It is not written yet. That is done as soon as the DNS server takes it."
	case f.State == "changed" && f.Address == "":
		return "Somebody changed these records elsewhere, so they stay, also with an address that is not yours any more. Let go of it, then change or delete them."
	case f.State == "changed":
		return "Somebody changed these records elsewhere, so nothing keeps them right now. Let go, or choose the address again."
	case f.State == "gone":
		return "What they follow is gone. Let go of it, then change or delete them."
	}
	return ""
}

// mayFollow reports whether somebody can choose an address or a load balancer here.
func (v *visit) mayFollow() bool { return v.mayFollowIPs() || v.mayFollowBalancers() }

func (v *visit) mayFollowIPs() bool { return v.offersPublicIPs() && v.may("publicip.view") }

func (v *visit) mayFollowBalancers() bool { return v.offersBalancers() && v.may("balancer.view") }

// followAt is the page to choose an address for a name.
func (d domain) followAt(v *visit, name string) string {
	if name == "" {
		return d.at(v, "follow")
	}
	return d.at(v, "follow") + "?" + url.Values{"name": {name}}.Encode()
}

// leader is something with an address that a record can follow.
type leader struct {
	kind, id      string
	name, address string
	value, word   string // in the list to choose from
	ends          string // when the record goes
}

func options(all []leader) (out []ui.Option) {
	for _, l := range all {
		out = append(out, ui.Option{Value: l.value, Word: l.word})
	}
	return out
}

// leaders are the addresses and load balancers that a record can follow.
func (v *visit) leaders() (out []leader, no *problem) {
	var (
		ips             allIPs
		balancers       allBalancers
		noIPs, noOthers *problem
	)
	atOnce(func() {
		if v.mayFollowIPs() {
			ips, noIPs = v.publicIPs()
		}
	}, func() {
		if v.mayFollowBalancers() {
			balancers, noOthers = v.balancers()
		}
	})
	if no = cmp.Or(noIPs, noOthers); no != nil {
		return nil, no
	}
	for _, a := range ips.Addresses {
		if a.isResting() {
			continue
		}
		word := a.Address
		if on := a.guestName(); on != "" {
			word += " (" + on + ")"
		} else if a.Holder != nil {
			word += " (used by the load balancer " + *a.Holder + ")"
		} else if a.Note != "" {
			word += " (" + a.Note + ")"
		}
		out = append(out, leader{"public-ip", a.ID, a.Address, a.Address, a.ID, word, "The record goes when you give the address back."})
	}
	for _, b := range balancers.Balancers {
		if b.Public.Address == "" {
			continue
		}
		out = append(out, leader{"balancer", b.ID, "the load balancer " + b.Name, b.Public.Address, "balancer/" + b.ID, "Load balancer " + b.Name + " (" + b.Public.Address + ")", "The record goes when you delete the load balancer."})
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
	name, chosen := strings.TrimSpace(v.typed("name")), v.typed("address")
	if strings.Trim(name, ".") == "" {
		return v.again(wrongField("name", "Write a name such as www, or @ for the domain itself."))
	}
	all, no := v.leaders()
	if no != nil {
		return v.failed(no.back(v, d.link(v)))
	}
	i := slices.IndexFunc(all, func(l leader) bool { return l.value == chosen })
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
		v.title, v.status = "Let "+set.whole(d)+" follow "+to.name, http.StatusConflict
		return followInsteadPage(v, d, set, to)
	}
	if no := v.follow(d, set, map[string]string{"kind": to.kind, "id": to.id}); no != nil {
		return v.again(no.read(recordSentences("name")).back(v, d.link(v)))
	}
	return v.done(d.at(v), set.whole(d)+" follows "+to.name+" from now on.", to.ends)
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
