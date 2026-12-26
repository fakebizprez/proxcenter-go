package walls

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	view   = "vm.view"
	manage = "vm.walls"
)

const guestPath = "/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/walls"

// Register adds the routes and the job.
func Register(k *api.Kit) {
	d := deskOf(k)
	k.Path(guestPath, map[string]api.Route{
		"GET": {Do: d.show, Token: "vm-walls-get"},
		"PUT": {Do: d.update, Token: "vm-walls-update", Audit: &audit.Route{Category: "firewall", Action: "walls.update", ResourceType: "guest", ResourceTypeParam: "type", ResourceParam: "vmid"}},
	})
	k.Path(ownList, map[string]api.Route{"GET": {Do: d.ownList}})
	k.Path(anyList, map[string]api.Route{
		"GET": {Do: d.anyList},
		"PUT": {Do: d.changeList, Audit: &audit.Route{Category: "firewall", ResourceType: "vdc", ResourceParam: "id"}},
	})
	k.Background(d.watch)
}

// guestOf finds the guest of a path for a caller who holds a permission on it. It
// may have moved to another node since the caller looked.
func (d *desk) guestOf(c *api.Call, permission string) (g Guest, err error) {
	return d.allowed(c, permission, c.Param("id"), c.Param("type"), c.Param("node"), c.Param("vmid"))
}

func (d *desk) allowed(c *api.Call, permission, connection, kind, node, number string) (g Guest, err error) {
	if err := tenant.CheckGuestPath(kind, node, number); err != nil {
		return g, err
	}
	if err := c.Can(permission, authz.VM(connection, node, kind, number)); err != nil {
		return g, err
	}
	if g.Conn, err = c.PVE(connection); err != nil {
		return g, err
	}
	g.Kind, g.Node = kind, node
	if g.VMID, err = strconv.Atoi(number); err != nil {
		return g, api.Refuse(http.StatusBadRequest, "Invalid vmid")
	}
	inside := func(node string) error {
		return c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{Connection: g.Conn.ID, Type: kind, Node: node, VMIDs: []string{number}, AllowMoved: true})
	}
	if err := inside(node); err != nil {
		return g, err
	}
	if _, err := proxmox.Get[object](c.Context(), c.Proxmox, g.Conn, g.path("/status/current")); err != nil {
		if err := d.find(c.Context(), &g, err); errors.Is(err, errGone) {
			return g, noGuest
		} else if err != nil {
			return g, err
		}
		// The right may be one on the node.
		if g.Node != node {
			if err := c.Can(permission, authz.VM(g.Conn.ID, g.Node, kind, number)); err != nil {
				return g, err
			}
		}
	}
	return g, nil
}

var noGuest = api.Refuse(http.StatusNotFound, "Guest not found")

type data struct {
	Data any `json:"data"`
}

// answer is how the wall of a guest is.
type answer struct {
	Spoofing struct {
		On    bool    `json:"on"`
		Extra []extra `json:"extra"`
	} `json:"spoofing"`
	Outbound struct {
		Blocked bool     `json:"blocked"`
		DNS     []string `json:"dns"`     // typed in, or null for those of the guest
		Servers []string `json:"servers"` // it may ask these now
		Allowed []way    `json:"allowed"`
		Others  int      `json:"others"` // rules of people that also let something out
	} `json:"outbound"`
	State string `json:"state"` // held, wide, open, waiting, paused or changed
	// ClusterFirewall is on or off, and empty when nobody could ask. While it is off,
	// nothing is filtered at any guest.
	ClusterFirewall string     `json:"clusterFirewall"`
	Problems        []string   `json:"problems"`
	Cards           []cardView `json:"cards"`
	// Changes is what a PUT that switches the first protection on would do, or one that
	// blocks or opens what goes out when somebody asks for that. Wakes is what else
	// would take effect.
	Changes []string `json:"changes"`
	Wakes   []string `json:"wakes"`
	Seen    string   `json:"seen"`
	// MayChange and MayOpen are what the caller may do.
	MayChange bool    `json:"mayChange"`
	MayOpen   bool    `json:"mayOpen"`
	Moved     *string `json:"movedTo"`
}

type cardView struct {
	Card     string        `json:"card"`
	Network  string        `json:"network"`
	How      string        `json:"how"` // held, wide, open or stopped
	Uses     []useView     `json:"uses"`
	Refused  []refusalView `json:"refused"`
	Filtered bool          `json:"filtered"`
}

type useView struct {
	Address string `json:"address"`
	Why     string `json:"why"`
}

type refusalView struct {
	Address string `json:"address"`
	Why     string `json:"why"`
}

// untilRestart is an address that a card keeps only until the guest was started
// anew.
const untilRestart = "until-restart"

func (d *desk) show(c *api.Call) error {
	g, err := d.guestOf(c, view)
	if err != nil {
		return err
	}
	w, err := d.open(c.Context(), g)
	if silent(err) {
		r, stored := rowOf(c.Context(), c.DB, g)
		if r == nil || r.Kind != g.Kind || r.Gone != nil || stored != nil {
			return errors.Join(stored, err)
		}
		claims, err := claimsOf(c.Context(), c.DB, g, nil)
		if err != nil {
			return err
		}
		a := r.unseen()
		a.Spoofing.Extra = shown(g, claims)
		return c.JSON(http.StatusOK, data{a})
	}
	if err != nil {
		return err
	}
	want := w.held()
	if to := c.R.URL.Query().Get("outbound"); to != "" {
		if want, err = w.switched(c, to); err != nil {
			return err
		}
	}
	var stops []string
	if want.Spoofing {
		stops = w.stops(c.Context())
	}
	a, err := w.answer(c, w.ask(want, stops))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{a})
}

// switched is how the wall would be with outbound traffic "blocked" or "open", and the
// rest as it is.
func (w *work) switched(c *api.Call, to string) (settings, error) {
	if to != "blocked" && to != "open" {
		return settings{}, bad("outbound is blocked or open")
	}
	blocked := to == "blocked"
	want, _, err := w.aim(c.Context(), c, order{Outbound: &outbound{Blocked: &blocked}})
	return want, err
}

const nodeIsOff = "The node of the guest is off or does not answer. The wall follows when it is back."

// unseen is how a guest was the last time, for one whose node is off. It sends
// nothing now, and its wall follows when it is back.
func (r *row) unseen() answer {
	a := answer{State: waiting, Problems: []string{nodeIsOff}, Cards: []cardView{}, Changes: []string{}, Wakes: []string{}}
	a.outbound(r.settings, r.Servers)
	if a.Spoofing.On = r.Spoofing; !r.any() {
		a.State = Open
	}
	for _, name := range slices.Sorted(maps.Keys(r.Lists)) {
		l := r.Lists[name]
		v := cardView{Card: name, Network: l.Bridge, How: l.How, Uses: []useView{}, Refused: []refusalView{}}
		for _, p := range l.Entries {
			v.Uses = append(v.Uses, useView{Address: text(p)})
		}
		a.Cards = append(a.Cards, v)
	}
	return a
}

func (a *answer) outbound(s settings, servers []server) {
	a.Outbound.Blocked, a.Outbound.DNS, a.Outbound.Allowed, a.Outbound.Servers = s.Blocked, s.DNS, append([]way{}, s.Allowed...), []string{}
	for _, one := range servers {
		a.Outbound.Servers = append(a.Outbound.Servers, one.IP.String())
	}
}

func (w *work) answer(c *api.Call, q question) (answer, error) {
	a := answer{Changes: q.Changes, Wakes: q.Wakes, Seen: q.Seen, ClusterFirewall: map[bool]string{true: "on", false: "off"}[w.Cluster]}
	have := w.has()
	now := w.plan(w.Config, w.Runs, have)
	a.Spoofing.On, a.Spoofing.Extra = have.Spoofing, shown(w.g, w.claims)
	a.outbound(have, now.Servers)
	a.Outbound.Others = w.others()
	a.State, a.Problems = w.state(now)
	a.Problems = append(a.Problems, q.refused()...)
	for i, p := range a.Problems {
		a.Problems[i] = proxmox.HideHosts(p, w.g.Conn.HideHosts)
	}
	for _, name := range slices.Sorted(maps.Keys(now.Allowed)) {
		l, allowed := now.Lists[name], now.Allowed[name]
		v := cardView{Card: name, Network: cmp.Or(l.Bridge, bridgeOf(w.Config, name)), How: allowed.How, Uses: []useView{}, Refused: []refusalView{}, Filtered: firewall.HasFilter(loose.Text(w.Config[name]))}
		for _, u := range allowed.Uses {
			address := ""
			if u.Net.IsValid() {
				address = text(u.Net)
			}
			v.Uses = append(v.Uses, useView{address, u.Why})
		}
		for _, o := range l.Old {
			v.Uses = append(v.Uses, useView{text(o.Net), untilRestart})
		}
		for _, r := range allowed.Refused {
			v.Refused = append(v.Refused, refusalView{r.IP.String(), r.Why})
		}
		a.Cards = append(a.Cards, v)
	}
	if a.Cards == nil {
		a.Cards = []cardView{}
	}
	if w.g.Node != c.Param("node") {
		a.Moved = &w.g.Node
	}
	a.MayChange = c.Can(manage, authz.VM(w.g.Conn.ID, w.g.Node, w.g.Kind, w.g.number())) == nil
	infra, err := c.Infra()
	a.MayOpen = a.MayChange && infra.Kind != tenant.IaaS
	return a, err
}

// state says how a guest is, and what is wrong.
func (w *work) state(p plan) (state string, problems []string) {
	problems = append([]string{}, p.Notes...)
	if name := w.foreign(); name != "" {
		problems = append(problems, fmt.Sprintf("Somebody made the list %s by hand. Take it away in Proxmox first.", name))
	}
	if w.row != nil && w.row.Problem != "" {
		problems = append(problems, w.row.Problem)
	}
	if id := marked.Identity(w.Config); w.row != nil && w.g.Kind == "lxc" && w.row.Identity != "" && id != "" && !marked.Same(w.row.Identity, id) {
		problems = append(problems, "The cards of this container were changed outside of ProxCenter. Check that it is still the same one.")
	}
	switch {
	case w.row == nil && w.marked() && w.foreign() == "":
		return "changed", append(problems, "This guest has lists or rules of a wall that this server does not know, such as from another cluster or from before an older database came back. Nobody keeps them up to date. Switch the wall on to take them over, or off to take them away.")
	case w.row == nil || w.row.State == listed || !p.needed() && !w.row.begun():
		return Open, problems
	case w.row.State == paused:
		return paused, append(problems, "Walls rest since the configuration was imported.")
	case w.row.Up == nil || w.row.begun():
		return waiting, problems
	}
	if gone := w.byHand(p); len(gone) > 0 {
		return "changed", append(problems, gone...)
	}
	if !w.Cluster {
		return waiting, append(problems, "The firewall of the cluster is off, so nothing is filtered.")
	}
	if len(w.changes(p, false)) > 0 {
		return waiting, append(problems, "The lists of the cards are behind. The server brings them up to date within a few minutes.")
	}
	for _, card := range p.unheld(w.Runs) {
		problems = append(problems, card+" gets its firewall when the guest is started the next time.")
		state = waiting
	}
	switch {
	case state != "":
		return state, problems
	case !w.row.Spoofing:
		return Open, problems
	}
	for _, l := range p.Lists {
		if l.How == Wide || slices.ContainsFunc(l.Old, func(o old) bool { return !o.Net.IsSingleIP() }) {
			return Wide, problems
		}
	}
	return held, problems
}

// refused says which addresses do not count, and why.
func (p plan) refused() (out []string) {
	for _, name := range slices.Sorted(maps.Keys(p.Allowed)) {
		for _, r := range p.Allowed[name].Refused {
			out = append(out, fmt.Sprintf("%s has the address %s in its configuration or as an extra one. It does not count, because %s.", name, r.IP, because[r.Why]))
		}
	}
	return out
}

var because = map[string]string{
	"gateway": "it is the gateway",
	"taken":   "another guest or a balancer has it",
	"outside": "it is not one for guests of this network",
	"other":   "another one was given to the card",
}

// byHand says what somebody switched off after the wall was put up. It stays so
// until a person puts it right.
func (w *work) byHand(p plan) (out []string) {
	if w.tornDown(p) {
		return []string{"Somebody took the wall away in Proxmox."}
	}
	for _, f := range lacking(w.Options, p) {
		if what := map[string]string{"enable": "the firewall of the guest", "ipfilter": "the filter for addresses", "macfilter": "the filter for hardware addresses"}[f[0]]; what != "" {
			out = append(out, "Somebody switched off "+what+".")
		}
		if f[0] == "policy_out" {
			out = append(out, "Somebody changed the policy for what goes out, so nothing is blocked.")
		}
	}
	if open := p.unheld(w.Config); len(open) > 0 {
		out = append(out, "The firewall of "+strings.Join(open, " and ")+" is off.")
	}
	for _, card := range slices.Sorted(maps.Keys(p.Lists)) {
		if one := w.Sets[setOf(card)]; one != nil && slices.ContainsFunc(one.Entries, func(e entry) bool { return !e.ours() }) {
			out = append(out, "Somebody added addresses to the list of "+card+".")
		}
	}
	return out
}
