package walls

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// slack is what the uptime of a guest may be wrong by. Proxmox counts whole
// seconds.
const slack = 3 * time.Second

// work is a look at one guest, with all that decides about its wall.
type work struct {
	*desk
	g   Guest
	row *row // nil when nothing is stored
	*sight
	nets    map[string]*network // by bridge
	claims  []claim
	next    object         // a configuration that is about to be written, if there is one
	changed bool           // something was sent to Proxmox
	dropped []netip.Prefix // extra addresses that a person takes away now
	byJob   bool           // no request asked for this
}

// open reads all about a guest.
func (d *desk) open(ctx context.Context, g Guest) (*work, error) { return d.openFor(ctx, g, nil) }

// openFor is open for a guest whose configuration is about to be another one.
func (d *desk) openFor(ctx context.Context, g Guest, next object) (*work, error) {
	w := &work{desk: d, g: g, next: next}
	var err error
	if w.sight, err = d.look(ctx, &w.g); err != nil {
		return nil, err
	}
	if err := w.stored(ctx); err != nil {
		return nil, err
	}
	return w, nil
}

// stored reads what the database says about the guest and its networks.
func (w *work) stored(ctx context.Context) (err error) {
	if w.row, err = rowOf(ctx, w.k.DB, w.g); err != nil {
		return err
	}
	if w.nets, err = networksOf(ctx, w.k.DB, w.g.Conn.ID, w.next, w.Config, w.Runs); err != nil {
		return err
	}
	var subnets []string
	for _, n := range w.nets {
		if n != nil && n.Subnet != "" {
			subnets = append(subnets, n.Subnet)
		}
	}
	w.claims, err = claimsOf(ctx, w.k.DB, w.g, subnets)
	return err
}

func (w *work) before(card string) (list, bool) {
	if w.row == nil {
		return list{}, false
	}
	l, there := w.row.Lists[card]
	return l, there
}

func bridgeOf(config object, card string) string {
	bridge, _ := ipam.Line(loose.Text(config[card]))
	return bridge
}

// plan is how the lists of a guest should be.
type plan struct {
	Allowed map[string]Allowed
	Lists   map[string]list
	Notes   []string // what a person should know about them
}

// plan works out the lists for a configuration, which may be one that is still
// to be written. While a card is still what now says, a list that was held does
// not open: a guest that leaves a network would have a moment to pass for
// somebody there.
func (w *work) plan(config, now object, on bool) plan {
	p := plan{Allowed: w.g.cards(config, w.nets, w.claims, on), Lists: map[string]list{}}
	from := map[string]object{}
	for name := range p.Allowed {
		from[name] = config
	}
	if now != nil {
		for name, a := range w.g.cards(now, w.nets, w.claims, on) {
			next, stays := p.Allowed[name]
			if !stays || next.How == Open && a.How != Open {
				p.Allowed[name], from[name] = a, now
				continue
			}
			// What it may use in its next network may belong to somebody in this one.
			if n := w.nets[bridgeOf(now, name)]; n != nil && bridgeOf(now, name) != bridgeOf(config, name) && !next.Only && next.How != Open {
				var left []netip.Prefix
				for _, one := range next.List {
					left = append(left, minus(one, append(w.g.others(n, w.claims, For{}), only(n.Gateway)))...)
				}
				next.List = tidied(left)
				p.Allowed[name] = next
			}
		}
	}
	at := time.Now().UTC()
	for name, a := range p.Allowed {
		bridge := bridgeOf(from[name], name)
		l := list{Bridge: bridge, How: a.How, Entries: a.List}
		n := w.nets[bridge]
		if n != nil {
			l.Subnet = n.Subnet
		}
		if had, there := w.before(name); on && there && n == nil && a.How == Open && had.Subnet != "" && had.How != Open && had.Bridge == bridge {
			// The network is not managed for the moment. That is no reason to open it.
			p.Notes = append(p.Notes, fmt.Sprintf("The addresses of the network %s are not managed any more. %s keeps its list.", bridge, name))
			a.How, a.List, l = had.How, had.Entries, had
			a.Uses = nil
			for _, e := range had.Entries {
				a.Uses = append(a.Uses, Use{e, Network})
			}
			p.Allowed[name], p.Lists[name] = a, l
			continue
		}
		if !a.Only && a.How != Open {
			l.Old = w.leaving(name, a, at)
			for _, o := range l.Old {
				l.Entries = append(l.Entries, o.Net)
			}
			l.Entries = tidied(l.Entries)
		}
		p.Lists[name] = l
	}
	slices.Sort(p.Notes)
	return p
}

// unheld names the cards that the plan holds to a list and that have their
// firewall off. One that may send everything needs none.
func (p plan) unheld(config object) (out []string) {
	for _, card := range unfiltered(config) {
		if p.Lists[card].How != Open {
			out = append(out, card)
		}
	}
	return out
}

// leaving returns what a card may not use any more, but keeps until the guest is
// off or was started anew, because a guest that runs still uses it. What somebody
// else has goes at once.
func (w *work) leaving(card string, a Allowed, at time.Time) (out []old) {
	had, there := w.before(card)
	s := w.Sets[setOf(card)]
	if !there || w.Runs == nil || s == nil || had.How != Held && had.How != Wide {
		return nil
	}
	holes, subnet := slices.Clone(w.dropped), ""
	if n := w.nets[bridgeOf(w.Runs, card)]; n != nil {
		holes, subnet = append(append(holes, w.g.others(n, w.claims, For{})...), only(n.Gateway)), n.Subnet
	}
	for _, e := range s.Entries {
		if !e.ours() || e.Net == nobody || within(a.List, e.Net) || !within(had.Entries, e.Net) {
			continue
		}
		since := at
		for _, o := range had.Old {
			if o.Net.Overlaps(e.Net) && o.Since.Before(since) {
				since = o.Since
			}
		}
		if w.Started.After(since.Add(slack)) {
			continue
		}
		for _, p := range minus(e.Net, holes) {
			if !within(a.List, p) {
				out = append(out, old{p, subnet, since})
			}
		}
	}
	return out
}

// lacking returns what the options of a guest lack for its wall. One whose
// firewall was off stays open for what comes in.
func lacking(options object) proxmox.Form {
	form := proxmox.Form{}
	if !firewall.IsOn(options) {
		form.Add("enable", "1")
		if options["policy_in"] != "ACCEPT" {
			form.Add("policy_in", "ACCEPT")
		}
	}
	if !isOn(options["ipfilter"]) {
		form.Add("ipfilter", "1")
	}
	if v, set := options["macfilter"]; set && !isOn(v) {
		form.Add("macfilter", "1")
	}
	return form
}

func refuses(policy any) bool { return policy == "DROP" || policy == "REJECT" }

// wakes says what else takes effect when the wall goes up and some cards get
// their firewall. Nothing of it ever happens by itself.
func (s *sight) wakes(cards []string) (out []string) {
	var rules []string
	for _, r := range s.Rules {
		if isOn(r["enable"]) && !marks(r["comment"]) {
			rules = append(rules, "The rule “"+ruleText(r)+"” takes effect.")
		}
	}
	const most = 20
	if more := len(rules) - most; more > 0 {
		rules = append(rules[:most], fmt.Sprintf("%d more rules take effect.", more))
	}
	if firewall.IsOn(s.Options) {
		// Only cards without a filter are new to a firewall that is on.
		in, _ := s.Options["policy_in"].(string)
		if len(cards) > 0 && (len(rules) > 0 || in != "ACCEPT" || refuses(s.Options["policy_out"])) {
			out = append(out, fmt.Sprintf("The rules and policies of the guest count for %s too. What comes in there gets %s unless a rule says otherwise.", strings.Join(cards, " and "), cmp.Or(in, "DROP")))
		}
		return out
	}
	out = rules
	if refuses(s.Options["policy_in"]) {
		out = append(out, fmt.Sprintf("The policy for what comes in is %s, and becomes ACCEPT, so that the guest stays as open as it is.", s.Options["policy_in"]))
	}
	if refuses(s.Options["policy_out"]) {
		out = append(out, fmt.Sprintf("What goes out gets %s unless a rule says otherwise.", s.Options["policy_out"]))
	}
	for option, what := range map[string]string{"dhcp": "Questions for an address (DHCP) are refused.", "ndp": "The neighbor discovery of IPv6 is refused."} {
		if v, set := s.Options[option]; set && !isOn(v) {
			out = append(out, what)
		}
	}
	slices.Sort(out)
	return out
}

func ruleText(r object) string {
	parts := []string{}
	for _, key := range []string{"type", "action", "macro", "iface", "source", "dest", "proto", "dport", "sport", "comment"} {
		v, _ := r[key].(string)
		if v == "" {
			continue
		}
		if word := map[string]string{"iface": "on", "source": "from", "dest": "to", "dport": "port", "sport": "from port"}[key]; word != "" {
			parts = append(parts, word)
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, " ")
}

// stops says which addresses the running guest uses, by its own account, that it
// may not use when it is held. Link-local ones are left out: nearly every system
// makes up its own, and a managed network has no use for them. A guest may take
// long to answer, so nobody should have to wait for this.
func (w *work) stops(ctx context.Context) (out []string) {
	if w.Runs == nil {
		return nil
	}
	p := w.plan(w.Config, w.Runs, true)
	cards, err := guests.Live(ctx, w.k, w.g.Conn, w.g.Kind, w.g.Node, w.g.number(), w.Runs)
	if err != nil {
		return nil // it says nothing
	}
	for _, name := range marked.Cards(w.Runs) {
		mac := readCard(w.g.Kind, w.Runs, name).mac
		for _, c := range cards {
			if !strings.EqualFold(c.MAC, mac) {
				continue
			}
			for _, address := range c.Addresses {
				address, _, _ = strings.Cut(address, "/")
				ip, err := netip.ParseAddr(address)
				if err == nil && ip.IsGlobalUnicast() && !p.Lists[name].covers(ip) && !w.stopped(name, ip) {
					out = append(out, fmt.Sprintf("The guest says that it uses %s on %s. That stops.", ip, name))
				}
			}
		}
	}
	return out
}

// stopped reports whether a card cannot use an address already.
func (w *work) stopped(card string, ip netip.Addr) bool {
	one := w.Sets[setOf(card)]
	return w.row != nil && w.row.Up != nil && one != nil && !slices.ContainsFunc(one.Entries, func(e entry) bool { return e.Net.IsValid() && e.Net.Contains(ip) })
}

// differs returns what a list has too little and too much. all also counts what
// somebody added by hand. An exception for an address that should be there is too
// much, and has to go first.
func (s *set) differs(want []netip.Prefix, all bool) (missing []netip.Prefix, extra []entry) {
	for _, p := range want {
		if !slices.ContainsFunc(s.Entries, func(e entry) bool { return e.Net == p }) {
			missing = append(missing, p)
		}
	}
	for _, e := range s.Entries {
		if (all || e.ours()) && (e.Not || !slices.Contains(want, e.Net)) {
			extra = append(extra, e)
		}
	}
	return missing, extra
}

// changes says in words what the wall changes in Proxmox. all is whether options,
// cards and entries that somebody changed by hand are put right too.
func (w *work) changes(p plan, all bool) []string {
	out := []string{}
	for _, card := range slices.Sorted(maps.Keys(p.Lists)) {
		missing, extra := p.Lists[card].Entries, []entry(nil)
		if one := w.Sets[setOf(card)]; one != nil {
			missing, extra = one.differs(p.Lists[card].Entries, all)
		}
		if len(missing) > 0 {
			out = append(out, card+" "+p.Allowed[card].words())
		}
		if len(extra) > 0 {
			var names []string
			for _, e := range extra {
				names = append(names, e.Name)
			}
			out = append(out, fmt.Sprintf("%s may not send from %s any more.", card, shortened(names)))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(w.Sets)) {
		card, isList := strings.CutPrefix(name, "ipfilter-")
		if _, stays := p.Lists[card]; isList && !stays && w.Sets[name].ours() {
			out = append(out, "The list of "+card+" goes, because the guest does not have that card any more.")
		}
	}
	if !all {
		return out
	}
	form := lacking(w.Options)
	has := func(key string) bool { return slices.ContainsFunc(form, func(f [2]string) bool { return f[0] == key }) }
	if has("enable") {
		out = append(out, "The firewall of the guest goes on. What comes in stays as open as it is.")
	}
	if has("ipfilter") {
		out = append(out, "The filter for addresses goes on.")
	}
	if has("macfilter") {
		out = append(out, "The filter for hardware addresses goes on. Somebody had switched it off.")
	}
	for _, card := range p.unheld(w.Config) {
		out = append(out, card+" gets its firewall. A running guest may lose this network for a moment.")
	}
	return out
}

func shortened(names []string) string {
	const most = 5
	if more := len(names) - most; more > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:most], ", "), more)
	}
	return strings.Join(names, ", ")
}

// words says what a card may do.
func (a Allowed) words() string {
	switch a.How {
	case Open:
		return "may send from every address, as before."
	case Stopped:
		return "may send nothing."
	}
	var names []string
	for _, u := range a.Uses {
		if u.Why == Lease || u.Why == LinkLocal {
			continue
		}
		name := text(u.Net)
		if u.Why == Network {
			name = "the free addresses of " + name
		}
		names = append(names, name)
	}
	return "may send only from " + shortened(names) + "."
}

// seen is a digest of all that a person looked at. When it is another one later,
// something has changed.
func (w *work) seen(p plan, changes, wakes []string) string {
	sets := map[string]any{}
	for name, s := range w.Sets {
		var entries []string
		for _, e := range s.Entries {
			entries = append(entries, fmt.Sprint(e.Name, e.Not, e.Comment))
		}
		slices.Sort(entries)
		sets[name] = []any{s.Comment, entries}
	}
	lists := map[string][]netip.Prefix{}
	for card, l := range p.Lists {
		lists[card] = l.Entries
	}
	cards := []string{}
	for _, config := range []object{w.Config, w.Runs} {
		for _, name := range marked.Cards(config) {
			cards = append(cards, name+": "+loose.Text(config[name]))
		}
	}
	raw, _ := json.Marshal([]any{w.Cluster, w.Options["digest"], rulesOnly(w.Rules), sets, lists, cards, changes, wakes})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func rulesOnly(rules []object) (out []string) {
	for _, r := range rules {
		out = append(out, fmt.Sprint(ruleText(r), isOn(r["enable"])))
	}
	return out
}
