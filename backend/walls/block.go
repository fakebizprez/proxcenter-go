package walls

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file is about the second protection: a guest that opens no connection by
// itself. The policy for what goes out refuses, and rules of ours on top let it ask
// its name servers and go where a person allowed it.

// way is what a guest may open although outbound traffic is blocked.
type way struct {
	To    string `json:"to"`    // an address or a network
	Proto string `json:"proto"` // tcp, udp, icmp or "" for all
	Ports string `json:"ports"` // such as 80,443,8000:8100, or "" for all
	Note  string `json:"note"`
}

const (
	mostWays    = 30
	mostServers = 8
)

// readWays checks what a person allows, and writes it as Proxmox does.
func readWays(all []way) ([]way, error) {
	out := []way{}
	const field = "outbound.allowed.%d."
	for i, a := range all {
		to, err := netip.ParsePrefix(a.To)
		if ip, single := netip.ParseAddr(a.To); single == nil && ip.Zone() == "" {
			to, err = only(ip), nil
		}
		if err != nil || to.Addr().Is4In6() {
			return nil, at(bad("%s is no address and no network", a.To), field+"to", i)
		}
		a.To, a.Note = text(to.Masked()), strings.TrimSpace(a.Note)
		a.Ports = strings.ReplaceAll(strings.ReplaceAll(a.Ports, " ", ""), "-", ":")
		switch a.Proto {
		case "tcp", "udp":
			if err := firewall.CheckPorts(a.Ports); err != nil {
				return nil, at(err, field+"ports", i)
			}
		case "icmp", "":
			if a.Ports != "" {
				return nil, at(bad("Ports need the protocol tcp or udp"), field+"ports", i)
			}
		default:
			return nil, at(bad("The protocol is tcp, udp, icmp or any"), field+"proto", i)
		}
		if err := checkNote(a.Note); err != nil {
			return nil, at(err, field+"note", i)
		}
		if len(out) == mostWays {
			return nil, bad("At most %d destinations can be allowed", mostWays)
		}
		out = append(out, a)
	}
	return out, nil
}

// readServers checks the name servers that a person types in.
func readServers(all []string) ([]string, error) {
	const field = "outbound.dns"
	out := []string{}
	for _, one := range all {
		ip, err := address(one)
		if err != nil {
			return nil, at(err, field)
		}
		if !asked(ip) {
			return nil, at(bad("%s cannot be the name server of a guest", one), field)
		}
		if name := ip.String(); !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	if len(out) > mostServers {
		return nil, at(bad("A guest has at most %d name servers", mostServers), field)
	}
	return out, nil
}

// asked reports whether a guest can ask a name server with this address over its
// network.
func asked(ip netip.Addr) bool { return ip.IsValid() && ip.IsGlobalUnicast() && ip.Zone() == "" }

func serversIn(list string) (out []netip.Addr) {
	for _, one := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(" ,;\t\r\n", r) }) {
		if ip, err := netip.ParseAddr(one); err == nil && asked(ip) && !slices.Contains(out, ip) {
			out = append(out, ip)
		}
	}
	return out
}

// server is a name server that a blocked guest may ask.
type server struct {
	IP netip.Addr `json:"ip"`
	// Since is when it stopped to be one of the guest. A guest that runs still
	// asks it.
	Since *time.Time `json:"since,omitempty"`
}

// serversOf finds the name servers of a guest with some configuration: its own, or
// those of its networks. Nil means that it gets those of its node.
func (w *work) serversOf(config object) []netip.Addr {
	out := serversIn(loose.Text(config["nameserver"]))
	if len(out) > 0 {
		return out
	}
	for _, card := range marked.Cards(config) {
		if n := w.nets.of(config, card); n != nil {
			for _, ip := range n.Servers {
				if !slices.Contains(out, ip) {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// askNode reads the name servers of the node, when the guest has no others.
func (w *work) askNode(ctx context.Context) error {
	needed := func(config object) bool { return config != nil && len(w.serversOf(config)) == 0 }
	if !needed(w.Config) && !needed(w.Runs) && !needed(w.next) {
		return nil
	}
	dns, err := proxmox.Get[object](ctx, w.k.Proxmox, w.g.Conn, "/nodes/"+proxmox.Escape(w.g.Node)+"/dns")
	if err != nil {
		return err
	}
	w.nodes = serversIn(fmt.Sprintf("%v %v %v", dns["dns1"], dns["dns2"], dns["dns3"]))
	return nil
}

// servers returns the name servers that a guest may ask: those a person typed in, or
// else those of the configurations it may have, and those it still uses.
func (w *work) servers(s settings, at time.Time, configs ...object) (out []server, notes []string) {
	add := func(ip netip.Addr, since *time.Time) {
		if !slices.ContainsFunc(out, func(o server) bool { return o.IP == ip }) {
			out = append(out, server{ip, since})
		}
	}
	if s.DNS != nil {
		for _, one := range s.DNS {
			if ip, err := netip.ParseAddr(one); err == nil {
				add(ip, nil)
			}
		}
		return out, nil
	}
	for _, config := range configs {
		if config == nil {
			continue
		}
		found := w.serversOf(config)
		if len(found) == 0 {
			found = w.nodes
		}
		for _, ip := range found {
			add(ip, nil)
		}
	}
	if w.row == nil || !w.row.Blocked {
		return out, nil
	}
	lost := len(out) == 0
	if lost && len(w.row.Servers) > 0 {
		notes = []string{"No name server of this guest can be found any more. It may go on asking those it had."}
	}
	for _, had := range w.row.Servers {
		since := had.Since
		if since == nil {
			since = &at
		}
		switch {
		case lost:
			add(had.IP, had.Since)
		case w.Runs != nil && !w.Started.After(since.Add(slack)):
			add(had.IP, since)
		}
	}
	return out, notes
}

// rule is one of our rules. It lets something out.
type rule struct{ Dest, Proto, Ports, Comment string }

// The comments of our rules say what each is for, so that a copy or a restored guest
// can be read again.
const (
	forServer = Mark + " name server"
	byPerson  = forServer + ", typed in"
	forWay    = Mark + " allowed"
)

// halves are what Proxmox takes for everything. A network with a prefix of 0 is read
// in different ways.
var halves = map[string]string{"0.0.0.0/0": "0.0.0.0/1,128.0.0.0/1", "::/0": "::/1,8000::/1"}

func rulesFor(s settings, servers []server) (out []rule) {
	comment := forServer
	if s.DNS != nil {
		comment = byPerson
	}
	for _, one := range servers {
		for _, proto := range []string{"udp", "tcp"} {
			out = append(out, rule{one.IP.String(), proto, "53", comment})
		}
	}
	for _, a := range s.Allowed {
		if r := a.rule(); !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	return out
}

func (a way) rule() rule {
	r := rule{a.To, a.Proto, a.Ports, forWay}
	if all, is := halves[a.To]; is {
		r.Dest = all
	}
	if a.Proto == "icmp" && strings.Contains(a.To, ":") {
		r.Proto = "ipv6-icmp"
	}
	if a.Note != "" {
		r.Comment += ": " + a.Note
	}
	return r
}

func (r rule) form() proxmox.Form {
	form := proxmox.Form{{"type", "out"}, {"action", "ACCEPT"}, {"enable", "1"}, {"dest", r.Dest}}
	if r.Proto != "" {
		form.Add("proto", r.Proto)
	}
	if r.Ports != "" {
		form.Add("dport", r.Ports)
	}
	form.Add("comment", r.Comment)
	return form
}

// same reports whether a rule of Proxmox is exactly this one.
func (r rule) same(o object) bool {
	return r.does(o) && firewall.SameComment(r.Comment, word(o["comment"]))
}

// does is same, whatever the comment is.
func (r rule) does(o object) bool {
	for _, key := range []string{"source", "sport", "macro", "iface", "icmp-type"} {
		if word(o[key]) != "" {
			return false
		}
	}
	log := word(o["log"])
	return word(o["type"]) == "out" && word(o["action"]) == "ACCEPT" && isOn(o["enable"]) && (log == "" || log == "nolog") &&
		r == rule{word(o["dest"]), word(o["proto"]), word(o["dport"]), r.Comment}
}

func (r rule) words() string {
	if strings.HasPrefix(r.Comment, forServer) {
		return "ask the name server " + r.Dest
	}
	return "open connections to " + r.target()
}

// target says where a rule lets a guest go.
func (r rule) target() string {
	to := r.Dest
	for whole, parts := range halves {
		if parts == to {
			to = whole
		}
	}
	if r.Proto != "" {
		to += " with " + strings.TrimPrefix(r.Proto, "ipv6-")
	}
	if r.Ports != "" {
		to += " port " + r.Ports
	}
	return to
}

// letOut returns the rules of people that let something out, also inside a security
// group. Those of zones are only about what comes in.
func (s *sight) letOut() (out []object) {
	for _, r := range s.Rules {
		group := r["type"] == "group" && !strings.HasPrefix(word(r["action"]), firewall.Prefix)
		if isOn(r["enable"]) && !marks(r["comment"]) && (group || r["type"] == "out" && r["action"] == "ACCEPT") {
			out = append(out, r)
		}
	}
	return out
}

func (s *sight) others() int { return len(s.letOut()) }

// isBlocked reads from the firewall of a copy or a restored guest whether its source
// was blocked, and what it was allowed. found are its name servers that nobody had
// typed in.
func (s *sight) isBlocked() (out settings, found []string, is bool) {
	is = refuses(s.Options["policy_out"]) && slices.ContainsFunc(s.Rules, func(r object) bool { return marks(r["comment"]) })
	for _, r := range s.Rules {
		dest := word(r["dest"])
		switch comment := word(r["comment"]); {
		case comment == byPerson && !slices.Contains(out.DNS, dest):
			out.DNS = append(out.DNS, dest)
		case comment == forServer && !slices.Contains(found, dest):
			found = append(found, dest)
		case strings.HasPrefix(comment, forWay):
			a := way{To: dest, Proto: strings.TrimPrefix(word(r["proto"]), "ipv6-"), Ports: word(r["dport"]), Note: strings.TrimPrefix(strings.TrimPrefix(comment, forWay), ": ")}
			for whole, parts := range halves {
				if parts == dest {
					a.To = whole
				}
			}
			out.Allowed = append(out.Allowed, a)
		}
	}
	if len(found) == 0 && out.DNS == nil {
		out.DNS = []string{} // a person said that there are none
	}
	out.Blocked = is
	return out, found, is
}

// word reads a field of a rule. A port may come as a number.
func word(v any) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(loose.Text(v))
}

// addRules lets out what a blocked guest may open. A new rule goes on top.
func (w *work) addRules(ctx context.Context, p plan) error {
	if len(p.Rules) == 0 {
		return nil
	}
	return w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.readFirewall(ctx, w.g, w.sight); err != nil {
			return nil, err
		}
		for _, want := range slices.Backward(p.Rules) {
			if slices.ContainsFunc(w.Rules, want.same) {
				continue
			}
			// Of rules that do the same, one that is too much may stay until this one is
			// there. More are what Proxmox made of it before, and must not pile up.
			twins := slices.DeleteFunc(w.tooMuch(p), func(i int) bool { return !want.does(w.Rules[i]) })
			if len(twins) > 1 {
				return w.dropRule(twins[0]), nil
			}
			return firewall.Post(w.g.wall("/rules"), want.form(), ""), nil
		}
		return nil, nil
	})
}

// tooMuch returns the places of rules of ours that a plan does not have, or that are
// there twice.
func (s *sight) tooMuch(p plan) (out []int) {
	for i, r := range s.Rules {
		if !marks(r["comment"]) {
			continue
		}
		j := slices.IndexFunc(p.Rules, func(want rule) bool { return want.same(r) })
		if j < 0 || slices.ContainsFunc(s.Rules[:i], p.Rules[j].same) {
			out = append(out, i)
		}
	}
	return out
}

func (w *work) dropRules(ctx context.Context, p plan) error {
	if len(w.tooMuch(p)) == 0 {
		return nil
	}
	return w.change(ctx, func(ctx context.Context) (*firewall.Write, error) {
		if err := w.readFirewall(ctx, w.g, w.sight); err != nil {
			return nil, err
		}
		all := w.tooMuch(p)
		if len(all) == 0 {
			return nil, nil
		}
		return w.dropRule(all[0]), nil
	})
}

func (w *work) dropRule(at int) *firewall.Write {
	digest, _ := w.Rules[at]["digest"].(string)
	return firewall.Delete(w.g.wall("/rules/"+strconv.Itoa(at)), digest)
}

// mayBlock refuses to block what goes out where that would do nothing, or cut the
// guest off from name servers that nobody knows.
func (w *work) mayBlock(want settings, before bool) error {
	if !w.Cluster && !before {
		return conflict("CLUSTER_FIREWALL_OFF", "The firewall of the cluster is off, so nothing would be blocked. Your provider can switch it on", nil)
	}
	if found, _ := w.servers(want, time.Now(), w.Config, w.Runs); want.DNS == nil && len(found) == 0 {
		return conflict("NO_NAME_SERVERS", "No name server of this guest is known, neither from its configuration nor from its network or its node. Type them in, or say that there are none", nil)
	}
	return nil
}
