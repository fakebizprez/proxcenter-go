package publicips

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// This file is about what comes in by the card: nothing but what its openings say. The
// last of our rules refuses the rest, and is there before the card. The openings stand
// above it.

// Opening lets something in from outside.
type Opening struct {
	Proto string `json:"proto"` // tcp, udp or icmp
	Ports string `json:"ports"` // such as 80,443,8000:8100
	From  string `json:"from"`  // an address or a network, or "" for everybody
	Note  string `json:"note"`
}

const (
	mostOpen = 20
	allElse  = held.Mark + " all else"
)

// opened checks what a tenant wants to open, and writes it as Proxmox does. A refusal
// names the field, such as open.0.ports.
func opened(all []Opening) ([]Opening, error) {
	if len(all) > mostOpen {
		return nil, wrong("open", "An address has up to 20 openings")
	}
	out := []Opening{}
	for i, o := range all {
		at := "open." + strconv.Itoa(i) + "."
		o.Ports = strings.ReplaceAll(strings.ReplaceAll(o.Ports, " ", ""), "-", ":")
		o.Note = strings.TrimSpace(o.Note)
		switch {
		case o.Proto == "icmp" && o.Ports != "":
			return nil, wrong(at+"ports", "ICMP has no ports")
		case o.Proto != "icmp" && o.Proto != "tcp" && o.Proto != "udp":
			return nil, wrong(at+"proto", "The protocol is tcp, udp or icmp")
		case o.Proto != "icmp" && o.Ports == "":
			return nil, wrong(at+"ports", "Name the ports, such as 80,443 or 8000:8100")
		}
		if err := firewall.CheckPorts(o.Ports); err != nil {
			return nil, wrong(at+"ports", err.Error())
		}
		if o.From != "" {
			net, err := netip.ParsePrefix(o.From)
			if a, single := netip.ParseAddr(o.From); single == nil && a.Is4() {
				net, err = netip.PrefixFrom(a, 32), nil
			}
			if err != nil || !net.Addr().Is4() {
				return nil, wrong(at+"from", o.From+" is no IPv4 address and no network such as 198.51.100.0/24")
			}
			switch o.From = net.Masked().String(); {
			case net.Bits() == 0:
				o.From = "" // Proxmox reads such a network in different ways
			case net.IsSingleIP():
				o.From = net.Addr().String()
			}
		}
		if noted(o.Note) != nil {
			return nil, wrong(at+"note", "The note of an opening is one line of up to 200 characters")
		}
		if !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out, nil
}

// rule is one of ours at a card.
type rule struct {
	Card, Action string
	Opening      // its note is the comment
}

func (w *work) closing() rule { return rule{w.Card, "DROP", Opening{Note: allElse}} }

func (w *work) opens(o Opening) rule {
	o.Note = strings.TrimSpace(held.Mark + " " + o.Note)
	return rule{w.Card, "ACCEPT", o}
}

func (r rule) form() proxmox.Form {
	form := proxmox.Form{{"type", "in"}, {"action", r.Action}, {"enable", "1"}, {"iface", r.Card}}
	for _, f := range [][2]string{{"proto", r.Proto}, {"dport", r.Ports}, {"source", r.From}} {
		if f[1] != "" {
			form.Add(f[0], f[1])
		}
	}
	form.Add("comment", r.Note)
	return form
}

// field reads one of a rule of Proxmox. A port may come as a number.
func field(r object, key string) string {
	if r[key] == nil {
		return ""
	}
	return strings.TrimSpace(loose.Text(r[key]))
}

func isOn(v any) bool { n, ok := loose.Numeric(v); return ok && n == 1 }

// is reports whether a rule of Proxmox is exactly this one.
func (r rule) is(o object) bool {
	return r.does(o) && firewall.SameComment(r.Note, field(o, "comment"))
}

// does is the same, whatever the comment is.
func (r rule) does(o object) bool {
	for _, key := range []string{"dest", "sport", "macro", "icmp-type"} {
		if field(o, key) != "" {
			return false
		}
	}
	return isOn(o["enable"]) && field(o, "type") == "in" &&
		r == rule{field(o, "iface"), field(o, "action"), Opening{field(o, "proto"), field(o, "dport"), field(o, "source"), r.Note}}
}

func isOurs(r object) bool { return strings.HasPrefix(field(r, "comment"), held.Mark) }

// letsIn reports whether a rule of somebody else can let something in by a card. Of a
// group nobody knows it here.
func letsIn(r object, card string) bool {
	kind, iface := field(r, "type"), field(r, "iface")
	return isOn(r["enable"]) && !isOurs(r) && (iface == "" || iface == card) && (kind == "group" || kind == "in" && field(r, "action") == "ACCEPT")
}

// closedAt is the place of the rule that refuses all else, or -1.
func (w *work) closedAt(rules []object) int { return slices.IndexFunc(rules, w.closing().is) }

// alsoOpen names what somebody else lets in by the card, because it stands above our
// last rule.
func (w *work) alsoOpen(rules []object) []string {
	out := []string{}
	for _, r := range rules[:max(w.closedAt(rules), 0)] {
		if letsIn(r, w.Card) {
			out = append(out, walls.RuleText(r))
		}
	}
	return out
}

// nextRule is what is changed next, so that our rules are those of the openings. What
// lets in goes above the rule that refuses, and what is not wanted any more goes last.
// first puts that rule above everything that would let something in without us.
func (w *work) nextRule(rules []object, open []Opening, first bool) *firewall.Write {
	at := w.closedAt(rules)
	if at < 0 || first && len(w.alsoOpen(rules)) > 0 {
		return firewall.Post(w.wall("/rules"), w.closing().form(), "")
	}
	var spare []int // places of ours that nobody wants, or that are there twice
	for i, r := range rules {
		wanted := i == at || i < at && slices.ContainsFunc(open, func(o Opening) bool {
			return w.opens(o).is(r) && !slices.ContainsFunc(rules[:i], w.opens(o).is)
		})
		if isOurs(r) && !wanted {
			spare = append(spare, i)
		}
	}
	for _, o := range slices.Backward(open) {
		if slices.ContainsFunc(rules[:at], w.opens(o).is) {
			continue
		}
		// Of rules that do the same, one that is spare may stay until this one is there.
		// More are what Proxmox made of it before, and must not pile up.
		twins := slices.DeleteFunc(slices.Clone(spare), func(i int) bool { return i > at || !w.opens(o).does(rules[i]) })
		if len(twins) > 1 {
			return w.dropRule(twins[0], rules[twins[0]])
		}
		return firewall.Post(w.wall("/rules"), w.opens(o).form(), "")
	}
	if len(spare) > 0 {
		return w.dropRule(spare[0], rules[spare[0]])
	}
	return nil
}

func (w *work) dropRule(at int, r object) *firewall.Write {
	return firewall.Delete(w.wall("/rules/"+strconv.Itoa(at)), field(r, "digest"))
}

func (w *work) rules(ctx context.Context) ([]object, error) {
	return proxmox.Get[[]object](ctx, w.Proxmox, w.conn, w.wall("/rules"))
}

func (w *work) changeRules(ctx context.Context, next func([]object) *firewall.Write) error {
	changed := false
	defer func() {
		if changed {
			firewall.Changed(w.Kit, w.conn, w.Kind, strconv.Itoa(w.VMID))
		}
	}()
	return firewall.Change(ctx, w.Proxmox, w.conn, Settling, func(ctx context.Context) (*firewall.Write, error) {
		all, err := w.rules(ctx)
		if err != nil {
			return nil, err
		}
		one := next(all)
		changed = changed || one != nil
		return one, nil
	})
}

// setRules brings our rules to the openings of the address.
func (w *work) setRules(ctx context.Context, first bool) error {
	return w.changeRules(ctx, func(all []object) *firewall.Write { return w.nextRule(all, w.Open, first) })
}

// dropRules takes all of our rules away. The one that refuses goes last.
func (w *work) dropRules(ctx context.Context) error {
	return w.changeRules(ctx, func(all []object) *firewall.Write {
		for i, r := range all {
			if isOurs(r) {
				return w.dropRule(i, r)
			}
		}
		return nil
	})
}

var errBusy = &api.Refusal{Status: http.StatusConflict, Body: object{"error": "Work on this address still goes on. Try again in a moment.", "code": "PUBLIC_IP_BUSY"}}
