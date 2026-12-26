package walls

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Mark starts the comment of everything that belongs to a wall.
const Mark = firewall.WallMark

func marks(comment any) bool {
	text, _ := comment.(string)
	return strings.HasPrefix(strings.TrimSpace(text), Mark)
}

// setOf is the name Proxmox gives the list of a card, and workOf the one under
// which a new list is filled. A list that is half full would cut the card off.
func setOf(card string) string  { return "ipfilter-" + card }
func workOf(card string) string { return "pcw-" + card }

func (g Guest) number() string { return strconv.Itoa(g.VMID) }
func (g Guest) path(rest string) string {
	return "/nodes/" + proxmox.Escape(g.Node) + "/" + g.Kind + "/" + g.number() + rest
}
func (g Guest) wall(rest string) string { return firewall.GuestPath(g.Kind, g.Node, g.number()) + rest }

// sight is what Proxmox shows of a guest and its firewall.
type sight struct {
	Cluster bool   // the firewall of the cluster is on
	Config  object // what it has after its next start
	Runs    object // what it runs with, nil when it is off
	Started time.Time
	Options object
	Rules   []object
	Sets    map[string]*set // those for cards
	digest  string          // of the names of all sets
}

// set is a list of addresses for a card.
type set struct {
	Name, Comment string
	Entries       []entry
}

type entry struct {
	Net     netip.Prefix // not valid for an alias
	Name    string       // as Proxmox has it
	Not     bool         // an exception
	Comment string
	digest  string
}

func (s *set) ours() bool  { return marks(s.Comment) }
func (e entry) ours() bool { return marks(e.Comment) && !e.Not && e.Net.IsValid() }

// silent reports whether nobody can ask the node of a guest.
func silent(err error) bool {
	var lost *proxmox.ConnError
	var no *proxmox.StatusError
	return errors.As(err, &lost) || errors.As(err, &no) && no.Status >= 595 && no.Status <= 599
}

var errGone = errors.New("the guest is not there")

// find looks for the node of a guest again after an error that says it is not on
// the one we thought, or that this one does not answer.
func (d *desk) find(ctx context.Context, g *Guest, err error) error {
	if !guests.IsGone(err) && !silent(err) {
		return err
	}
	node, lost := guests.Locate(ctx, d.k.Proxmox, g.Conn, g.Kind, g.number())
	switch {
	case lost != nil:
		return lost
	case node == "":
		return errGone
	case node == g.Node && silent(err):
		return nil // it is there, and nobody can ask it
	case node == g.Node:
		return err
	}
	g.Node = node
	return nil
}

// look reads a guest. It may have moved to another node: then g says so.
func (d *desk) look(ctx context.Context, g *Guest) (*sight, error) {
	s := &sight{}
	err := d.readConfig(ctx, *g, s)
	if err != nil {
		if err = d.find(ctx, g, err); err == nil {
			err = d.readConfig(ctx, *g, s)
		}
	}
	if err != nil {
		return nil, err
	}
	options, err := proxmox.Get[object](ctx, d.k.Proxmox, g.Conn, "/cluster/firewall/options")
	if err != nil {
		return nil, err
	}
	s.Cluster = firewall.IsOn(options)
	if err := d.readFirewall(ctx, *g, s); err != nil {
		return nil, err
	}
	return s, d.readSets(ctx, *g, s)
}

// configOf reads only the configuration of a guest. It may have moved to another node.
func (d *desk) configOf(ctx context.Context, g *Guest) (config object, err error) {
	read := func() error {
		config, err = proxmox.Get[object](ctx, d.k.Proxmox, g.Conn, g.path("/config"))
		if err == nil && config == nil {
			err = errors.New("the node shows no configuration of the guest")
		}
		return err
	}
	if read() != nil {
		if err = d.find(ctx, g, err); err == nil {
			err = read()
		}
	}
	return config, err
}

func (d *desk) readConfig(ctx context.Context, g Guest, s *sight) (err error) {
	if s.Config, err = proxmox.Get[object](ctx, d.k.Proxmox, g.Conn, g.path("/config")); err != nil {
		return err
	}
	if s.Config == nil {
		return errors.New("the node shows no configuration of the guest")
	}
	at := time.Now()
	now, err := proxmox.Get[object](ctx, d.k.Proxmox, g.Conn, g.path("/status/current"))
	if err != nil {
		return err
	}
	if s.Runs = nil; now["status"] == "stopped" {
		return nil
	}
	up, _ := loose.Numeric(now["uptime"])
	s.Started = at.Add(-time.Duration(up) * time.Second)
	s.Runs, err = proxmox.Get[object](ctx, d.k.Proxmox, g.Conn, g.path("/config?current=1"))
	return err
}

func (d *desk) readFirewall(ctx context.Context, g Guest, s *sight) (err error) {
	if s.Options, err = proxmox.Get[object](ctx, d.k.Proxmox, g.Conn, g.wall("/options")); err == nil {
		s.Rules, err = proxmox.Get[[]object](ctx, d.k.Proxmox, g.Conn, g.wall("/rules"))
	}
	return err
}

// readSets reads the lists for cards. cards are those that matter, or none for
// all.
func (d *desk) readSets(ctx context.Context, g Guest, s *sight, cards ...string) error {
	rows, err := proxmox.Get[[]object](ctx, d.k.Proxmox, g.Conn, g.wall("/ipset"))
	if err != nil {
		return err
	}
	s.Sets, s.digest = map[string]*set{}, ""
	for _, r := range rows {
		one := &set{Name: loose.Text(r["name"])}
		one.Comment, _ = r["comment"].(string)
		s.digest, _ = r["digest"].(string)
		card, isOurs := strings.CutPrefix(one.Name, "pcw-")
		if !isOurs {
			card, isOurs = strings.CutPrefix(one.Name, "ipfilter-")
		}
		if !isOurs || len(cards) > 0 && !slices.Contains(cards, card) {
			continue
		}
		entries, err := proxmox.Get[[]object](ctx, d.k.Proxmox, g.Conn, g.wall("/ipset/"+proxmox.Escape(one.Name)))
		if err != nil {
			return err
		}
		for _, r := range entries {
			e := entry{Name: loose.Text(r["cidr"]), Not: isOn(r["nomatch"])}
			e.Comment, _ = r["comment"].(string)
			e.digest, _ = r["digest"].(string)
			if p, err := netip.ParsePrefix(e.Name); err == nil {
				e.Net = p.Masked()
			} else if ip, err := netip.ParseAddr(e.Name); err == nil {
				e.Net = only(ip)
			}
			one.Entries = append(one.Entries, e)
		}
		s.Sets[one.Name] = one
	}
	return nil
}

func isOn(v any) bool { n, ok := loose.Numeric(v); return ok && n == 1 }

// foreign names a list for a card that somebody made by hand.
func (s *sight) foreign() string {
	for _, one := range s.Sets {
		if !one.ours() {
			return one.Name
		}
	}
	return ""
}

// marked reports whether anything of ours is left at the guest.
func (s *sight) marked() bool {
	for _, one := range s.Sets {
		if one.ours() {
			return true
		}
	}
	return slices.ContainsFunc(s.Rules, func(r object) bool { return marks(r["comment"]) })
}

// unfiltered names the cards whose firewall is off.
func unfiltered(config object) (out []string) {
	for _, card := range marked.Cards(config) {
		if !firewall.HasFilter(loose.Text(config[card])) {
			out = append(out, card)
		}
	}
	return out
}

func nameIn(kind string, config object) string {
	key := "name"
	if kind == "lxc" {
		key = "hostname"
	}
	name, _ := config[key].(string)
	return name
}

// called is how a guest is named to people.
func (g Guest) called(name string) string {
	return strings.TrimSpace(fmt.Sprintf("%d %s", g.VMID, name))
}
