package zones

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// logLevel is that of our last rules. Hardly anybody else uses it, so the lines
// of these rules are found by it.
const logLevel = "notice"

const atOnce = 4 // a node answers with three workers

// guest is one of the cluster as it is now.
type guest struct {
	VMID             int
	Kind, Node, Name string
	Running          bool
	Template         bool
	Away             bool // its node is off, so nobody can ask it or change it

	Read    bool // its rules are known
	Rules   []line
	Options object // these two only for guests of zones, and those we have to undo
	Config  object
}

func (g guest) called() string { return strings.TrimSpace(strconv.Itoa(g.VMID) + " " + g.Name) }
func (g guest) number() string { return strconv.Itoa(g.VMID) }
func (g guest) wall() string   { return firewall.GuestPath(g.Kind, g.Node, g.number()) }
func (g guest) config() string {
	return "/nodes/" + proxmox.Escape(g.Node) + "/" + g.Kind + "/" + g.number() + "/config"
}

var cardForm = regexp.MustCompile(`^net[0-9]{1,2}$`)

// cards names the network cards, and those with their firewall off.
func (g guest) cards() (all, open []string) {
	for key, v := range g.Config {
		if text, ok := v.(string); ok && cardForm.MatchString(key) {
			all = append(all, key)
			if !firewall.HasFilter(text) {
				open = append(open, key)
			}
		}
	}
	slices.Sort(all)
	slices.Sort(open)
	return all, open
}

// filtered reports whether Proxmox asks the rules of the guest for any card.
func (g guest) filtered() bool {
	all, open := g.cards()
	return firewall.IsOn(g.Options) && len(open) < len(all)
}

func (g guest) policy(key, usual string) string {
	return cmp.Or(strings.ToUpper(loose.Text(cmp.Or(g.Options[key], any("")))), usual)
}

// was tells what the guest did with the rest before there were zones: "" when
// it let everything in, or else what its policy does.
func (g guest) was(s *switched) string {
	policy := g.policy("policy_in", "DROP")
	if !firewall.IsOn(g.Options) || policy == "ACCEPT" || s != nil && s.Options {
		return ""
	}
	all, open := g.cards()
	if s != nil {
		open = append(open, s.Cards...)
	}
	if !slices.ContainsFunc(all, func(card string) bool { return !slices.Contains(open, card) }) {
		return ""
	}
	return policy
}

// lastAction is what the last rule of a guest does. Watching never opens a guest
// that refused the rest before.
func lastAction(mode string, g guest, s *switched) string {
	if mode == enforced {
		return "DROP"
	}
	return cmp.Or(g.was(s), "ACCEPT")
}

// listGuests reads which guests a cluster has.
func listGuests(ctx context.Context, k *api.Kit, conn proxmox.Connection) (map[int]*guest, error) {
	rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, "/cluster/resources")
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("the cluster returned no list of its guests")
	}
	down := map[string]bool{}
	for _, r := range rows {
		if state := r["status"]; r["type"] == "node" && state != nil && state != "online" {
			down[loose.Text(r["node"])] = true
		}
	}
	out := map[int]*guest{}
	for _, r := range rows {
		vmid, ok := loose.Whole(r["vmid"])
		if r["type"] != "qemu" && r["type"] != "lxc" || !ok {
			continue
		}
		node, name := loose.Text(r["node"]), ""
		if r["name"] != nil {
			name = loose.Text(r["name"])
		}
		out[vmid] = &guest{VMID: vmid, Kind: loose.Text(r["type"]), Node: node, Name: name, Running: r["status"] == "running", Template: loose.Truthy(r["template"]), Away: down[node]}
	}
	return out, nil
}

// cluster is the firewall of a cluster, as far as zones matter.
type cluster struct {
	on     bool
	sets   map[string]*named // those with our prefix, by name
	groups map[string]*named
	guests map[int]*guest
	walled map[string]bool // the guests with a wall, such as "qemu/100"
}

// unread lists the guests whose rules nobody knows.
func (c cluster) unread() (out []string) {
	for _, vmid := range sorted(c.guests) {
		if g := c.guests[vmid]; !g.Read {
			out = append(out, g.called())
		}
	}
	return out
}

func sorted[V any](m map[int]V) []int {
	out := make([]int, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

// each does something for some guests, a few at a time.
func each[T any](all []T, f func(T)) {
	var work sync.WaitGroup
	slots := make(chan struct{}, atOnce)
	for _, v := range all {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			f(v)
		})
	}
	work.Wait()
}

func rulesOf(ctx context.Context, k *api.Kit, conn proxmox.Connection, path string) ([]line, error) {
	rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, path)
	if err != nil {
		return nil, err
	}
	out := []line{}
	for _, r := range rows {
		out = append(out, lineOf(r))
	}
	return out, nil
}

// readNamed reads one set or group, or nil when there is none.
func readNamed(ctx context.Context, k *api.Kit, conn proxmox.Connection, path, key, name string) (*named, error) {
	all, err := listNamed(ctx, k, conn, path, key, func(n string) bool { return n == name })
	return all[name], err
}

func listNamed(ctx context.Context, k *api.Kit, conn proxmox.Connection, path, key string, want func(string) bool) (map[string]*named, error) {
	rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, path)
	if err != nil {
		return nil, err
	}
	out := map[string]*named{}
	for _, r := range rows {
		name, _ := r[key].(string)
		if !want(name) {
			continue
		}
		n := &named{Name: name}
		n.Comment, _ = r["comment"].(string)
		n.Comment = strings.TrimSpace(n.Comment)
		n.Digest, _ = r["digest"].(string)
		inside := path + "/" + proxmox.Escape(name)
		if path == groupsPath {
			n.Rules, err = rulesOf(ctx, k, conn, inside)
		} else {
			n.Entries, err = entriesOf(ctx, k, conn, inside)
		}
		if err != nil {
			return nil, err
		}
		out[name] = n
	}
	return out, nil
}

func entriesOf(ctx context.Context, k *api.Kit, conn proxmox.Connection, path string) ([]entry, error) {
	rows, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, path)
	if err != nil {
		return nil, err
	}
	out := []entry{}
	for _, r := range rows {
		e := entry{Not: loose.Truthy(r["nomatch"])}
		e.Net, _ = r["cidr"].(string)
		e.Comment, _ = r["comment"].(string)
		e.digest, _ = r["digest"].(string)
		if ip, err := netip.ParseAddr(e.Net); err == nil {
			e.Net = ip.String()
		}
		out = append(out, e)
	}
	return out, nil
}

func isZoneName(name string) bool { return strings.HasPrefix(name, firewall.Prefix) }

// look reads the firewall of a cluster. The rules of all guests are read,
// because a clone brings ours with it. A guest that does not answer is no error.
func look(ctx context.Context, k *api.Kit, conn proxmox.Connection, b book) (c cluster, err error) {
	options, err := proxmox.Get[object](ctx, k.Proxmox, conn, "/cluster/firewall/options")
	if err != nil {
		return c, err
	}
	c.on = firewall.IsOn(options)
	if c.sets, err = listNamed(ctx, k, conn, setsPath, "name", isZoneName); err != nil {
		return c, err
	}
	if c.groups, err = listNamed(ctx, k, conn, groupsPath, "group", isZoneName); err != nil {
		return c, err
	}
	if c.guests, err = listGuests(ctx, k, conn); err != nil {
		return c, err
	}
	known := map[int]bool{}
	for _, m := range b.guests {
		known[m.VMID] = true
	}
	each(sorted(c.guests), func(vmid int) {
		if g := c.guests[vmid]; !g.Away {
			if err := g.read(ctx, k, conn, known[vmid]); err != nil {
				k.Log.Warn("cannot read the firewall of a guest", "connection", conn.ID, "vmid", vmid, "error", err)
			}
		}
	})
	return c, ctx.Err()
}

// read reads the rules of a guest, and its options and configuration too when
// it has rules of ours or they are asked for.
func (g *guest) read(ctx context.Context, k *api.Kit, conn proxmox.Connection, all bool) (err error) {
	g.Read = false
	if g.Rules, err = rulesOf(ctx, k, conn, g.wall()+"/rules"); err != nil {
		return err
	}
	if all || slices.ContainsFunc(g.Rules, line.marked) {
		if g.Options, err = proxmox.Get[object](ctx, k.Proxmox, conn, g.wall()+"/options"); err != nil {
			return err
		}
		if g.Config, err = proxmox.Get[object](ctx, k.Proxmox, conn, g.config()); err != nil {
			return err
		}
	}
	g.Read = true
	return nil
}

// find reads one guest anew, wherever it is now. It is nil when the cluster has
// none with this number and kind. Proxmox would make rules for a guest that is
// not there, and the next one with its number would have them.
func find(ctx context.Context, k *api.Kit, conn proxmox.Connection, kind string, vmid int) (*guest, error) {
	for range 2 {
		all, err := listGuests(ctx, k, conn)
		if err != nil {
			return nil, err
		}
		g := all[vmid]
		if g == nil || g.Kind != kind {
			return nil, nil
		}
		if g.Away {
			return nil, fmt.Errorf("the node %s of %s is off", g.Node, g.called())
		}
		if err = g.read(ctx, k, conn, true); err == nil {
			return g, nil
		}
		if !guests.IsGone(err) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("%d is just moving to another node", vmid)
}
