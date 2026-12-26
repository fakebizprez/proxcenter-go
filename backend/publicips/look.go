package publicips

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// finding is an address of a pool that a node or a guest has, and that did not come
// from here.
type finding struct {
	Address netip.Addr `json:"address"`
	Kind    string     `json:"type"` // node, qemu or lxc
	Node    string     `json:"node"`
	VMID    int        `json:"vmid,omitempty"`
	Name    string     `json:"name,omitempty"`
	Card    string     `json:"card,omitempty"`
	mac     string
	plugged object // the lines of a card that is on the network, whatever address it has
	pool    string // the resource pool of the guest
}

// place finds out what is behind the network of a pool.
func (p *pool) place(ctx context.Context, k *api.Kit) error {
	conn, err := connection(ctx, k, p.Connection)
	if err != nil {
		return err
	}
	w, err := wired(ctx, k, conn)
	if err == nil {
		p.Behind, p.MissingOn, err = w.network(p.Network, p.vlan())
	}
	if errors.As(err, new(*api.Refusal)) {
		return err
	}
	if text, ok := said(err); ok {
		return unknown(strings.TrimSuffix(strings.TrimSpace(text), "."))
	}
	return err
}

// said returns what the provider may read of an error, and ok false for one that
// belongs into the log.
func said(err error) (text string, ok bool) {
	var no *api.Refusal
	if errors.As(err, &no) {
		body, _ := no.Body.(object)
		text, ok = body["error"].(string)
		return text, ok
	}
	text, ok = vdcnet.Words(err)
	if raw := (*proxmox.StatusError)(nil); ok && errors.As(err, &raw) { // without the call and the JSON
		text = strings.Replace(text, raw.Error(), firewall.Said(raw), 1)
	}
	return text, ok
}

// lookAt looks at the cluster of a pool: whether its network still belongs to it alone,
// and which of its addresses somebody uses without having them from here. A look that
// could not see everything counts for nothing, and the pool says why.
func lookAt(ctx context.Context, k *api.Kit, id string) error {
	p, err := poolByID(ctx, k.DB, id, "")
	if err != nil {
		return err
	}
	at := now()
	err = p.look(ctx, k)
	if text, ok := said(err); ok {
		_, err := k.DB.Exec(ctx, `UPDATE public_ip_pools SET problem = $3 WHERE id = $1 AND updated_at = $2`, p.ID, p.Updated, text)
		return err
	}
	if err != nil {
		return err
	}
	// Not when somebody changed the pool meanwhile, because that change looks for itself, and
	// not over a look that began later.
	_, err = k.DB.Exec(ctx, `UPDATE public_ip_pools SET bridge = $3, tag = $4, vnets = $5, missing_on = $6, found = $7, strays = $9, looked_at = $8, problem = '' WHERE id = $1 AND updated_at = $2 AND (looked_at IS NULL OR looked_at <= $8)`,
		p.ID, p.Updated, p.Behind.Bridge, p.Behind.VLAN, p.Behind.VNets, p.MissingOn, p.Found, at, p.Strays)
	return err
}

func lookNow(c *api.Call) error {
	if err := lookAt(context.WithoutCancel(c.Context()), c.Kit, c.Param("id")); err != nil {
		return err
	}
	return answerPool(c, http.StatusOK, c.Param("id"))
}

func (p *pool) look(ctx context.Context, k *api.Kit) error {
	conn, err := connection(ctx, k, p.Connection)
	if err != nil {
		return err
	}
	w, err := wired(ctx, k, conn)
	if err != nil {
		return err
	}
	if p.Behind, p.MissingOn, err = w.network(p.Network, p.vlan()); err != nil {
		return err
	}
	if err := apart(ctx, k.DB, p.Connection, p.Behind); err != nil {
		return err
	}
	// An address can be put on a guest or taken off while this reads. So it is ours when
	// it was before or is after.
	before, err := given(ctx, k.DB, p.Connection)
	if err != nil {
		return err
	}
	var (
		mu    sync.Mutex
		found []finding
	)
	if err := each(ctx, w.guests, func(ctx context.Context, g guest) error {
		some, err := p.uses(ctx, k, conn, g)
		if guests.IsGone(err) {
			some, err = p.usesElsewhere(ctx, k, conn, g, err)
		}
		mu.Lock()
		defer mu.Unlock()
		found = append(found, some...)
		return err
	}); err != nil {
		return err
	}
	after, err := given(ctx, k.DB, p.Connection)
	if err != nil {
		return err
	}
	p.Found, p.Strays = []finding{}, []finding{}
	for _, n := range w.nodes {
		for _, all := range n.own {
			for _, a := range all {
				if p.has(a) {
					p.Found = append(p.Found, finding{Address: a, Kind: "node", Node: n.name})
				}
			}
		}
	}
	for _, f := range found {
		if f.plugged != nil {
			stray, err := p.isStray(ctx, k, f, before, after)
			if err != nil {
				return err
			}
			if stray {
				p.Strays = append(p.Strays, finding{Kind: f.Kind, Node: f.Node, VMID: f.VMID, Name: f.Name, Card: f.Card})
			}
			continue
		}
		if key := (gift{f.Kind, f.VMID, f.Address.String(), f.mac}); !before[key] && !after[key] {
			p.Found = append(p.Found, f)
		}
	}
	slices.SortFunc(p.Found, func(a, b finding) int {
		return cmp.Or(a.Address.Compare(b.Address), cmp.Compare(a.Node, b.Node), cmp.Compare(a.VMID, b.VMID), cmp.Compare(a.Card, b.Card), cmp.Compare(a.mac, b.mac))
	})
	p.Found = slices.CompactFunc(p.Found, func(a, b finding) bool {
		return a.Address == b.Address && a.Node == b.Node && a.VMID == b.VMID && a.Card == b.Card && a.mac == b.mac
	})
	slices.SortFunc(p.Strays, func(a, b finding) int { return cmp.Or(cmp.Compare(a.VMID, b.VMID), cmp.Compare(a.Card, b.Card)) })
	p.Strays = slices.CompactFunc(p.Strays, func(a, b finding) bool { return a.VMID == b.VMID && a.Card == b.Card })
	return nil
}

// isStray reports whether a card on the network should not be there: it is not from here,
// and is at a guest of a virtual datacenter or has something that came from here.
func (p *pool) isStray(ctx context.Context, k *api.Kit, f finding, before, after map[gift]bool) (bool, error) {
	for _, all := range []map[gift]bool{before, after} {
		for g := range all {
			if g.Kind == f.Kind && g.VMID == f.VMID && g.MAC == f.mac {
				return false, nil
			}
		}
	}
	cards, err := held.Foreign(ctx, k.DB, p.Connection, f.pool, f.Kind, f.VMID, f.plugged)
	return len(cards) > 0, err
}

// usesElsewhere looks once more for a guest that is not where the cluster said a moment
// ago. One that was deleted uses nothing.
func (p *pool) usesElsewhere(ctx context.Context, k *api.Kit, conn proxmox.Connection, g guest, gone error) ([]finding, error) {
	node, err := guests.Locate(ctx, k.Proxmox, conn, g.kind, strconv.Itoa(g.vmid))
	switch {
	case err != nil:
		return nil, err
	case node == "":
		return nil, nil
	case node == g.node:
		return nil, gone
	}
	g.node = node
	return p.uses(ctx, k, conn, g)
}

// has reports whether an address is in the range of the pool.
func (p *pool) has(a netip.Addr) bool { return a.Is4() && !a.Less(p.First) && !p.Last.Less(a) }

// gift is an address that a guest has from here.
type gift struct {
	Kind         string
	VMID         int
	Address, MAC string
}

func given(ctx context.Context, db authz.Querier, connection string) (map[gift]bool, error) {
	rows, err := db.Query(ctx, `SELECT c.kind, c.vmid, i.address, upper(c.mac) FROM public_ip_cards c JOIN public_ips i ON i.id = c.ip_id WHERE c.connection_id = $1`, connection)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gift])
	out := map[gift]bool{}
	for _, g := range all {
		out[g] = true
	}
	return out, err
}

// uses lists the addresses of the pool at the cards of a guest: those in its
// configuration, now and after its next start, and those that the filter of a card lets
// it send from. The machines of a balancer have theirs only there.
func (p *pool) uses(ctx context.Context, k *api.Kit, conn proxmox.Connection, g guest) (out []finding, err error) {
	unread := func(err error) error {
		return fmt.Errorf("The guest %s cannot be read: %w", g, err) //nolint:staticcheck // shown to users
	}
	add := func(card, mac, text string) {
		a, err := netip.ParseAddr(text)
		if one, no := netip.ParsePrefix(text); no == nil {
			a, err = one.Addr(), nil
		}
		if err == nil && p.has(a) {
			out = append(out, finding{Address: a, Kind: g.kind, Node: g.node, VMID: g.vmid, Name: g.name, Card: card, mac: mac})
		}
	}
	cards := map[string]string{} // with their MAC
	paths := []string{"/config"}
	if g.runs {
		paths = append(paths, "/config?current=1")
	}
	for _, path := range paths {
		config, err := proxmox.Get[object](ctx, k.Proxmox, conn, g.path(path))
		if err == nil && config == nil {
			err = errors.New("the node shows no configuration")
		}
		if err != nil {
			return nil, unread(err)
		}
		for _, card := range marked.Cards(config) {
			line := loose.Text(config[card])
			if !p.Behind.Has(line) {
				continue
			}
			mac := macOf(g.kind, line)
			cards[card] = mac
			plugged := object{card: line}
			if g.kind == "qemu" {
				key := "ipconfig" + strings.TrimPrefix(card, "net")
				line = loose.Text(config[key])
				plugged[key] = line
			}
			out = append(out, finding{Kind: g.kind, Node: g.node, VMID: g.vmid, Name: g.name, Card: card, mac: mac, plugged: plugged, pool: g.pool})
			add(card, mac, ipam.StaticIP(line))
		}
	}
	if len(cards) == 0 {
		return nil, nil
	}
	sets, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, g.path("/firewall/ipset"))
	if err != nil {
		return nil, unread(err)
	}
	for _, set := range sets {
		name := word(set["name"])
		mac, is := cards[strings.TrimPrefix(name, "ipfilter-")]
		if !is || !strings.HasPrefix(name, "ipfilter-") {
			continue
		}
		entries, err := proxmox.Get[[]object](ctx, k.Proxmox, conn, g.path("/firewall/ipset/"+proxmox.Escape(name)))
		if err != nil {
			return nil, unread(err)
		}
		for _, e := range entries {
			text := word(e["cidr"])
			if one, err := netip.ParsePrefix(text); err == nil && !one.IsSingleIP() {
				continue // a network says nothing about one address
			}
			add(strings.TrimPrefix(name, "ipfilter-"), mac, text)
		}
	}
	return out, nil
}

// macOf reads the hardware address of a card.
func macOf(kind, line string) string {
	if kind == "lxc" {
		for part := range strings.SplitSeq(line, ",") {
			if mac, is := strings.CutPrefix(part, "hwaddr="); is {
				return strings.ToUpper(mac)
			}
		}
		return ""
	}
	_, mac := ipam.Line(line)
	return mac
}

// closed returns the addresses of the network that nobody gets, whoever has the others.
func (p *pool) closed() map[netip.Addr]bool {
	out := map[netip.Addr]bool{p.Gateway: true}
	for _, a := range p.Reserved {
		out[a] = true
	}
	for _, f := range p.Found {
		out[f.Address] = true
	}
	return out
}
