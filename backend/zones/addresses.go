package zones

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// address is one that a guest has, and who says so.
type address struct {
	IP   string `json:"ip"`
	From string `json:"from"`          // typed, config, given or guest
	Old  bool   `json:"old,omitempty"` // the guest said it earlier, and does not answer now
}

var macForm = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b`)

const maxAddresses = 32 // of one guest, or it could fill a set by itself

// strength decides who has an address that guests of two zones claim. What the
// guest says itself is the weakest, because it can say anything.
func (a address) strength() int {
	switch {
	case a.From == "typed":
		return 4
	case a.From == "config", a.From == "given":
		return 3
	case !a.Old:
		return 2
	}
	return 1
}

// usable reads the address of a guest as Proxmox writes it.
func usable(text string) (string, bool) {
	text, _, _ = strings.Cut(strings.TrimSpace(text), "/")
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Zone() != "" {
		return "", false
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.Is4() && (ip.As4()[0] == 0 || ip.As4()[0] >= 240) {
		return "", false
	}
	return ip.String(), true
}

// configured reads the fixed addresses of a configuration: ipconfig0 of a
// machine, and net0 of a container.
func configured(kind string, config object) (out []string) {
	for i := range 32 {
		key := map[string]string{"qemu": "ipconfig", "lxc": "net"}[kind] + strconv.Itoa(i)
		text, _ := config[key].(string)
		for part := range strings.SplitSeq(text, ",") {
			if name, value, _ := strings.Cut(part, "="); name == "ip" || name == "ip6" {
				if ip, ok := usable(value); ok {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

// given reads the addresses given out for virtual datacenters, by guest.
func given(ctx context.Context, db authz.Querier, connection string) (map[int][]string, error) {
	rows, err := db.Query(ctx, `SELECT vmid, ip FROM vdc_ipam_allocations WHERE connection_id = $1 AND vmid IS NOT NULL ORDER BY vmid, ip_int`, connection)
	if err != nil {
		return nil, fmt.Errorf("read the addresses given out: %w", err)
	}
	out := map[int][]string{}
	var vmid int
	var text string
	_, err = pgx.ForEachRow(rows, []any{&vmid, &text}, func() error {
		if ip, ok := usable(text); ok {
			out[vmid] = append(out[vmid], ip)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the addresses given out: %w", err)
	}
	return out, nil
}

// addressesOf finds the addresses of a guest. When it does not answer, or knows
// none, what it said last still counts.
func addressesOf(ctx context.Context, k *api.Kit, conn proxmox.Connection, g *guest, was []address, given []string) []address {
	out := []address{}
	add := func(from string, old bool, ips ...string) {
		for _, ip := range ips {
			if len(out) < maxAddresses && !slices.ContainsFunc(out, func(a address) bool { return a.IP == ip }) {
				out = append(out, address{ip, from, old})
			}
		}
	}
	add("config", false, configured(g.Kind, g.Config)...)
	add("given", false, given...)
	said := false
	if g.Running && !g.Away {
		cards, err := guests.Live(ctx, k, conn, g.Kind, g.Node, g.number(), g.Config)
		if err == nil {
			own := map[string]bool{}
			for key, v := range g.Config {
				if text, ok := v.(string); ok && cardForm.MatchString(key) {
					own[strings.ToUpper(macForm.FindString(text))] = true
				}
			}
			for _, card := range cards {
				if !own[card.MAC] {
					continue // a bridge for containers or a tunnel inside the guest
				}
				for _, text := range card.Addresses {
					if ip, ok := usable(text); ok {
						said = true
						add("guest", false, ip)
					}
				}
			}
		}
	}
	if !said {
		for _, a := range was {
			if a.From == "guest" {
				add("guest", true, a.IP)
			}
		}
	}
	return out
}

// claims are the addresses that count, by guest. Of two guests in different
// zones that claim one address, only one has it.
type claims struct {
	of     map[int][]string
	doubts []string // what a person should know
}

func settle(b book, sets map[string]*named) claims {
	type claim struct {
		m member
		a address
	}
	all := map[string][]claim{}
	for _, m := range b.guests {
		if m.Zone == "" || m.Gone {
			continue
		}
		list := m.Found
		if len(m.Typed) > 0 {
			list = nil
			for _, ip := range m.Typed {
				list = append(list, address{IP: ip, From: "typed"})
			}
		}
		for _, a := range list {
			all[a.IP] = append(all[a.IP], claim{m, a})
		}
	}
	out := claims{of: map[int][]string{}}
	holds := func(c claim) bool {
		z := b.zone(c.m.Zone)
		n := sets[z.Tag]
		return n != nil && slices.ContainsFunc(n.Entries, func(e entry) bool { return e.Net == c.a.IP })
	}
	for ip, list := range all {
		slices.SortStableFunc(list, func(x, y claim) int {
			d := cmp.Compare(y.a.strength(), x.a.strength())
			if d == 0 && holds(x) != holds(y) {
				d = map[bool]int{true: -1, false: 1}[holds(x)]
			}
			return cmp.Or(d, cmp.Compare(x.m.VMID, y.m.VMID))
		})
		first := list[0]
		for _, c := range list {
			if c.m.Zone == first.m.Zone {
				out.of[c.m.VMID] = append(out.of[c.m.VMID], ip)
				continue
			}
			out.doubts = append(out.doubts, fmt.Sprintf("%s and %s both claim the address %s. It counts for the zone “%s”.", first.m.called(), c.m.called(), ip, b.zone(first.m.Zone).Name))
		}
	}
	for _, ips := range out.of {
		slices.Sort(ips)
	}
	slices.Sort(out.doubts)
	return out
}

// locate finds the addresses of the members of zones anew, in b and in the
// database. The cluster must have been read.
func locate(ctx context.Context, k *api.Kit, conn proxmox.Connection, b *book, all map[int]*guest) error {
	out, err := given(ctx, k.DB, conn.ID)
	if err != nil {
		return err
	}
	var members []int
	for i, m := range b.guests {
		if g := all[m.VMID]; m.Zone != "" && !m.Gone && g != nil && g.Kind == m.Kind && g.Config != nil {
			members = append(members, i)
		}
	}
	each(members, func(i int) {
		m := &b.guests[i]
		m.Found = addressesOf(ctx, k, conn, all[m.VMID], m.Found, out[m.VMID])
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, i := range members {
		m := b.guests[i]
		if _, err := k.DB.Exec(ctx, `UPDATE zone_guests SET found = $3, name = coalesce(nullif($4, ''), name) WHERE connection_id = $1 AND vmid = $2`, conn.ID, m.VMID, m.Found, all[m.VMID].Name); err != nil {
			return fmt.Errorf("store the addresses of a guest: %w", err)
		}
	}
	return nil
}

// refresh is the job that keeps the sets up to date.
func (e *engine) refresh(ctx context.Context) {
	l := lease.New(e.kit.DB, e.kit.Getenv, "zones", 20*time.Minute)
	defer l.Release()
	lease.Every(ctx, 2*time.Minute, 5*time.Minute, func(ctx context.Context) {
		mine, err := l.Take(ctx)
		if err == nil && mine {
			err = e.refreshAll(ctx)
		}
		if err != nil && ctx.Err() == nil {
			e.kit.Log.Error("cannot look for the addresses of zones", "error", err)
		}
	})
}

func (e *engine) refreshAll(ctx context.Context) error {
	rows, err := e.kit.DB.Query(ctx, `SELECT DISTINCT connection_id FROM zones WHERE made ORDER BY 1`)
	if err != nil {
		return fmt.Errorf("list the clusters with zones: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("list the clusters with zones: %w", err)
	}
	var work sync.WaitGroup
	for _, id := range all {
		work.Go(func() {
			ctx, stop := context.WithTimeout(ctx, 4*time.Minute)
			defer stop()
			problem := ""
			if err := e.refreshOne(ctx, id); err != nil {
				if ctx.Err() != nil {
					problem = "The cluster took too long."
				} else {
					problem = err.Error()
				}
				e.kit.Log.Warn("cannot bring the sets of zones up to date", "connection", id, "error", err)
			}
			if _, err := e.kit.DB.Exec(context.WithoutCancel(ctx), `INSERT INTO zone_looks (connection_id, at, problem) SELECT id, $2, $3 FROM "Connection" WHERE id = $1
				ON CONFLICT (connection_id) DO UPDATE SET at = excluded.at, problem = excluded.problem`, id, now(), problem); err != nil {
				e.kit.Log.Error("cannot store when addresses were looked at", "connection", id, "error", err)
			}
		})
	}
	work.Wait()
	return nil
}

// refreshOne brings the sets of a cluster up to date: only entries with our mark
// in sets with our mark, for guests that a person has applied.
func (e *engine) refreshOne(ctx context.Context, id string) error {
	conn, err := open(ctx, e.kit, id)
	if err != nil {
		return err
	}
	defer e.hold(id)()
	if busy, err := e.busy(ctx, id); err != nil || busy {
		return err
	}
	b, err := read(ctx, e.kit.DB, id)
	if err != nil {
		return err
	}
	all, err := listGuests(ctx, e.kit, conn)
	if err != nil {
		return err
	}
	if len(all) == 0 && len(b.guests) > 0 {
		return fmt.Errorf("the cluster says that it has no guests, which is not believed")
	}
	var known []*guest
	for i := range b.guests {
		m := &b.guests[i]
		m.asApplied(b)
		g := all[m.VMID]
		switch {
		case m.Gone:
		case g == nil || g.Kind != m.Kind:
			m.Gone = true
			if _, err := e.kit.DB.Exec(ctx, `UPDATE zone_guests SET gone = true WHERE connection_id = $1 AND vmid = $2`, id, m.VMID); err != nil {
				return fmt.Errorf("store that a guest is gone: %w", err)
			}
		case !g.Away && m.Zone != "":
			known = append(known, g)
		}
	}
	each(known, func(g *guest) {
		config, err := proxmox.Get[object](ctx, e.kit.Proxmox, conn, g.config())
		if err == nil {
			g.Config = config
		}
	})
	if err := locate(ctx, e.kit, conn, &b, all); err != nil {
		return err
	}
	sets, err := listNamed(ctx, e.kit, conn, setsPath, "name", isZoneName)
	if err != nil {
		return err
	}
	c := settle(b, sets)
	for _, z := range b.zones {
		if n := sets[z.Tag]; n == nil || !n.ours() {
			continue // applying it is for a person
		}
		want := map[string]string{}
		for _, m := range b.guests {
			if m.Gone || !slices.Contains(m.Sets, z.Tag) {
				continue
			}
			ips := c.of[m.VMID]
			if m.Zone != z.ID {
				ips = plainIPs(m)
			}
			for _, ip := range ips {
				want[ip] = markFor(strconv.Itoa(m.VMID))
			}
		}
		if err := e.change(ctx, conn, func(ctx context.Context) (*write, error) {
			n, err := readNamed(ctx, e.kit, conn, setsPath, "name", z.Tag)
			if err != nil || n == nil || !n.ours() {
				return nil, err
			}
			w, err := fill(n, z.Tag, n.Comment, want)
			if w == nil && err == nil {
				w = trim(n, want)
			}
			return w, err
		}); err != nil {
			return fmt.Errorf("the set of “%s”: %w", z.Name, err)
		}
	}
	return nil
}

// asApplied turns a guest into how the last run left it. What was saved since
// waits for a person.
func (m *member) asApplied(b book) {
	m.Zone, m.Typed = "", m.Applied
	if len(m.Sets) > 0 {
		if i := slices.IndexFunc(b.zones, func(z zone) bool { return z.Tag == m.Sets[len(m.Sets)-1] }); i >= 0 {
			m.Zone = b.zones[i].ID
		}
	}
}

// plainIPs are the addresses of a guest without a look at others.
func plainIPs(m member) (out []string) {
	if len(m.Typed) > 0 {
		return m.Typed
	}
	for _, a := range m.Found {
		out = append(out, a.IP)
	}
	return out
}
