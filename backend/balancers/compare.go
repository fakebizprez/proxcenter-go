package balancers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// This file lets the provider look before anything goes on after an import. The rows may be
// older than the machines, and this server may be a copy of the one that made them: it then
// has the same marks, and would change what serves.

// The kinds of what a comparison finds.
const (
	noMachine   = "noMachine" // a row whose machine is gone
	noRow       = "noRow"     // a machine with our mark of which nothing is stored
	unreserved  = "address"   // a private address that is not kept for its balancer any more
	differs     = "differs"   // a machine that runs something else than what is stored
	unread      = "unread"    // a machine that cannot be compared
	unbuildable = "broken"    // a balancer whose configuration cannot be built
)

// odd is one thing that a comparison found.
type odd struct {
	Kind     string `json:"kind"`
	Text     string `json:"text"`
	Balancer string `json:"balancerId,omitempty"`
	Node     string `json:"node,omitempty"`
	VMID     int    `json:"vmid,omitempty"`
	Address  string `json:"address,omitempty"`
}

// comparison is the rows of a cluster beside its machines. Seen stands for all that was
// compared, so that nobody lets something go on that has changed since.
type comparison struct {
	Paused   bool   `json:"paused"`
	Seen     string `json:"seen"`
	Findings []odd  `json:"findings"`

	trail     []string // what Seen stands for
	addresses []promise
	resend    []string // machines that get what is stored
	forgotten []string // rows of machines, and of templates, that are gone
	templates []string
}

// promise is a private address that a balancer gets back.
type promise struct {
	w  *work
	at int
}

func (c *comparison) add(o odd) { c.Findings = append(c.Findings, o) }

func (c *comparison) join(o *comparison) {
	c.Findings, c.trail = append(c.Findings, o.Findings...), append(c.trail, o.trail...)
	c.addresses, c.resend = append(c.addresses, o.addresses...), append(c.resend, o.resend...)
}

var errNotSet = refuse(http.StatusConflict, "NOT_SET", "Say first where the machines of balancers stand on this cluster")

// compare looks at everything on a cluster and changes nothing.
func compare(ctx context.Context, c *api.Call, connection string) (*comparison, error) {
	var ours bool
	if err := c.DB.QueryRow(ctx, `SELECT EXISTS (SELECT FROM "Connection" c JOIN provider_connections p ON p.connection_id = c.id WHERE c.type = 'pve' AND c.id = $1)`, connection).Scan(&ours); err != nil {
		return nil, err
	}
	if !ours {
		return nil, errNoCluster
	}
	conn, err := c.PVE(connection)
	if err != nil {
		return nil, err
	}
	p, set, err := platformOf(ctx, c.DB, connection)
	if err != nil {
		return nil, err
	}
	if !set {
		return nil, errNotSet
	}
	out := &comparison{Paused: p.Paused, Findings: []odd{}}
	all, err := balancersOf(ctx, c.DB, `JOIN vdcs v ON v.id = b.vdc_id WHERE v.connection_id = $1 ORDER BY b.name, b.id`, connection)
	if err != nil {
		return nil, err
	}
	parts := make([]comparison, len(all))
	var work sync.WaitGroup
	slots := make(chan struct{}, atATime)
	for i := range all {
		slots <- struct{}{}
		work.Go(func() {
			defer func() { <-slots }()
			parts[i].balancer(ctx, c.Kit, all[i])
		})
	}
	work.Wait()
	for i := range parts {
		out.join(&parts[i])
	}
	if err := out.strangers(ctx, c.Kit, conn, p); err != nil {
		return nil, err
	}
	raw, err := json.Marshal([]any{out.Findings, out.trail})
	out.Seen = sumOf(string(raw))
	return out, err
}

// balancer compares one with its machines.
func (c *comparison) balancer(ctx context.Context, k *api.Kit, b balancer) {
	who := "the load balancer “" + b.Name + "”"
	cannot := func(err error) {
		c.add(odd{Kind: unbuildable, Balancer: b.ID, Text: fmt.Sprintf("The configuration of %s cannot be built: %s", who, err)})
	}
	w, err := openWork(ctx, k, b)
	if err != nil {
		cannot(err)
		return
	}
	var tenant string
	if err := k.DB.QueryRow(ctx, `SELECT name FROM tenants WHERE id = $1`, w.home.Tenant).Scan(&tenant); err != nil {
		cannot(err)
		return
	}
	who += " (" + tenant + ")"
	p, _, _, err := w.worked(ctx)
	built := err == nil
	if !built {
		cannot(err)
	}
	c.trail = append(c.trail, b.ID, p.mark)
	c.private(ctx, w, who)

	seen := w.look(ctx)
	for _, m := range w.whole() {
		g := seen.Machines[m.Corner]
		c.trail = append(c.trail, m.ID, g.How, g.Runs)
		o := odd{Balancer: b.ID, Node: m.Node, VMID: m.VMID}
		switch {
		case g.How == missing:
			o.Kind, o.Text = noMachine, fmt.Sprintf("%s has no machine %d any more: %s. Renew or delete it", capital(who), m.VMID, g.Why)
		case g.How != serves && g.How != broken:
			o.Kind, o.Text = unread, fmt.Sprintf("The machine %d on %s of %s cannot be compared: %s. It will get what is stored once it answers", m.VMID, m.Node, who, g.Why)
			c.resend = append(c.resend, m.ID)
		case built && !p.runs(m, g):
			o.Kind, o.Text = differs, fmt.Sprintf("The machine %d on %s of %s runs something else than what is stored. It will get what is stored", m.VMID, m.Node, who)
			c.resend = append(c.resend, m.ID)
		default:
			continue
		}
		c.add(o)
	}
}

// runs reports whether a machine runs a plan: it was given that and tells so, or it runs
// the very file, which the rows from before may not know.
func (p *plan) runs(m *machine, g glimpse) bool {
	_, sum, err := p.file(m)
	return m.Has == p.mark && g.Runs == m.Runs || err == nil && g.Runs == sum
}

// private looks whether the two private addresses are still kept for a balancer.
func (c *comparison) private(ctx context.Context, w *work, who string) {
	f, err := w.field(ctx)
	if err != nil {
		return // then its configuration cannot be built either
	}
	for at, corner := range w.Corners {
		if !corner.Address.IsValid() {
			continue
		}
		o := odd{Kind: unreserved, Balancer: w.ID, Address: corner.Address.String()}
		i := slices.IndexFunc(f.given, func(g given) bool { return g.Address == corner.Address })
		switch {
		case i < 0:
			o.Text = fmt.Sprintf("%s, an address of %s, is not reserved any more. It will be again", corner.Address, who)
			c.addresses = append(c.addresses, promise{w, at})
		case !strings.EqualFold(f.given[i].MAC, corner.MAC):
			o.Text = fmt.Sprintf("%s, an address of %s, belongs to the guest %d now", corner.Address, who, f.given[i].VMID)
			if f.given[i].VMID == 0 {
				o.Text = fmt.Sprintf("%s, an address of %s, belongs to another balancer or a new guest now", corner.Address, who)
			}
		default:
			continue
		}
		c.add(o)
	}
}

// strangers finds the machines with our mark of which nothing is stored, and rows of
// machines and templates that are gone. Our machines are in our pool, or have our tag.
func (c *comparison) strangers(ctx context.Context, k *api.Kit, conn proxmox.Connection, p platform) error {
	orphans, err := someMachines(ctx, k.DB, `WHERE connection_id = $1 AND NOT EXISTS (SELECT FROM balancers b WHERE b.id = balancer_id) ORDER BY vmid, id`, conn.ID)
	if err != nil {
		return err
	}
	for _, m := range orphans {
		gone, err := m.gone(ctx, k, conn)
		if err != nil {
			c.add(odd{Kind: unread, Node: m.Node, VMID: m.VMID, Text: fmt.Sprintf("The machine %d on %s of a load balancer that is not stored any more cannot be read: %s", m.VMID, m.Node, err)})
		}
		if gone {
			c.add(odd{Kind: noMachine, Node: m.Node, VMID: m.VMID, Text: fmt.Sprintf("The machine %d of a load balancer that is not stored any more is gone too, and will be forgotten", m.VMID)})
			c.forgotten = append(c.forgotten, m.ID)
		}
	}
	templates, err := templatesOf(ctx, k.DB, `WHERE connection_id = $1 AND ours`, conn.ID)
	if err != nil {
		return err
	}
	for _, t := range templates {
		if config, err := t.made(conn).Own(ctx, k.Proxmox); err == nil && config == nil {
			c.add(odd{Kind: noMachine, Node: t.Node, VMID: t.VMID, Text: fmt.Sprintf("The template %d on %s is gone, and will be forgotten", t.VMID, t.Node)})
			c.templates = append(c.templates, t.ID)
		}
	}

	known := map[marked.Mark]bool{}
	rows, err := k.DB.Query(ctx, `SELECT m.balancer_id, m.id FROM balancer_machines m JOIN balancers b ON b.id = m.balancer_id`)
	if err != nil {
		return err
	}
	var plan, run string
	if _, err := pgx.ForEachRow(rows, []any{&plan, &run}, func() error { known[marked.Mark{Kind: marked.Balancer, Plan: plan, Run: run}] = true; return nil }); err != nil {
		return err
	}
	for _, t := range templates {
		known[marked.Mark{Kind: marked.Template, Plan: t.ID, Run: t.run}] = true
	}
	all, err := proxmox.Get[[]member](ctx, k.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return err
	}
	slices.SortFunc(all, func(a, b member) int { return a.VMID - b.VMID })
	for _, g := range all {
		tagged := slices.ContainsFunc(tenant.Tags(g.Tags), func(tag string) bool {
			return tag == (marked.Mark{Kind: marked.Balancer}).Tag() || tag == (marked.Mark{Kind: marked.Template}).Tag()
		})
		if g.Type != "qemu" || g.Pool != p.Pool && !tagged {
			continue
		}
		at := marked.Machine{Conn: conn, Kind: g.Type, Node: g.Node, Number: g.VMID}
		config, err := at.Config(ctx, k.Proxmox)
		if err != nil {
			c.add(odd{Kind: unread, Node: g.Node, VMID: g.VMID, Text: fmt.Sprintf("The machine %d on %s is in our pool or has our tag, and cannot be read: %s", g.VMID, g.Node, err)})
			continue
		}
		mark, is := marked.Of(config["description"])
		if !is || known[mark] || mark.Kind != marked.Balancer && mark.Kind != marked.Template {
			continue
		}
		c.trail = append(c.trail, mark.Line())
		c.add(odd{Kind: noRow, Node: g.Node, VMID: g.VMID, Text: fmt.Sprintf("The machine %d “%s” on %s has our mark, and nothing is stored of it. It may still serve somebody. Nothing here will change it", g.VMID, g.Name, g.Node)})
	}
	return nil
}

// gone reports whether a machine is certainly not there any more: nobody has its number, or
// a machine that has nothing of it.
func (m *machine) gone(ctx context.Context, k *api.Kit, conn proxmox.Connection) (bool, error) {
	if m.VMID == 0 {
		return true, nil
	}
	made := m.made(conn)
	config, err := made.Own(ctx, k.Proxmox)
	if errors.Is(err, marked.ErrForeign) {
		if config, err = made.Config(ctx, k.Proxmox); err == nil {
			return len(m.shares(config, "")) == 0, nil
		}
	}
	return err == nil && config == nil, err
}

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

func compareAll(c *api.Call) error {
	out, err := compare(c.Context(), c, c.Param("connection"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

var errSeen = refuse(http.StatusConflict, "CHANGED", "Something has changed since you looked. Compare once more.")

// resume ends the pause after an import, for whoever has seen how the machines are now.
// From then on the job gives them what is stored.
func resume(c *api.Call) error {
	var in struct {
		Seen string `json:"seen"`
	}
	if err := read(c, &in); err != nil {
		return err
	}
	if in.Seen == "" {
		return wrong("seen", "Compare the rows with the machines first, and send the “seen” of that")
	}
	ctx, id := c.Context(), c.Param("connection")
	now, err := compare(ctx, c, id)
	if err != nil {
		return err
	}
	if !now.Paused {
		return refuse(http.StatusConflict, "NOT_PAUSED", "Balancers do not rest on this cluster")
	}
	if now.Seen != in.Seen {
		return errSeen
	}
	for _, p := range now.addresses {
		if err := p.keep(ctx); err != nil {
			return err
		}
	}
	var name string
	if err := c.Tx(func(tx pgx.Tx) error {
		var paused bool
		if err := tx.QueryRow(ctx, `SELECT p.paused, c.name FROM balancer_platforms p JOIN "Connection" c ON c.id = p.connection_id WHERE p.connection_id = $1 FOR UPDATE OF p`, id).Scan(&paused, &name); err != nil {
			return err
		}
		if !paused {
			return errSeen
		}
		for _, change := range []struct {
			sql  string
			rows []string
		}{
			{`UPDATE balancer_machines SET has = '', refused = '' WHERE id = ANY($1)`, now.resend},
			{`DELETE FROM balancer_machines WHERE id = ANY($1)`, now.forgotten},
			{`DELETE FROM balancer_templates WHERE id = ANY($1)`, now.templates},
		} {
			if _, err := tx.Exec(ctx, change.sql, append([]string{}, change.rows...)); err != nil {
				return fmt.Errorf("store what goes on after an import: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE balancer_platforms SET paused = false WHERE connection_id = $1`, id); err != nil {
			return fmt.Errorf("store what goes on after an import: %w", err)
		}
		found := map[string]int{}
		for _, f := range now.Findings {
			found[f.Kind]++
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "resume", Category: "balancer", ResourceType: "balancer_platform", ResourceID: id, ResourceName: name, Details: object{"found": found}})
		return err
	}); err != nil {
		return err
	}
	out := shownPlatform{platform: platform{Connection: id}, Name: name}
	if err := out.read(ctx, c.DB); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

// keep reserves a private address for its balancer again.
func (p *promise) keep(ctx context.Context) error {
	f, err := p.w.field(ctx)
	if err != nil {
		return err
	}
	subnet, err := ipam.ByBridge(ctx, p.w.DB, p.w.conn.ID, f.Bridge)
	if err != nil {
		return err
	}
	if subnet == nil {
		return errSeen
	}
	corner := p.w.Corners[p.at]
	card := ipam.Card{MAC: corner.MAC, Want: corner.Address.String()}
	if m := p.w.inCorner(p.at); m != nil {
		card.Of = &m.VMID // which has it still
	}
	err = p.w.claim(ctx, subnet, card)
	if taken := (*ipam.Taken)(nil); errors.As(err, &taken) {
		return errSeen
	}
	return err
}
