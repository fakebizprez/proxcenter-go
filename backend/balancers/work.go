package balancers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/filerestore"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// work is what it takes to work on one balancer: for a run, for the job, or for somebody
// who asks how it is.
type work struct {
	*api.Kit
	balancer
	home     vdc.Place
	platform platform
	conn     proxmox.Connection
	machines []machine

	run    *k8sruns.Run // nil for the job
	in     *field       // see field
	before seen         // what somebody saw before this work
	plan   *plan        // what wanted has worked out
	// gave says that a machine got something since somebody looked.
	gave bool
}

// openWork reads a balancer with everything around it.
func openWork(ctx context.Context, k *api.Kit, b balancer) (*work, error) {
	w := &work{Kit: k, balancer: b, before: b.Seen}
	var err error
	if w.home, err = vdc.ByID(ctx, k.DB, b.VDC); err != nil {
		return nil, err
	}
	var set bool
	if w.platform, set, err = platformOf(ctx, k.DB, w.home.Connection); err != nil {
		return nil, err
	}
	if !set {
		return nil, errors.New("The settings of this cluster are gone")
	}
	if w.conn, err = k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), w.home.Connection); err != nil {
		return nil, err
	}
	w.machines, err = machinesOf(ctx, k.DB, b.ID)
	return w, err
}

// workOf gets a run ready to work on its balancer. Nobody else does so until done is
// called, and ctx ends when that is not certain any more.
func workOf(r *k8sruns.Run) (w *work, ctx context.Context, done func(), err error) {
	var id string
	if err := r.Plan(&id); err != nil {
		return nil, nil, nil, err
	}
	var free func()
	if err := r.Until(2*lease.Stale, pause, "Other work on the balancer did not end", func() (ok bool, err error) {
		ctx, free, ok, err = hold(r.Through(), r.Kit, id, "")
		return ok, err
	}); err != nil {
		return nil, nil, nil, err
	}
	all, err := balancersOf(ctx, r.DB, `WHERE b.id = $1`, id)
	if err == nil && len(all) == 0 {
		err = errNoBalancer
	}
	if err == nil {
		w, err = openWork(ctx, r.Kit, all[0])
	}
	if err == nil && w.platform.Paused {
		err = errPaused
	}
	if err != nil {
		free()
		return nil, nil, nil, err
	}
	w.run = r
	return w, ctx, free, nil
}

// hold keeps a balancer for one piece of work until free is called. ok is false while
// somebody else has it, or a condition in more is not met. The context ends when the row is
// not held any more.
func hold(ctx context.Context, k *api.Kit, id, more string) (held context.Context, free func(), ok bool, err error) {
	holder, at := lease.Name(k.Getenv), now()
	tag, err := k.DB.Exec(ctx, `UPDATE balancers SET holder = $2, beat = $3 WHERE id = $1 AND (holder = '' OR beat IS NULL OR beat < $4)`+more, id, holder, at, at.Add(-lease.Stale))
	if err != nil {
		return nil, nil, false, fmt.Errorf("hold a balancer: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, nil, false, nil
	}
	held, stop := lease.Hold(ctx, k.DB, "balancers", id, holder)
	return held, func() {
		stop()
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if _, err := k.DB.Exec(ctx, `UPDATE balancers SET holder = '', beat = NULL WHERE id = $1 AND holder = $2`, id, holder); err != nil {
			k.Log.Error("cannot let go of a balancer", "balancer", id, "error", err)
		}
	}, true, nil
}

// field reads the network of the balancer and the guests of its virtual datacenter, once.
func (w *work) field(ctx context.Context) (*field, error) {
	if w.in == nil {
		f, err := fieldOf(ctx, w.Kit, w.VDC, w.Network)
		if err != nil {
			return nil, err
		}
		w.in = f
	}
	return w.in, nil
}

// say writes into the log of the run, which only the provider reads. Without a run it goes
// into that of the server.
func (w *work) say(format string, args ...any) {
	if w.run != nil {
		w.run.Say(format, args...)
		return
	}
	w.Log.Info(fmt.Sprintf(format, args...), "balancer", w.ID)
}

func (w *work) warn(format string, args ...any) {
	if w.run != nil {
		w.run.Warn(format, args...)
		return
	}
	w.Log.Warn(fmt.Sprintf(format, args...), "balancer", w.ID)
}

// inCorner is the machine in a corner, or nil.
func (w *work) inCorner(at int) *machine {
	if i := slices.IndexFunc(w.machines, func(m machine) bool { return m.Corner == corners[at] }); i >= 0 {
		return &w.machines[i]
	}
	return nil
}

// whole are the machines whose making came to its end.
func (w *work) whole() (out []*machine) {
	for i := range w.machines {
		if w.machines[i].State == ready {
			out = append(out, &w.machines[i])
		}
	}
	return out
}

func (w *work) box(m *machine) (box, *filerestore.Agent) {
	agent := filerestore.NewAgent(w.Proxmox, w.conn, m.Node, m.VMID)
	return box{agent}, agent
}

// ours reads the configuration of a machine that must be there and be the one we made.
// Nothing is sent to one before that.
func (w *work) ours(ctx context.Context, m *machine) (object, error) {
	made := m.made(w.conn)
	config, err := made.Own(ctx, w.Proxmox)
	if err == nil && config == nil {
		err = fmt.Errorf("The machine %d is gone", m.VMID)
	}
	if err == nil && made.Node != m.Node {
		m.Node = made.Node
		err = m.store(ctx, w.DB, `node = $2`, m.Node)
	}
	return config, err
}

// owner is for whom the balancer has its public address.
func (b *balancer) owner() publicips.Owner { return publicips.Owner{Kind: "balancer", ID: b.ID} }

// hasPublic reports whether the public address still belongs to the balancer. An import can
// have given it to somebody else.
func (w *work) hasPublic(ctx context.Context, db authz.Querier) (bool, error) {
	site, err := publicips.SiteOf(ctx, db, w.PublicIP)
	if api.IsRefusal(err) {
		return false, nil // there is no such address
	}
	return err == nil && site.VDC == w.VDC && site.Owner == w.owner(), err
}

func init() { publicips.Named("balancer", `SELECT name FROM balancers WHERE id = $1`) }

// unsure stands among the ports of a machine when the last change of them may not be
// complete.
const unsure = 0

// plug gives a machine the public card, and lets exactly these ports in there. Done
// again, it changes only the ports. Each time leaves a row about the address in the log.
func (w *work) plug(ctx context.Context, m *machine, ports []int) error {
	// Written down first, so that somebody closes them later.
	m.Ports = union(m.Ports, append([]int{unsure}, ports...))
	if err := m.store(ctx, w.DB, `ports = $2`, m.Ports); err != nil {
		return err
	}
	if _, err := publicips.Attach(ctx, w.Kit, w.PublicIP, w.owner(), w.public(m), publicips.Plug{Open: openings(ports), Shared: true}); err != nil {
		return err
	}
	m.Ports = ports
	return m.store(ctx, w.DB, `ports = $2`, ports)
}

func (w *work) public(m *machine) publicips.Machine {
	return publicips.Machine{Connection: m.Connection, Kind: "qemu", VMID: m.VMID, Identity: m.UUID}
}

// openings lets ports in from everywhere. HAProxy says who may come: a rule for each
// network of each listener would be too many. Proxmox takes 15 ports in one rule.
func openings(ports []int) (out []publicips.Opening) {
	for some := range slices.Chunk(ports, 15) {
		text := ""
		for i, p := range some {
			if i > 0 {
				text += ","
			}
			text += strconv.Itoa(p)
		}
		out = append(out, publicips.Opening{Proto: "tcp", Ports: text})
	}
	return out
}

func union(a, b []int) []int {
	// never nil, which would be no list for the database
	return append([]int{}, slices.Compact(slices.Sorted(slices.Values(slices.Concat(a, b))))...)
}

func portsOf(all []listener) []int {
	out := []int{}
	for _, l := range all {
		out = append(out, l.Port)
	}
	slices.Sort(out)
	return out
}

func single(a netip.Addr) netip.Prefix { return netip.PrefixFrom(a, a.BitLen()) }

// told writes a row into the audit log of the tenant. When the provider works for a
// tenant, that row says who it was, and not from which address and with which browser. The
// log of the provider then has a row of its own.
func told(c *api.Call, tx pgx.Tx, home vdc.Place, e audit.Entry) error {
	e.Category = "balancer"
	if _, err := c.Audit.RecordTx(c.Context(), tx, e); err != nil || c.Caller.Tenant == home.Tenant {
		return err
	}
	e.Tenant, e.UserID, e.Email, e.TokenID = home.Tenant, c.Caller.UserID, c.Caller.Email, c.Caller.TokenID
	_, err := c.Audit.RecordTx(context.Background(), tx, e)
	return err
}
