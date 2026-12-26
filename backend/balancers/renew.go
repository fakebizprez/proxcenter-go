package balancers

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const renewRun = "balancer-renew"

const (
	stepReplace = "replace"
	stepRetire  = "retire"
)

var renewSteps = []k8sruns.Step{{Key: stepReplace, Title: "New machines"}, {Key: stepRetire, Title: "Old machines"}}

func addRenewing(k *api.Kit) {
	k8sruns.Of(k).Add(renewRun, k8sruns.Kind{Do: renewMachines, Resumes: true, Row: rowOf("renew")})
}

// renewBalancer puts new machines in the place of those of a balancer: with a newer
// template, on another node, or with another size or number.
func renewBalancer(c *api.Call, home vdc.Place) error {
	var in struct {
		Size     *string `json:"size"`
		Machines *int    `json:"machines"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(c.W, c.R.Body, 1<<20))
	if err != nil {
		return wrong("", "The request cannot be read: "+err.Error())
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := api.Strict(bytes.NewReader(raw), &in); err != nil {
			return err
		}
	}
	ctx := c.Context()
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	b, err := balancerIn(ctx, c.DB, home.ID, c.Param("balancer"), "")
	if err != nil {
		return err
	}
	if err := b.stands(); err != nil {
		return err
	}
	size, machines := b.Size, b.Machines
	if in.Size != nil {
		size = *in.Size
	}
	if in.Machines != nil {
		machines = *in.Machines
	}
	if err := shaped(size, machines); err != nil {
		return err
	}
	if err := couldStand(c, &b, home); err != nil {
		return err
	}

	run := ids.UUID()
	_, err = k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: run, Kind: renewRun, Title: "Renew the balancer", Target: b.Name, Tenant: home.Tenant, Lock: lockOf(b.ID), Plan: b.ID, Steps: renewSteps}, func(tx pgx.Tx) error {
		now, err := balancerIn(ctx, tx, home.ID, b.ID, " FOR UPDATE")
		if err != nil {
			return err
		}
		if err := now.stands(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE balancers SET size = $2, machines = $3, run_id = $4 WHERE id = $1`, b.ID, size, machines, run); err != nil {
			return fmt.Errorf("store how a balancer is renewed: %w", err)
		}
		// Also one that an earlier renewal did not bring to its end.
		if _, err := tx.Exec(ctx, `UPDATE balancer_machines SET old = true WHERE balancer_id = $1`, b.ID); err != nil {
			return fmt.Errorf("store how a balancer is renewed: %w", err)
		}
		return told(c, tx, home, audit.Entry{Action: "renew", ResourceType: "balancer", ResourceID: b.ID, ResourceName: b.Name,
			Details: object{"vdcId": home.ID, "vdc": home.Name, "size": size, "machines": machines, "sizeBefore": now.Size, "machinesBefore": now.Machines}})
	})
	if errors.Is(err, k8sruns.ErrBusy) {
		return errWorks
	}
	if err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, home, b.ID)
}

// couldStand refuses when a new machine of a balancer could stand nowhere. Whether new
// balancers are offered does not matter for one that is there.
func couldStand(c *api.Call, b *balancer, home vdc.Place) error {
	ctx := c.Context()
	p, _, err := platformOf(ctx, c.DB, home.Connection)
	if err != nil {
		return err
	}
	templates, err := templatesOf(ctx, c.DB, `WHERE connection_id = $1`, home.Connection)
	if err != nil {
		return err
	}
	f, err := fieldOf(ctx, c.Kit, home.ID, b.Network)
	if err != nil {
		return err
	}
	if on, err := firewall.ClusterOn(ctx, c.Kit.Proxmox, f.conn); err != nil {
		return err
	} else if !on {
		return errFirewallOff
	}
	nodes, err := p.standing(ctx, c.Kit, f.conn, templates, f.Bridge)
	if err != nil {
		return err
	}
	site, err := publicips.SiteOf(ctx, c.DB, b.PublicIP)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(nodes, func(node string) bool { return !slices.Contains(site.MissingOn, node) }) {
		return errNotReady
	}
	return nil
}

func renewMachines(r *k8sruns.Run, step string) (err error) {
	w, ctx, done, err := workOf(r)
	if err != nil {
		return err
	}
	defer done()
	defer func() {
		if err != nil || step == stepReplace {
			w.Seen = w.look(ctx)
		}
		err = errors.Join(err, w.record(ctx))
	}()
	if step == stepReplace {
		return w.replace(ctx)
	}
	for {
		if err := r.Check(); err != nil {
			return err
		}
		m := w.leaves(ctx)
		if m == nil {
			return w.settles(ctx)
		}
		if err := w.retire(ctx, m); err != nil {
			return err
		}
	}
}

// replace makes the new machines. Each needs one of the two places, so an old one goes
// first when none is free.
func (w *work) replace(ctx context.Context) error {
	for {
		if err := w.run.Check(); err != nil {
			return err
		}
		fresh, free := 0, -1
		for at := range corners {
			switch m := w.inCorner(at); {
			case m == nil || !m.Old && m.State != ready:
				free = at
			case !m.Old:
				fresh++
			}
		}
		if fresh >= w.Machines {
			return nil
		}
		if free < 0 {
			if err := w.retire(ctx, w.leaves(ctx)); err != nil {
				return err
			}
			continue
		}
		if err := w.fill(ctx, free); err != nil {
			return err
		}
	}
}

// fill makes the machine for a place, and gives it its files. It is done when it could
// serve, which it does once the public address comes to it.
func (w *work) fill(ctx context.Context, at int) error {
	if err := w.machine(ctx, at); err != nil {
		return err
	}
	m := w.inCorner(at)
	if err := w.start(ctx, m); err != nil {
		return err
	}
	p, err := w.wanted(ctx)
	if err != nil {
		return err
	}
	if err := w.equip(ctx, m); err != nil {
		return err
	}
	if err := w.give(ctx, m, &p); err != nil {
		return err
	}
	err = w.run.Until(serveWithin, pause, fmt.Sprintf("The new machine %d did not serve", m.VMID), func() (bool, error) {
		w.Seen = w.look(ctx)
		return w.Seen.Machines[m.Corner].How == serves, nil
	})
	if err != nil {
		w.warn("The machine %d is %s.", m.VMID, w.Seen.Machines[m.Corner])
	}
	return err
}

// leaves is the old machine that goes next: one that does not serve, then one without the
// public address. It is nil when there is none.
func (w *work) leaves(ctx context.Context) *machine {
	var old []*machine
	for i := range w.machines {
		if w.machines[i].Old {
			old = append(old, &w.machines[i])
		}
	}
	if len(old) == 0 {
		return nil
	}
	w.Seen = w.look(ctx)
	worth := func(m *machine) int {
		switch g := w.Seen.Machines[m.Corner]; {
		case g.How == serves && g.Holds:
			return 2
		case g.How == serves:
			return 1
		}
		return 0
	}
	return slices.MinFunc(old, func(a, b *machine) int { return cmp.Compare(worth(a), worth(b)) })
}

// retire takes an old machine away once another one serves without it.
func (w *work) retire(ctx context.Context, m *machine) error {
	next, err := w.handOver(ctx, m)
	if err != nil {
		return err
	}
	if err := w.remove(ctx, m); err != nil || !next {
		return err
	}
	return w.holds(ctx)
}

// handOver sees to it that another machine has the public address, unless none serves and
// this one does not either. When the other one does not take it, this one goes on. next
// says whether there is another one.
func (w *work) handOver(ctx context.Context, m *machine) (next bool, err error) {
	w.Seen = w.look(ctx)
	g := w.Seen.Machines[m.Corner]
	other, there := w.Seen.Machines[corners[1-m.at()]]
	if !there || other.How != serves {
		if m.State == ready && (g.unheard || slices.Contains([]string{serves, silent, unseen}, g.How)) {
			return false, fmt.Errorf("No other machine of the balancer serves, so the machine %d stays. It is %s", m.VMID, g)
		}
		return false, nil
	}
	if other.Holds || m.State != ready {
		return true, nil
	}
	switch g.How {
	case silent, unseen:
		return true, nil // nobody can ask it to, so it hands over when it stops
	case serves, broken:
		if _, err := w.ours(ctx, m); err != nil {
			return true, err
		}
		b, _ := w.box(m)
		err := b.rest(ctx)
		if err == nil {
			err = w.holds(ctx)
		}
		if err != nil {
			back, cancel := context.WithTimeout(context.WithoutCancel(ctx), shortWait)
			defer cancel()
			err = errors.Join(err, b.rise(back))
		}
		return true, err
	}
	return true, w.holds(ctx)
}

// holds waits until a machine that serves has the public address.
func (w *work) holds(ctx context.Context) error {
	return w.run.Until(serveWithin, pause, "No machine took the public address", func() (bool, error) {
		w.Seen = w.look(ctx)
		for _, g := range w.Seen.Machines {
			if g.How == serves && g.Holds {
				return true, nil
			}
		}
		return false, nil
	})
}

// settles waits until the balancer serves as it should.
func (w *work) settles(ctx context.Context) error {
	err := w.run.Until(serveWithin, pause, "The balancer did not serve", func() (bool, error) {
		w.Seen = w.look(ctx)
		state, _ := w.judge()
		return state == serving, nil
	})
	if err != nil {
		for _, m := range w.whole() {
			w.warn("The machine %d is %s.", m.VMID, w.Seen.Machines[m.Corner])
		}
		return err
	}
	w.say("It serves.")
	return nil
}
