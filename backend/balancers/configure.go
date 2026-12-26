package balancers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// plan is what the machines of a balancer are to run, worked out at this moment from what
// is stored.
type plan struct {
	setup // without a size, which each machine has for itself
	files []certificate
	// mark stands for the values in setup, and not for the file. A newer version of this
	// program may write them in another way, and that alone changes nothing at a machine.
	mark string
}

// worked works out what the machines are to run, and changes nothing. stored are the
// listeners with the addresses that guests have now, and moved says that one has changed.
func (w *work) worked(ctx context.Context) (p plan, stored []listener, moved bool, err error) {
	f, err := w.field(ctx)
	if err != nil {
		return p, nil, false, err
	}
	site, err := publicips.SiteOf(ctx, w.DB, w.PublicIP)
	if err != nil {
		return p, nil, false, err
	}
	if site.VDC != w.VDC || site.Owner != w.owner() {
		return p, nil, false, errors.New("The public address does not belong to this balancer")
	}
	p.setup = setup{Public: site.IP, Network: f.Range, Certificates: map[string]string{}}
	stored, moved = f.follow(w.Listeners)
	if p.Listeners, err = f.now(ctx, stored); err != nil {
		return p, nil, false, err
	}
	pems, err := pemsOf(ctx, w.Kit, w.VDC, certificatesIn(p.Listeners))
	if err != nil {
		return p, nil, false, err
	}
	for id, c := range pems {
		p.Certificates[id] = c.Sum
		p.files = append(p.files, c)
	}
	// What cannot be written goes to no machine. That does not depend on its size.
	if _, _, err := p.file(&machine{Size: sizes[0].Name}); err != nil {
		return p, nil, false, err
	}
	raw, err := json.Marshal(p.setup)
	if err != nil {
		return p, nil, false, err
	}
	p.mark = sumOf(string(raw))
	return p, stored, moved, nil
}

// wanted is worked, and stores what stands for the plan.
func (w *work) wanted(ctx context.Context) (p plan, err error) {
	p, stored, moved, err := w.worked(ctx)
	if err != nil {
		return p, err
	}
	w.plan = &p
	if p.mark == w.Wanted && !moved {
		return p, nil
	}
	tag, err := w.DB.Exec(ctx, `UPDATE balancers SET wanted = $2, listeners = $4 WHERE id = $1 AND changed = $3`, w.ID, p.mark, w.Changed, stored)
	if err == nil && tag.RowsAffected() == 0 {
		err = errors.New("Somebody has changed the balancer meanwhile")
	}
	if err != nil {
		return p, fmt.Errorf("store what a balancer is to run: %w", err)
	}
	w.Wanted, w.Listeners = p.mark, stored
	return p, nil
}

// file is what HAProxy of a machine gets, and the SHA-256 that it then tells.
func (p *plan) file(m *machine) (text, sum string, err error) {
	s := p.setup
	s.Size = m.Size
	return s.haproxy()
}

// sums are the names of the certificates of a plan.
func (p *plan) sums() (out []string) {
	for _, c := range p.files {
		out = append(out, c.Sum)
	}
	return out
}

// begin gives the machines of a new balancer their files. It is done when all of them
// serve, and one has the public address.
func (w *work) begin(ctx context.Context) error {
	p, err := w.wanted(ctx)
	if err != nil {
		return err
	}
	for i := range w.machines {
		if err := w.equip(ctx, &w.machines[i]); err != nil {
			return err
		}
		if err := w.give(ctx, &w.machines[i], &p); err != nil {
			return err
		}
	}
	if err := w.settles(ctx); err != nil {
		return err
	}
	return w.record(ctx)
}

// equip prepares a machine for its files, and gives keepalived its own. What a template of
// the provider can do shows only now.
func (w *work) equip(ctx context.Context, m *machine) error {
	config, err := w.ours(ctx, m)
	if err != nil {
		return err
	}
	b, agent := w.box(m)
	defer w.leave(ctx, agent)
	if err := b.prepare(ctx); err != nil {
		return err
	}
	var ours bool
	if err := w.DB.QueryRow(ctx, `SELECT coalesce((SELECT ours FROM balancer_templates WHERE id = $1), false)`, m.Template).Scan(&ours); err != nil {
		return err
	}
	if !ours {
		if err := b.try(ctx); err != nil {
			return err
		}
	}
	site, err := publicips.SiteOf(ctx, w.DB, w.PublicIP)
	if err != nil {
		return err
	}
	card, err := held.On(ctx, w.DB, w.conn.ID, "qemu", m.VMID)
	if err != nil {
		return err
	}
	if card == nil || !card.Of(config) {
		return fmt.Errorf("The machine %d has no public card", m.VMID)
	}
	names, err := b.cards(ctx)
	if err != nil {
		return err
	}
	own := w.Corners[m.at()]
	at := place{Own: own.Address, Peer: w.Corners[1-m.at()].Address, Inside: names[strings.ToUpper(own.MAC)], Outside: names[strings.ToUpper(card.MAC)],
		Public: netip.PrefixFrom(site.IP, site.Network.Bits()), Gateway: site.Gateway}
	if at.Inside == "" || at.Outside == "" {
		return fmt.Errorf("The system of the machine %d does not show both of its cards", m.VMID)
	}
	text, err := at.keepalived()
	if err != nil {
		return err
	}
	if err := b.alive(ctx, text); err != nil {
		return err
	}
	m.Alive = sumOf(text)
	return m.store(ctx, w.DB, `alive = $2`, m.Alive)
}

// give lets HAProxy of a machine run a plan. When it does not take it, the one before runs
// on, and nobody tries that one again by himself.
func (w *work) give(ctx context.Context, m *machine, p *plan) error {
	if _, err := w.ours(ctx, m); err != nil {
		return err
	}
	text, sum, err := p.file(m)
	if err != nil {
		return err
	}
	b, agent := w.box(m)
	defer w.leave(ctx, agent)
	err = b.apply(ctx, text, sum, p.files...)
	if errors.Is(err, errRefused) || errors.Is(err, errKept) {
		m.Refused = p.mark
		return errors.Join(fmt.Errorf("The machine %d: %w", m.VMID, err), m.store(ctx, w.DB, `refused = $2`, m.Refused))
	}
	if err != nil {
		return fmt.Errorf("The machine %d: %w", m.VMID, err)
	}
	m.Has, m.Runs, m.File, m.Refused, m.State = p.mark, sum, sumOf(text), "", ready
	if err := m.store(ctx, w.DB, `has = $2, runs = $3, file = $4, refused = '', state = $5`, m.Has, m.Runs, m.File, m.State); err != nil {
		return err
	}
	w.say("HAProxy on the machine %d runs %s.", m.VMID, sum[:12])
	return nil
}

// leave takes away what a piece of work left in a machine on the way.
func (w *work) leave(ctx context.Context, agent interface{ Close(context.Context) error }) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shortWait)
	defer cancel()
	if err := agent.Close(ctx); err != nil {
		w.Log.Warn("a folder stays in a machine of a balancer", "balancer", w.ID, "error", err)
	}
}

// serveWithin is how long the machines of a new balancer have until they agree. Tests make
// it shorter.
var serveWithin = time.Minute
