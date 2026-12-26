package balancers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// goneWithin is how long the work waits until it is certain that a machine is gone that
// somebody else has deleted. The part for public addresses takes ten minutes for that. Tests
// make it shorter.
var goneWithin = 15 * time.Minute

// remove takes a machine away, and what is known of it elsewhere. It is compared with what
// is stored right before each thing that is done to it: by its number, its name, its mark
// and its identifier. What does not match stays, and so does its row.
//
// The machine loses its cards before it goes. So its addresses are certainly free at once,
// and it cannot use them any more should its deletion fail.
func (w *work) remove(ctx context.Context, m *machine) error {
	there, err := w.proven(ctx, m)
	if err != nil {
		return err
	}
	made := m.made(w.conn)
	if there {
		if err := made.Stop(ctx, w.Proxmox); err != nil {
			return err
		}
	}
	if m.VMID != 0 {
		if err := w.unplug(ctx, m); err != nil {
			return err
		}
	}
	if there {
		if err := made.Unplug(ctx, w.Proxmox); err != nil {
			return err
		}
	}
	if m.VMID != 0 {
		if err := walls.Revoke(ctx, w.Kit, walls.Guest{Conn: w.conn, Kind: "qemu", Node: made.Node, VMID: m.VMID}, walls.For{Kind: walls.Balancer, ID: w.ID}); err != nil {
			return err
		}
	}
	if there {
		if err := made.Remove(ctx, w.Proxmox, true); err != nil {
			return err
		}
		w.say("Deleted the machine %d on %s.", m.VMID, m.Node)
	}
	if _, err := w.DB.Exec(ctx, `DELETE FROM balancer_machines WHERE id = $1`, m.ID); err != nil {
		return fmt.Errorf("forget a machine of a balancer: %w", err)
	}
	id := m.ID
	w.machines = slices.DeleteFunc(w.machines, func(m machine) bool { return m.ID == id })
	return nil
}

// proven says whether the machine is there, and makes sure that it is ours. Then its
// identifier is stored too, in case the server stopped before that.
func (w *work) proven(ctx context.Context, m *machine) (there bool, err error) {
	if m.VMID == 0 {
		return false, nil // nobody asked for one
	}
	made := m.made(w.conn)
	config, err := settled(w.run, made)
	if errors.Is(err, marked.ErrForeign) {
		return false, w.foreign(ctx, m, made)
	}
	if err != nil {
		return false, fmt.Errorf("The machine %d on %s: %w", m.VMID, m.Node, err)
	}
	if config == nil {
		w.say("The machine %d is gone already.", m.VMID)
		return false, nil
	}
	if m.Node = made.Node; m.UUID == "" {
		if m.UUID = marked.Identity(config); m.UUID == "" {
			return false, fmt.Errorf("The machine %d on %s has no identifier (smbios1), so it was left alone", m.VMID, m.Node)
		}
	}
	return true, m.store(ctx, w.DB, `uuid = $2, node = $3`, m.UUID, m.Node)
}

// foreign says what a machine with the number of ours still has of it. One that has nothing
// is another machine, which got the number after ours was deleted.
func (w *work) foreign(ctx context.Context, m *machine, made *marked.Machine) error {
	config, err := made.Config(ctx, w.Proxmox)
	if err != nil {
		return err
	}
	has := m.shares(config, w.Corners[m.at()].MAC)
	if len(has) > 0 {
		return fmt.Errorf("The machine %d on %s has %s and is not all that was made, so it was left alone. If it is the one of this balancer, delete it by hand. Otherwise give it another name", m.VMID, made.Node, strings.Join(has, ", "))
	}
	w.warn("Another machine has the number %d by now. It has nothing of ours, and was left alone.", m.VMID)
	return nil
}

// shares lists what a machine with the number of ours has of it. mac is the address of the
// private card, or "".
func (m *machine) shares(config object, mac string) (has []string) {
	if loose.Text(config["name"]) == m.Name {
		has = append(has, "its name")
	}
	if m.made(proxmox.Connection{}).Mark.On(config["description"]) {
		has = append(has, "the mark in its notes")
	}
	if marked.Same(strings.ToLower(m.UUID), marked.Identity(config)) {
		has = append(has, "its identifier (smbios1)")
	}
	for _, card := range marked.Cards(config) {
		if mac != "" && strings.Contains(strings.ToUpper(loose.Text(config[card])), strings.ToUpper(mac)) {
			has = append(has, "the address of its network card")
		}
	}
	return has
}

// unplug takes the public card out of a machine, or makes sure that it went with it.
func (w *work) unplug(ctx context.Context, m *machine) error {
	if mine, err := w.hasPublic(ctx, w.DB); err != nil || !mine {
		return err
	}
	var last error
	err := w.run.Until(goneWithin, pause, fmt.Sprintf("It was not certain that the machine %d is gone", m.VMID), func() (bool, error) {
		last = publicips.Detach(ctx, w.Kit, w.PublicIP, w.owner(), w.public(m))
		if errors.Is(last, publicips.ErrNotYet) {
			return false, nil
		}
		return last == nil, last
	})
	if err != nil && errors.Is(last, publicips.ErrNotYet) {
		err = fmt.Errorf("%w. %w", err, last)
	}
	return err
}
