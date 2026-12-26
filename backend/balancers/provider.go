package balancers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file is what the provider sees of the balancers of all tenants: also their machines,
// and the log of the last work with the words of Proxmox.

// guest is a machine of a balancer, as the provider sees it.
type guest struct {
	Place    string `json:"place"`
	Node     string `json:"node"`
	VMID     int    `json:"vmid"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Template string `json:"templateId"`
	Size     string `json:"size"`
	Old      bool   `json:"old"` // a new one is to take its place
	How      string `json:"how"`
	Holds    bool   `json:"holds"`
	Changed  bool   `json:"changed"` // by hand
	Why      string `json:"why"`
}

// overseen is a balancer in the list of the provider.
type overseen struct {
	shown
	TenantID   string         `json:"tenantId"`
	Tenant     string         `json:"tenant"`
	VDC        string         `json:"vdcId"`
	VDCName    string         `json:"vdc"`
	Connection string         `json:"connectionId"`
	Guests     []guest        `json:"guests"`
	Log        []k8sruns.Line `json:"log,omitempty"`
}

// oversee adds to a balancer what only the provider sees.
func oversee(ctx context.Context, k *api.Kit, b balancer) (o overseen, err error) {
	if err := k.DB.QueryRow(ctx, `SELECT t.id, t.name, v.id, v.name, v.connection_id FROM vdcs v JOIN tenants t ON t.id = v.tenant_id WHERE v.id = $1`, b.VDC).Scan(&o.TenantID, &o.Tenant, &o.VDC, &o.VDCName, &o.Connection); err != nil {
		return o, err
	}
	all, err := show(ctx, k, []balancer{b}, o.Connection, nil)
	if err != nil {
		return o, err
	}
	o.shown = all[0]
	machines, err := machinesOf(ctx, k.DB, b.ID)
	if err != nil {
		return o, err
	}
	o.Guests = []guest{}
	for _, m := range machines {
		g := b.Seen.Machines[m.Corner]
		o.Guests = append(o.Guests, guest{Place: m.Corner, Node: m.Node, VMID: m.VMID, Name: m.Name, State: m.State, Template: m.Template, Size: m.Size, Old: m.Old, How: g.How, Holds: g.Holds, Changed: g.Changed, Why: g.Why})
	}
	return o, nil
}

func listAll(c *api.Call) error {
	all, err := balancersOf(c.Context(), c.DB, `JOIN vdcs v ON v.id = b.vdc_id JOIN tenants t ON t.id = v.tenant_id ORDER BY t.name, v.name, b.name, b.id`)
	if err != nil {
		return err
	}
	out := []overseen{}
	for _, b := range all {
		o, err := oversee(c.Context(), c.Kit, b)
		if err != nil {
			return err
		}
		out = append(out, o)
	}
	return c.JSON(http.StatusOK, data{out})
}

// anyBalancer finds one of any tenant, for whoever has checked who asks.
func anyBalancer(ctx context.Context, db authz.Querier, id string) (balancer, error) {
	all, err := balancersOf(ctx, db, `WHERE b.id = $1`, id)
	if err == nil && len(all) == 0 {
		err = errNoBalancer
	}
	if err != nil {
		return balancer{}, err
	}
	return all[0], nil
}

// showAny shows one balancer with the log of its last work, from the line after a number.
func showAny(c *api.Call) error {
	b, err := anyBalancer(c.Context(), c.DB, c.Param("balancer"))
	if err != nil {
		return err
	}
	o, err := oversee(c.Context(), c.Kit, b)
	if err != nil {
		return err
	}
	after, _ := strconv.Atoi(c.R.URL.Query().Get("after"))
	v, err := k8sruns.Of(c.Kit).Read(c.Context(), b.Run, after)
	if err != nil && !api.IsRefusal(err) {
		return err
	}
	if err == nil {
		o.Log = v.Lines
	}
	return c.JSON(http.StatusOK, data{o})
}

// startMachines starts the machines of a balancer that are off. Nothing does so by itself:
// somebody may have switched one off for a reason.
func startMachines(c *api.Call) error {
	b, err := anyBalancer(c.Context(), c.DB, c.Param("balancer"))
	if err != nil {
		return err
	}
	ctx, free, ok, err := hold(c.Context(), c.Kit, b.ID, idle)
	if err != nil {
		return err
	}
	if !ok {
		return errWorks
	}
	defer free()
	if b, err = anyBalancer(ctx, c.DB, b.ID); err != nil {
		return err
	}
	w, err := openWork(ctx, c.Kit, b)
	if err != nil {
		return err
	}
	if w.platform.Paused {
		return errPaused
	}
	started, failed := false, error(nil)
	for _, m := range w.whole() {
		did, err := w.wake(ctx, m)
		if started = started || did; err != nil {
			failed = errors.Join(failed, fmt.Errorf("The machine %d: %w", m.VMID, err))
		}
	}
	refusal := error(nil)
	if failed != nil {
		refusal = refuse(http.StatusConflict, "NOT_STARTED", failed.Error())
	}
	if !started {
		return cmp.Or(refusal, refuse(http.StatusConflict, "NOTHING_TO_START", "No machine of this load balancer is off"))
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		row := audit.Entry{Action: "start", Category: "balancer", ResourceType: "balancer", ResourceID: b.ID, ResourceName: b.Name, Details: object{"vdcId": w.home.ID, "vdc": w.home.Name}}
		if err := told(c, tx, w.home, row); err != nil || failed == nil {
			return err
		}
		// Why the other one is still off is for the provider alone.
		row.Status, row.Error = audit.Failure, failed.Error()
		_, err := c.Audit.RecordTx(ctx, tx, row)
		return err
	}); err != nil {
		return err
	}
	w.Seen = w.look(ctx)
	if err := w.record(ctx); err != nil {
		return err
	}
	if refusal != nil {
		return refusal
	}
	o, err := oversee(ctx, c.Kit, w.balancer)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{o})
}

// wake starts a machine that is off, and says whether it did or may have done.
func (w *work) wake(ctx context.Context, m *machine) (bool, error) {
	if _, err := w.ours(ctx, m); err != nil {
		return false, err
	}
	made := m.made(w.conn)
	state, err := made.State(ctx, w.Proxmox)
	if err != nil || slices.Contains([]string{"running", "paused"}, state) {
		return false, err
	}
	err = made.Start(ctx, w.Proxmox)
	return err == nil || proxmox.MaybeDone(err), err
}
