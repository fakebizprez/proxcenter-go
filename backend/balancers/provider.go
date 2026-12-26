package balancers

import (
	"context"
	"net/http"
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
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
	How      string `json:"how"`
	Holds    bool   `json:"holds"`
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
		o.Guests = append(o.Guests, guest{Place: m.Corner, Node: m.Node, VMID: m.VMID, Name: m.Name, State: m.State, Template: m.Template, How: g.How, Holds: g.Holds, Why: g.Why})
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

// showAny shows one balancer with the log of its last work, from the line after a number.
func showAny(c *api.Call) error {
	all, err := balancersOf(c.Context(), c.DB, `WHERE b.id = $1`, c.Param("balancer"))
	if err != nil {
		return err
	}
	if len(all) == 0 {
		return errNoBalancer
	}
	o, err := oversee(c.Context(), c.Kit, all[0])
	if err != nil {
		return err
	}
	after, _ := strconv.Atoi(c.R.URL.Query().Get("after"))
	v, err := k8sruns.Of(c.Kit).Read(c.Context(), all[0].Run, after)
	if err != nil && !api.IsRefusal(err) {
		return err
	}
	if err == nil {
		o.Log = v.Lines
	}
	return c.JSON(http.StatusOK, data{o})
}
