package vdcnet

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

// Proxmox keeps a VNI unique inside one cluster. Once an EVPN controller joins
// two clusters it announces every VNI, those of plain VXLAN zones too, so two
// networks with one VNI become one.

// collider is a network, or the VRF of an EVPN zone, that has a VNI another one
// has too.
type collider struct {
	Connection     string  `json:"connectionId"`
	ConnectionName string  `json:"connectionName"`
	Zone           string  `json:"zone"`
	ZoneType       string  `json:"zoneType"`
	VNet           *string `json:"vnet"` // nil for a VRF
	Alias          *string `json:"alias"`
	ID             *string `json:"vdcVnetId"` // nil when ProxCenter did not make it
	VDC            *string `json:"vdcName"`
	Tenant         *string `json:"tenantName"`
	Movable        bool    `json:"renumberable"`

	hasController bool
	shared        string // the same for networks that share a VNI on purpose
}

type collision struct {
	VNI     int        `json:"vni"`
	Exposed bool       `json:"exposed"` // two of the clusters run EVPN
	Holders []collider `json:"holders"`
}

type clusterVNIs struct {
	id, name      string
	read          bool
	hasController bool
	zones         []liveZone
	vnets         []struct{ VNet, Zone, Tag, Alias any }
}

func (w networks) clusterVNIs(c clusterVNIs) (clusterVNIs, error) {
	p, err := w.cluster(c.id)
	if err != nil {
		return c, err
	}
	err = together(
		func() (err error) { c.zones, err = p.zones(); return err },
		func() (err error) {
			c.vnets, err = get[[]struct{ VNet, Zone, Tag, Alias any }](p, "/cluster/sdn/vnets")
			return err
		},
		func() error {
			controllers, err := p.controllers()
			if err != nil {
				w.Log.Warn("cannot list the controllers of a cluster", "connection", c.id, "error", err)
			}
			c.hasController = len(controllers) > 0
			return nil
		})
	c.read = err == nil
	return c, err
}

// managed is a network ProxCenter made.
type managed struct {
	ID, Connection, PVEName string
	Name, Stretched         *string
	VDC, Tenant             string
}

func listCollisions(c *api.Call) error {
	w := reads(c)
	rows, err := c.DB.Query(w.ctx, `SELECT id, name FROM "Connection" WHERE type = 'pve' ORDER BY name`)
	if err != nil {
		return err
	}
	clusters, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c clusterVNIs, err error) { return c, row.Scan(&c.id, &c.name) })
	if err != nil {
		return err
	}
	var work sync.WaitGroup
	for i := range clusters {
		work.Go(func() {
			var err error
			if clusters[i], err = w.clusterVNIs(clusters[i]); err != nil {
				w.Log.Warn("cannot read which VNIs a cluster uses", "connection", clusters[i].id, "error", err)
			}
		})
	}
	work.Wait()
	rows, err = c.DB.Query(w.ctx, `SELECT n.id, v.connection_id, n.pve_name, n.display_name, m.tenant_network_id, v.name, t.name FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id JOIN tenants t ON t.id = v.tenant_id
		LEFT JOIN tenant_network_members m ON m.vnet_id = n.id WHERE n.type = 'vxlan' ORDER BY n.created_at`)
	if err != nil {
		return err
	}
	known, err := pgx.CollectRows(rows, pgx.RowToStructByPos[managed])
	if err != nil {
		return err
	}
	unread := []string{}
	for _, cl := range clusters {
		if !cl.read {
			unread = append(unread, cl.name)
		}
	}
	return c.JSON(http.StatusOK, data{map[string]any{"collisions": collisions(clusters, known), "unreachable": unread}})
}

func collisions(clusters []clusterVNIs, known []managed) []collision {
	made := map[[2]string]managed{}
	for _, m := range known {
		made[[2]string{m.Connection, m.PVEName}] = m
	}
	users := map[int][]collider{}
	for _, cl := range clusters {
		if !cl.read {
			continue
		}
		zones := map[string]liveZone{}
		for _, z := range cl.zones {
			zones[loose.Text(z.Zone)] = z
		}
		for _, v := range cl.vnets {
			tag, ok := loose.Whole(v.Tag)
			zone := zones[loose.Text(v.Zone)]
			kind, name := loose.Text(zone.Type), loose.Text(v.VNet)
			if !ok || kind != "vxlan" && kind != "evpn" {
				continue
			}
			one := collider{Connection: cl.id, ConnectionName: cl.name, Zone: loose.Text(v.Zone), ZoneType: kind, VNet: &name, Alias: optional(v.Alias), hasController: cl.hasController}
			m, ours := made[[2]string{cl.id, name}]
			if ours {
				one.ID, one.VDC, one.Tenant, one.Movable = &m.ID, &m.VDC, &m.Tenant, m.Stretched == nil && kind == "vxlan"
				if m.Name != nil {
					one.Alias = m.Name
				}
			}
			if ours && m.Stretched != nil {
				one.shared = "network " + *m.Stretched
			} else if kind == "evpn" {
				one.shared = fmt.Sprintf("zone %s %s", one.Zone, orNull(whole(zone.VRF)))
			}
			users[tag] = append(users[tag], one)
		}
		for _, z := range cl.zones {
			if n, ok := loose.Whole(z.VRF); ok && loose.Text(z.Type) == "evpn" {
				name := loose.Text(z.Zone)
				users[n] = append(users[n], collider{Connection: cl.id, ConnectionName: cl.name, Zone: name, ZoneType: "evpn", hasController: cl.hasController, shared: "vrf " + name})
			}
		}
	}
	out := []collision{}
	for vni, all := range users {
		var (
			clash, networks, vrfs bool
			exposed               int
		)
		for _, one := range all {
			clash = clash || one.shared == "" || one.shared != all[0].shared
			networks, vrfs = networks || one.VNet != nil, vrfs || one.VNet == nil
			if one.hasController {
				exposed++
			}
		}
		// Proxmox refuses a VNI twice in one cluster, except that of a VRF.
		apart := slices.ContainsFunc(all, func(one collider) bool { return one.Connection != all[0].Connection })
		if len(all) > 1 && clash && (apart || networks && vrfs) {
			out = append(out, collision{vni, exposed >= 2, all})
		}
	}
	slices.SortFunc(out, func(a, b collision) int { return a.VNI - b.VNI })
	return out
}

// renumber gives a network a free VNI. Its guests lose it for a few seconds.
func renumber(c *api.Call) error {
	o, err := body(c)
	if err != nil {
		return err
	}
	id := o.String("vdcVnetId")
	if id == "" {
		return api.Refuse(http.StatusBadRequest, "vdcVnetId is required")
	}
	w := changes(c)
	var (
		p        cluster
		old, vni int
	)
	err = w.alone(func() error {
		var (
			v             target
			kind, pveName string
			name          *string
			stretched     bool
		)
		err := w.DB.QueryRow(w.ctx, `SELECT v.id, v.connection_id, n.type, n.pve_name, n.display_name, n.vxlan_tag, EXISTS (SELECT FROM tenant_network_members WHERE vnet_id = n.id), `+vdc.TransportColumns+`
			FROM vdc_vnets n JOIN vdcs v ON v.id = n.vdc_id WHERE n.id = $1`, id).Scan(append([]any{&v.id, &v.connection, &kind, &pveName, &name, &old, &stretched}, v.transport.Fields()...)...)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return problem("VNI collision: network not found.")
		case err != nil:
			return err
		case kind != "vxlan":
			return problem("VNI collision: only a VXLAN network carries a VNI.")
		case stretched:
			return problem("VNI collision: a stretched tenant network keeps one VNI on every cluster and cannot be moved here.")
		}
		v.transport = v.transport.Clean()
		if p, err = w.cluster(v.connection); err != nil {
			return err
		}
		if vni, err = p.pickVNI(v, nil); err != nil {
			return err
		}
		if name == nil {
			name = &pveName
		}
		if err := p.clear(); err != nil {
			return err
		}
		if _, err := p.send("PUT", vnetPath(pveName), proxmox.Form{{"tag", strconv.Itoa(vni)}}); err != nil {
			return failed(`Failed to update SDN VNet "`+*name+`"`, err)
		}
		_, err = w.DB.Exec(w.ctx, `UPDATE vdc_vnets SET vxlan_tag = $1 WHERE id = $2`, vni, id)
		return err
	})
	if err != nil {
		return err
	}
	if err := p.apply(); err != nil {
		return err
	}
	if _, err := c.Audit.Record(w.ctx, audit.Entry{Action: "update", Category: "settings", ResourceType: "vdc-vnet", ResourceID: id, Status: audit.Success,
		Details: map[string]any{"previousVni": old, "vni": vni, "reason": "vni-collision"}}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{map[string]any{"vdcVnetId": id, "previousVni": old, "vni": vni}})
}
