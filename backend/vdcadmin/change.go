package vdcadmin

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
)

// columns are the values to write in vdcs.
type columns map[string]any

func change(c *api.Call) error {
	v, err := find(c)
	if err != nil {
		return err
	}
	in, err := body(c)
	if err != nil {
		return err
	}
	w, err := readWishes(in)
	if err != nil {
		return err
	}
	if w.bridges != nil {
		same, err := sameBridges(w.bridges, v)
		if err != nil {
			return err
		}
		if !same {
			if err := c.CanGlobally("admin.settings"); err != nil {
				return err
			}
		}
	}
	set, err := readColumns(in, v)
	if err != nil {
		return err
	}
	nodes, hasNodes, err := readNodes(in)
	if err != nil {
		return err
	}

	var (
		ctx     = context.WithoutCancel(c.Context())
		pve     vdcnet.Cluster
		changed bool // the zone in Proxmox
	)
	if err := vdcnet.Alone(ctx, c.Kit, func() error {
		// Read again, now that nobody else changes it.
		if v, err = find(c); err != nil {
			return err
		}
		if err := checkAttach(ctx, c.Kit, in, v, set); err != nil {
			var missing *api.Refusal
			if errors.As(err, &missing) && missing.Status == http.StatusNotFound {
				return errNoVDC // Node says this whatever is missing
			}
			return err
		}
		if err := w.check(ctx, c.Kit, v.Connection, v.ID); err != nil {
			return failed(http.StatusInternalServerError, "", err)
		}
		if err := w.checkShrink(ctx, c.Kit, v.ID); err != nil {
			return err
		}
		if err := w.checkDropped(ctx, c.Kit, v); err != nil {
			return err
		}
		undo := func() {}
		if sent, ok := in["transport"].(map[string]any); ok {
			next, err := readTransport(sent, v.Transport)
			if err != nil {
				return err
			}
			if err := checkTransport(ctx, c.Kit, v.Connection, v.ID, next); err != nil {
				return err
			}
			set.transport(next)
			if v.Zone != nil && *v.Zone != "" {
				if pve, err = vdcnet.Open(ctx, c.Kit, v.Connection); err != nil {
					return err
				}
				if undo, changed, err = moveZone(pve, v, next); err != nil {
					return zoneError(err)
				}
			}
		}
		err := tx(ctx, c.Kit, func(tx pgx.Tx) error {
			if err := set.write(ctx, tx, v.ID); err != nil {
				return err
			}
			if hasNodes {
				if _, err := tx.Exec(ctx, `DELETE FROM vdc_nodes WHERE vdc_id = $1`, v.ID); err != nil {
					return err
				}
				if err := writeNodes(ctx, tx, v.ID, nodes); err != nil {
					return err
				}
			}
			if err := w.replace(ctx, tx, v.ID, nil); err != nil {
				return err
			}
			name := v.Name
			if to, ok := set["name"].(string); ok {
				name = to
			}
			_, err := c.Audit.RecordTx(ctx, tx, record("update", v.ID, name, map[string]any{"updatedFields": append([]string{}, slices.Sorted(maps.Keys(in))...)}))
			return err
		})
		if err != nil {
			undo()
		}
		if duplicate(err) {
			return errTaken
		}
		return err
	}); err != nil {
		return err
	}
	held := false
	if changed {
		if err := pve.Apply(); err != nil {
			held = vdcnet.Paused(err)
			c.Log.Warn("cannot apply the zone of a vDC", "vdc", v.ID, "error", err)
		}
		networks, err := vdcnet.NetworksOf(ctx, c.Kit, v.ID)
		if err != nil {
			c.Log.Warn("cannot sync the networks of a vDC", "vdc", v.ID, "error", err)
		}
		held = vdcnet.Resync(ctx, c.Kit, networks) || held
	}
	if v, err = find(c); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, done{v, held})
}

// sameBridges reports whether a list changes nothing. The settings page sends
// the bridges with every change.
func sameBridges(wanted []bridge, v vdc.Details) (bool, error) {
	var have []bridge
	if err := json.Unmarshal(v.SharedBridges, &have); err != nil {
		return false, err
	}
	key := func(b bridge) string {
		if b.Label == nil {
			return b.Name
		}
		return b.Name + "\x00" + *b.Label
	}
	order := func(a, b bridge) int { return cmp.Compare(key(a), key(b)) }
	wanted = slices.Clone(wanted)
	slices.SortFunc(wanted, order)
	slices.SortFunc(have, order)
	return slices.EqualFunc(wanted, have, func(a, b bridge) bool { return key(a) == key(b) }), nil
}

// readColumns reads what is kept in the row of the vDC, but for its transport
// and its EVPN zone.
func readColumns(in loose.Object, v vdc.Details) (columns, error) {
	set := columns{"updated_at": now()}
	if _, sent := in["name"]; sent {
		name, ok := in["name"].(string)
		if !ok {
			return nil, wrong("name must be a text")
		}
		set["name"] = name
	}
	if _, sent := in["description"]; sent {
		text, ok := in.Text("description")
		if !ok {
			return nil, wrong("description must be a text")
		}
		set["description"] = text
	}
	if _, sent := in["enabled"]; sent {
		enabled, ok := in["enabled"].(bool)
		if !ok {
			return nil, wrong("enabled must be true or false")
		}
		set["enabled"] = enabled
	}
	if storage := strings.TrimSpace(in.String("primaryStorage")); storage != "" {
		set["primary_storage"] = storage
	}
	if _, sent := in["computePolicy"]; sent {
		p := readPolicy(in["computePolicy"], v.ComputePolicy)
		set["cpu_model_mode"], set["cpu_allowed_models"], set["cpu_default_model"], set["cpu_advanced_settings"] = p.Mode, p.Allowed, p.Default, p.Advanced
	}
	if blank, ok := in["allowBlankVms"].(bool); ok {
		set["allow_blank_vms"] = blank
	}
	edge, err := readEdge(in["edgeModel"])
	if edge != nil {
		set["edge_model"] = *edge
	}
	return set, err
}

func (set columns) transport(t vdc.Transport) {
	set["vxlan_transport_mode"], set["transport_sharing"], set["vni_range_start"], set["vni_range_end"] = t.Mode, t.Sharing, t.VNIStart, t.VNIEnd
	set["vxlan_peers"], set["vxlan_mtu"], set["transport_vlan_id"], set["transport_device"], set["transport_cidr"], set["transport_node_addresses"] = t.Peers, t.MTU, t.VLAN, t.Device, t.CIDR, t.NodeAddresses
}

func (set columns) write(ctx context.Context, tx pgx.Tx, id string) error {
	args, parts := []any{id}, []string{}
	for _, name := range slices.Sorted(maps.Keys(set)) {
		args = append(args, set[name])
		parts = append(parts, name+" = $"+strconv.Itoa(len(args)))
	}
	done, err := tx.Exec(ctx, `UPDATE vdcs SET `+strings.Join(parts, ", ")+` WHERE id = $1`, args...)
	if err == nil && done.RowsAffected() == 0 {
		return errNoVDC
	}
	return err
}

// checkAttach decides about joining or leaving an EVPN zone.
func checkAttach(ctx context.Context, k *api.Kit, in loose.Object, v vdc.Details, set columns) error {
	if _, sent := in["evpnZoneId"]; !sent {
		return nil
	}
	next, have := in.String("evpnZoneId"), ""
	if v.EVPNZone != nil {
		have = *v.EVPNZone
	}
	if set["evpn_zone_id"] = nil; next != "" {
		set["evpn_zone_id"] = next
	}
	if next == have {
		return nil
	}
	if have != "" {
		var carried int
		if err := k.DB.QueryRow(ctx, `SELECT count(*) FROM tenant_network_members m JOIN tenant_networks t ON t.id = m.tenant_network_id WHERE m.vdc_id = $1 AND t.evpn_zone_id IS NOT NULL`, v.ID).Scan(&carried); err != nil {
			return err
		}
		if carried > 0 {
			return conflict("EVPN zone: this vDC still carries %d network(s) of the zone. Remove them from the vDC first.", carried)
		}
	}
	if next != "" {
		return checkZone(ctx, k, next, v.Connection)
	}
	if v.Zone == nil || *v.Zone == "" {
		return bad("EVPN zone: this vDC has no VXLAN zone of its own, it cannot leave its EVPN zone.")
	}
	return nil
}

// checkShrink refuses VLAN pools that leave out a tag a network uses.
func (w wishes) checkShrink(ctx context.Context, k *api.Kit, id string) error {
	if w.vlans == nil {
		return nil
	}
	type network struct {
		Name, Bridge string
		Tag          int
	}
	rows, _ := k.DB.Query(ctx, `SELECT coalesce(display_name, pve_name), coalesce(bridge, ''), vxlan_tag FROM vdc_vnets WHERE vdc_id = $1 AND type = 'vlan' ORDER BY created_at, id`, id)
	networks, err := pgx.CollectRows(rows, pgx.RowToStructByPos[network])
	if err != nil {
		return err
	}
	for _, n := range networks {
		if !slices.ContainsFunc(w.vlans, func(p vlans) bool { return p.bridge == n.Bridge && n.Tag >= p.first && n.Tag <= p.last }) {
			return conflict(`Cannot shrink VLAN pools: VNet "%s" uses tag %d on bridge "%s"`, n.Name, n.Tag, n.Bridge)
		}
	}
	return nil
}

// moveZone gives the zone of a vDC what its next transport needs, when that
// differs. undo writes the old values back.
func moveZone(pve vdcnet.Cluster, v vdc.Details, next vdc.Transport) (undo func(), changed bool, err error) {
	undo = func() {}
	old, err := pve.Wanted(v.Transport)
	if err != nil {
		return undo, false, err
	}
	want, err := pve.Wanted(next)
	if err != nil {
		return undo, false, err
	}
	others, err := pve.MemberPeers(v.ID)
	if err != nil {
		return undo, false, err
	}
	if old, want = old.With(others), want.With(others); old.Equal(want) {
		return undo, false, nil
	}
	if err := pve.Clear(); err != nil {
		return undo, false, err
	}
	if err := pve.UpdateZone(*v.Zone, want); err != nil {
		return undo, false, err
	}
	return func() { _ = pve.UpdateZone(*v.Zone, old) }, true, nil
}

// zoneError gives a refusal by Proxmox to write a zone, or to say what waits, its
// status.
func zoneError(err error) error {
	text, _ := vdcnet.Words(err)
	if strings.HasPrefix(text, "Failed to update SDN zone") || strings.HasPrefix(text, "Failed to read SDN") {
		return api.Refuse(http.StatusBadGateway, text)
	}
	return failed(http.StatusInternalServerError, "", err)
}
