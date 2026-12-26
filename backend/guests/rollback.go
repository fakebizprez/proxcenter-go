package guests

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// rollBack answers POST snapshots/{snapname}.
//
// It brings back the network cards and disk limits of the snapshot as they
// were. A tenant must not get back a network it has lost, a firewall setting of
// its provider, or a disk without the limits of its storage policy.
func rollBack(c *api.Call) error {
	g, name, err := namedSnapshot(c)
	if err != nil {
		return err
	}
	conn, err := g.openKeyed(c)
	if err != nil {
		return err
	}
	var then object // the configuration in the snapshot, once somebody needs it
	if public, err := held.Networks(c.Context(), c.DB, g.conn); err != nil {
		return err
	} else if len(public) > 0 {
		if then, err = g.snapshotConfig(c, conn, name); err != nil {
			return err
		}
		if err := g.keepsAddress(c, conn, then); err != nil {
			return err
		}
	}
	if c.Caller.Tenant != authz.DefaultTenant {
		if err := g.checkSnapshotNetworks(c, conn, name, then); err != nil {
			return err
		}
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	var policies map[string]tenant.StoragePolicy
	if infra.Kind == tenant.IaaS && g.kind == "qemu" {
		policies = infra.VDC.On(g.conn).Policies
	}
	upid, err := change(c, conn, http.MethodPost, g.path("/snapshot/"+name+"/rollback"), nil)
	if err != nil {
		return err
	}
	if id := taskID(upid); id != "" && len(policies) > 0 {
		// The request may end long before the task does.
		ctx := context.WithoutCancel(c.Context())
		go func() {
			if err := g.restoreLimits(ctx, c.Proxmox, conn, id, policies); err != nil {
				c.Log.Error("cannot restore the disk limits after a rollback", "connection", g.conn, "vmid", g.vmid, "error", err)
			}
		}()
	}
	if err := g.record(c, "restore", map[string]any{"snapshotName": name}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, body(started{true, upid, fmt.Sprintf("Rollback to snapshot '%s' started", name)}))
}

// unread is the answer when nobody can tell what a snapshot would bring back.
func (g guest) unread(c *api.Call, err error) error {
	c.Log.Error("cannot check the networks of a snapshot", "connection", g.conn, "vmid", g.vmid, "error", err)
	return api.Refuse(http.StatusServiceUnavailable, "Unable to verify the snapshot network scope")
}

func (g guest) snapshotConfig(c *api.Call, conn proxmox.Connection, name string) (object, error) {
	then, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/snapshot/"+name+"/config"))
	if err != nil {
		return nil, g.unread(c, err)
	}
	return then, nil
}

// checkSnapshotNetworks holds the cards of a snapshot to the networks of the tenant. then
// is its configuration, or nil when nobody has read it yet. The card with the public
// address of the guest is on none of them, and passed before.
func (g guest) checkSnapshotNetworks(c *api.Call, conn proxmox.Connection, name string, then object) error {
	allowed, err := allowedNetworks(c, c.Caller.Tenant, g.conn)
	if err != nil || allowed == nil {
		return err
	}
	if then == nil {
		if then, err = g.snapshotConfig(c, conn, name); err != nil {
			return err
		}
	}
	public, err := held.Own(c.Context(), c.DB, g.conn, g.kind, g.number(), then)
	if err != nil {
		return err
	}
	cards := networkCards(then)
	for _, card := range cards {
		if card == public {
			continue
		}
		if problem := allowed.check(loose.Text(then[card])); problem != "" {
			return api.Refuse(http.StatusForbidden, "Rollback refused: snapshot interface "+card+" is no longer authorised for this vDC ("+problem+")")
		}
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/config"))
	if err != nil {
		return g.unread(c, err)
	}
	var changed []string
	for _, card := range cards {
		current, exists := now[card]
		on := !exists || firewallOn(loose.Text(current)) // a new card starts with its firewall on
		if firewallOn(loose.Text(then[card])) != on {
			changed = append(changed, card)
		}
	}
	if len(changed) > 0 {
		return api.Refuse(http.StatusForbidden, "Rollback refused: the firewall of snapshot interface "+strings.Join(changed, ", ")+
			" differs from the current one, and it is managed by your provider")
	}
	return nil
}

// firewallOn reports whether Proxmox filters a network card.
func firewallOn(card string) bool {
	return slices.ContainsFunc(strings.Split(card, ","), func(part string) bool { return strings.TrimSpace(part) == "firewall=1" })
}

// restoreLimits waits for the rollback, then writes the limits of the storage
// policies on the disks again.
func (g guest) restoreLimits(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, task string, policies map[string]tenant.StoragePolicy) error {
	if err := client.WaitForTask(ctx, conn, g.node, task, proxmox.TaskWait{}); err != nil {
		return err
	}
	return g.writeLimits(ctx, client, conn, policies)
}

func (g guest) writeLimits(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, policies map[string]tenant.StoragePolicy) error {
	config, err := proxmox.Get[map[string]json.RawMessage](ctx, client, conn, g.path("/config"))
	if err != nil {
		return err
	}
	form := proxmox.Form{}
	for _, key := range sortedKeys(config) {
		var line string
		if !dataDisk.MatchString(key) || json.Unmarshal(config[key], &line) != nil {
			continue
		}
		if limited := withLimits(line, policies); limited != line {
			form.Add(key, limited)
		}
	}
	if len(form) == 0 {
		return nil
	}
	_, err = client.PVE(ctx, conn, proxmox.Request{Method: http.MethodPut, Path: g.path("/config"), Body: form})
	return err
}
