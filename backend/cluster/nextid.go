package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

type vmid struct {
	ID        any    `json:"data"`
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
}

// nextID offers a free VM id, or says whether the one in "vmid" is free. A
// tenant with a range gets one that is free on all of its clusters. An id that a
// guest gets as soon as its image is there is not free, though Proxmox says so.
func nextID(c *api.Call) error {
	id := c.Param("id")
	if err := c.Can("vm.view", authz.Connection(id)); err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	owner, query := c.Caller.Tenant, c.R.URL.Query()
	if target := query.Get("targetVdcId"); target != "" {
		if err := vdc.CheckTarget(c, target); err != nil {
			return err
		}
		var on string
		if err := c.DB.QueryRow(c.Context(), `SELECT tenant_id, connection_id FROM vdcs WHERE id = $1`, target).Scan(&owner, &on); err != nil {
			return err
		}
		if on != id {
			return api.Refuse(http.StatusBadRequest, "The target vDC is not on this connection.")
		}
	}
	allowed, err := c.Tenants.VMIDRange(c.Context(), owner)
	if err != nil {
		return err
	}
	var used map[int]bool
	if allowed != nil {
		var unreachable []string
		if used, unreachable, err = c.Tenants.UsedVMIDs(c.Context(), c.Clusters(), owner); err != nil {
			return err
		}
		if len(unreachable) > 0 {
			return api.Refuse(http.StatusServiceUnavailable, "Cannot verify VMID uniqueness across your clusters: connection(s) unreachable: "+strings.Join(unreachable, ", "))
		}
	}
	on := id
	if allowed != nil { // on any cluster
		on = ""
	}
	promised, err := c.Tenants.PromisedVMIDs(c.Context(), on, time.Now())
	if err != nil {
		return err
	}
	if allowed != nil {
		maps.Copy(used, promised)
	}

	if text := query.Get("vmid"); text != "" {
		n, isNumber := loose.Numeric(text)
		out := vmid{ID: n}
		if !isNumber || math.IsInf(n, 0) {
			out.ID = nil
		}
		switch {
		case out.ID == nil || n != math.Trunc(n) || n < 100 || n > 999_999_999:
			out.Error = "VMID must be an integer between 100 and 999999999"
		case allowed == nil:
			checked, err := proxmox.Get[any](c.Context(), c.Proxmox, conn, fmt.Sprintf("/cluster/nextid?vmid=%d", int(n)))
			if err != nil {
				if out.Error, err = refusalText(err); err != nil {
					return err
				}
				break
			}
			if v := number(checked); v != 0 {
				out.ID = v
			}
			if out.Available = !promised[int(n)]; !out.Available {
				out.Error = fmt.Sprintf("VM %d is being made", int(n))
			}
		case int(n) < allowed.Start || int(n) > allowed.End:
			out.Error = fmt.Sprintf("VMID must be within your tenant range %d-%d", allowed.Start, allowed.End)
		case used[int(n)]:
			out.Error = fmt.Sprintf("VM %d already exists", int(n))
		default:
			out.Available = true
		}
		return c.JSON(http.StatusOK, out)
	}

	if allowed == nil {
		next, err := proxmox.Get[any](c.Context(), c.Proxmox, conn, "/cluster/nextid")
		if err != nil {
			return err
		}
		n := number(next)
		if promised[int(n)] {
			guests, err := c.Clusters().Guests(c.Context(), id)
			if err != nil {
				return err
			}
			for _, g := range guests {
				promised[g.VMID] = true
			}
			// The list has only the guests that the account sees, and the cluster can keep
			// its numbers to a range or give none twice. So Proxmox has the last word.
			for state := marked.Taken; state != marked.Vacant; {
				for n++; promised[int(n)]; {
					n++
				}
				if state, err = marked.Ask(c.Context(), c.Proxmox, conn, int(n)); err != nil {
					return err
				}
				if state == marked.Outside {
					return api.Refuse(http.StatusConflict, "The cluster has no free VM ID left in its range")
				}
			}
		}
		return c.JSON(http.StatusOK, vmid{ID: n, Available: true})
	}
	c.Tenants.AddSuggested(owner, used)
	free, ok := allowed.Free(used)
	if !ok {
		return api.Refuse(http.StatusConflict, fmt.Sprintf("VMID range exhausted (%d-%d)", allowed.Start, allowed.End))
	}
	c.Tenants.Suggested(owner, free)
	return c.JSON(http.StatusOK, vmid{ID: free, Available: true})
}

// refusalText is what Proxmox or the way to it said. Another error comes back.
func refusalText(err error) (string, error) {
	var (
		status  *proxmox.StatusError
		connect *proxmox.ConnError
	)
	if errors.As(err, &status) || errors.As(err, &connect) {
		return err.Error(), nil
	}
	return "", err
}

// mappings lists the names a cluster has for USB or PCI devices. No error text
// is passed on, because it can name a host.
func mappings(c *api.Call) error {
	id, kind := c.Param("id"), c.Param("kind")
	if kind != "usb" && kind != "pci" {
		return api.Refuse(http.StatusBadRequest, "Unknown mapping kind: "+kind)
	}
	unreachable := func(err error) error {
		c.Log.Error("cannot read the device mappings", "connection", id, "error", err)
		return api.Refuse(http.StatusBadGateway, "pve_unreachable")
	}
	if denied := c.Can("connection.view", authz.Connection(id)); denied != nil {
		sees, err := seesGuest(c, id)
		if err != nil {
			return unreachable(err)
		}
		if !sees {
			return denied
		}
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	scope, masked := infra.Mask()
	conn, err := c.PVE(id)
	if err != nil {
		return unreachable(err)
	}
	path := "/cluster/mapping/" + kind
	if node := c.R.URL.Query().Get("node"); node != "" {
		if masked && !scope.On(id).Nodes.Has(node) {
			return api.Refuse(http.StatusNotFound, "Not found")
		}
		path += "?check-node=" + proxmox.Escape(node)
	}
	raw, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Path: path})
	if err != nil {
		return unreachable(err)
	}
	if raw = listOf(raw); !masked {
		return c.JSON(http.StatusOK, data{raw})
	}
	var rows []tenant.Row
	if kind == "pci" {
		rows, err = gpu.TenantMappings(c, conn, raw)
	} else {
		err = json.Unmarshal(raw, &rows)
	}
	if err != nil {
		return unreachable(err)
	}
	return c.JSON(http.StatusOK, data{scope.On(id).ViewMappings(rows)})
}

// seesGuest reports whether a user who may not see the connection sees a guest
// on it, through a grant on the guest, a tag or a pool. Such a user may change
// the hardware of the guest and needs the mappings for that.
func seesGuest(c *api.Call, id string) (bool, error) {
	if c.Caller.Kind != principal.Session {
		return false, nil
	}
	g, err := c.Grants()
	if err != nil {
		return false, err
	}
	scopes := g.ScopesFor("vm.view")
	if len(scopes) == 0 || slices.ContainsFunc(scopes, func(s authz.Scope) bool {
		return s.Type == "global" || s.Type == "connection" || s.Type == "node"
	}) {
		return false, nil
	}
	infra, err := c.Infra()
	if err != nil {
		return false, err
	}
	conn, err := c.PVE(id)
	if err != nil {
		if errors.Is(err, proxmox.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	guests, err := proxmox.Get[[]tenant.Row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return false, err
	}
	scope, masked := infra.Mask()
	return slices.ContainsFunc(guests, func(r tenant.Row) bool {
		node := loose.Text(r["node"])
		return tenant.CanGuest(g, "vm.view", id, node, r) && (!masked || scope.On(id).ShowsGuest(node, loose.Text(r["pool"])))
	}), nil
}
