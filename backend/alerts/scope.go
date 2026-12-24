package alerts

import (
	"net/http"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/fleet"
	"github.com/fakebizprez/proxcenter-go/backend/inventory"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// restricted reports whether a caller who holds a permission sees less than the
// whole tenant: it is granted on a part of it, or the tenant has only virtual
// datacenters.
func restricted(c *api.Call, permission string) (bool, error) {
	scope, err := c.Scope(permission)
	if err != nil {
		return true, err
	}
	infra, err := c.Infra()
	if err != nil {
		return true, err
	}
	_, masked := infra.Mask()
	return masked || !scope.All(), nil
}

// wholeTenant refuses a caller who may not change the alerts of the whole
// tenant.
func wholeTenant(c *api.Call) error {
	limited, err := restricted(c, manage)
	if err != nil {
		return err
	}
	if limited {
		return api.Refuse(http.StatusForbidden, "This write needs alerts.manage on the whole tenant")
	}
	return nil
}

// filter returns which alerts the caller reaches with a permission, or nil when
// that is all of them. An alert names its object and says nothing about rights,
// so it is looked up among the nodes, guests and clusters the caller sees.
func filter(c *api.Call, permission string) (func(alert) bool, error) {
	limited, err := restricted(c, permission)
	if err != nil || !limited {
		return nil, err
	}
	seen, err := inventory.Of(c.Kit).Seen(c, permission)
	if err != nil {
		return nil, err
	}
	return func(a alert) bool { return shows(seen, a) }, nil
}

// same compares two names. An empty one is like no other.
func same(a string, b *string) bool { return b != nil && a != "" && strings.EqualFold(a, *b) }

func shows(clusters []tenant.Row, a alert) bool {
	kind := ""
	if a.EntityType != nil {
		kind = strings.ToLower(*a.EntityType)
	}
	for _, c := range clusters {
		name := fleet.Text(c["name"])
		if kind == "cluster" {
			if a.EntityID != nil && *a.EntityID == c["id"] || same(name, a.EntityName) {
				return true
			}
			continue
		}
		if a.Source != "" && !same(name, &a.Source) {
			continue
		}
		nodes, _ := c["nodes"].([]tenant.Row)
		for _, n := range nodes {
			switch kind {
			case "node":
				if node := fleet.Text(n["node"]); same(node, a.EntityID) || same(node, a.EntityName) {
					return true
				}
			case "vm", "qemu", "lxc", "ct", "guest":
				guests, _ := n["guests"].([]tenant.Row)
				for _, g := range guests {
					vmid, name := fleet.Text(g["vmid"]), fleet.Text(g["name"])
					if name == "" {
						name = fleet.Text(g["type"]) + "/" + vmid
					}
					if a.EntityID != nil && *a.EntityID == vmid || same(name, a.EntityName) {
						return true
					}
				}
			}
		}
	}
	return false
}
