package clusters

import (
	"errors"
	"net/http"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// DiskSum adds the sizes, in bytes, of the disks in the configuration of a
// guest of a kind, "qemu" or "lxc".
func DiskSum(config map[string]any, kind string) float64 { return diskSum(config, kind) }

// SplitTags reads the tags of a guest.
func SplitTags(v any) []string { return splitTags(v) }

// CheckTags refuses a change of tags that the options "User Tag Access" and
// "Registered Tags" of the datacenter do not allow the caller.
func CheckTags(c *api.Call, conn proxmox.Connection, before, after any) error {
	changed := func(a, b []string) (out []string) {
		count := map[string]int{}
		for _, tag := range a {
			count[tag]++
		}
		for _, tag := range b {
			count[tag]--
		}
		for _, tag := range slices.Concat(a, b) {
			if count[tag] != 0 && !slices.Contains(out, tag) {
				out = append(out, tag)
			}
		}
		return out
	}
	old, new := splitTags(before), splitTags(after)
	if len(changed(old, new)) == 0 {
		return nil
	}
	var no *api.Refusal
	var noToken *apitoken.Refusal
	err := c.Can(manage, authz.Connection(conn.ID))
	if err == nil || !errors.As(err, &no) && !errors.As(err, &noToken) {
		return err
	}
	options, err := proxmox.Get[row](c.Context(), c.Proxmox, conn, "/cluster/options")
	if err != nil {
		return err
	}
	rules := readTagRules(options)
	var used []string
	if rules.mode == "existing" {
		rows, err := proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
		if err != nil {
			return err
		}
		infra, err := c.Infra()
		if err != nil {
			return err
		}
		guests, err := allowed(c, conn.ID, visible(infra, conn.ID, rows))
		if err != nil {
			return err
		}
		for _, g := range guests {
			used = append(used, splitTags(g["tags"])...)
		}
	}
	may := rules.allowed(false, rules.set(used))
	spelled := func(tags []string) (out []string) {
		for _, tag := range tags {
			for tag := range rules.set([]string{tag}) {
				out = append(out, tag)
			}
		}
		return out
	}
	for _, tag := range changed(spelled(old), spelled(new)) {
		text := ""
		switch {
		case rules.registered.Has(tag):
			text = "Tag '" + tag + "' is a registered tag: only users who can manage this connection may add or remove it"
		case rules.mode != "free" && !may.Has(tag):
			text = "Tag '" + tag + "' is not allowed by the datacenter User Tag Access setting (" + rules.mode + ")"
		default:
			continue
		}
		return &api.Refusal{Status: http.StatusForbidden, Body: row{"error": text, "code": "TAG_ACCESS_DENIED", "tag": tag}}
	}
	return nil
}

// PoolsFor lets in a caller who holds a permission on a connection, and also
// one who holds it on tags, pools or guests and sees a guest on it. The second
// gets the pools in which they hold it, while nil means every pool.
func PoolsFor(c *api.Call, permission, connection string) (tenant.Set, error) {
	refusal := c.Can(permission, authz.Connection(connection))
	if refusal == nil {
		return nil, nil
	}
	g, err := c.Grants()
	if err != nil {
		return nil, err
	}
	pools, scopes := tenant.Set{}, g.ScopesFor(permission)
	for _, s := range scopes {
		switch s.Type {
		case authz.ScopeGlobal, authz.ScopeConnection, authz.ScopeNode:
			return nil, refusal // they are held to what they were granted
		case authz.ScopePool:
			pools[s.Target] = struct{}{}
		}
	}
	if len(scopes) == 0 {
		return nil, refusal
	}
	conn, err := c.PVE(connection)
	if err != nil {
		return nil, refusal // it may be a connection they must not know about
	}
	infra, err := c.Infra()
	if err != nil {
		return nil, err
	}
	rows, err := proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm")
	if err != nil {
		return nil, err
	}
	guests, err := allowed(c, connection, visible(infra, connection, rows))
	if err != nil {
		return nil, err
	}
	if len(guests) == 0 {
		return nil, refusal
	}
	for _, r := range guests {
		if pool := text(r["pool"]); pool != "" && tenant.CanGuest(g, permission, connection, text(r["node"]), r) {
			pools[pool] = struct{}{}
		}
	}
	return pools, nil
}
