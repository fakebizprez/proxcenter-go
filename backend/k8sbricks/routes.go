// Package k8sbricks installs what ProxCenter offers for a cluster, and takes it
// away again: the storage driver for Proxmox, MetalLB, Kyverno and what databases
// need. See docs/kubernetes-build.md.
//
//   - routes.go shows them, and lets the driver follow its guests
//   - install.go checks what someone asks for, and begins a run
//   - run.go has the steps, with the driver's user in Proxmox
//   - databases.go has the steps for databases, with the operator and its plugin
//   - values.go has the charts, which are part of this program, and their values
//
// What someone else installed is shown and never touched.
package k8sbricks

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/k8snodes"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const infra = "/api/v1/k8s/clusters/{id}/infra"
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "k8s", ResourceType: "kubernetesInfraBrick", ResourceParam: "id", Action: action, OmitRequestBody: true}
	}
	k.Path(infra, map[string]api.Route{"GET": {Do: show}, "POST": {Do: install, Audit: row("install")}, "DELETE": {Do: uninstall, Audit: row("uninstall")}})
	k8sruns.Of(k).Add("addon", k8sruns.Kind{Do: do, May: may, Resumes: true, Ended: ended})
	k.Path(infra+"/sync", map[string]api.Route{"POST": {Do: sync, Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesInfraBrick", ResourceParam: "id", Action: "update"}}})
	k.Path(infra+"/volumes", map[string]api.Route{"GET": {Do: showVolumes}})
}

// brick is an installed part as the page shows it.
type brick struct {
	Brick   string   `json:"brick"`
	Status  string   `json:"status"`
	Version *string  `json:"version"`
	Error   *string  `json:"error"`
	Options any      `json:"options"`
	By      string   `json:"updatedBy"`
	At      web.Time `json:"updatedAt"`
}

// eligibility says whether the storage driver can be installed.
type eligibility struct {
	VDC        bool     `json:"vdcTenant"`
	Connection *string  `json:"connectionId"` // the only one with guests of the cluster
	Unlinked   []string `json:"unlinked"`     // nodes without a known guest
	Several    bool     `json:"severalConnections"`
}

// drift says whether the driver has to follow guests that moved or are new.
type drift struct {
	ACL    bool `json:"acl"`
	Labels bool `json:"labels"`
}

func detect(c *api.Call, cl *k8s.Cluster, bricks []k8sinfra.Brick) (*k8sinfra.Detection, error) {
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	return k8sinfra.Detect(c.Context(), client, bricks)
}

var errUnreachable = api.Refuse(http.StatusBadGateway, k8s.Unreachable)

func linksOf(c *api.Call, cl *k8s.Cluster, d *k8sinfra.Detection) ([]k8snodes.Link, error) {
	var names []string
	for _, n := range d.Nodes {
		names = append(names, n.Name)
	}
	return k8snodes.Links(c, cl.ID, names)
}

func show(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	id, err := k8sinfra.IdentityOf(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	may := eligibility{Unlinked: []string{}}
	_, may.VDC = infra.Mask()
	out := map[string]any{"detection": nil, "identity": id, "versions": Versions(), "drift": nil, "subnetHint": nil}
	shown := []brick{}
	for _, b := range bricks {
		if b.Status == "installing" && b.Operation != nil {
			b.Error = nil
		}
		options := any(b.Options)
		if len(b.Options) == 0 || string(b.Options) == "null" {
			options = map[string]any{}
		}
		shown = append(shown, brick{b.Brick, b.Status, b.Version, b.Error, options, b.By, b.At})
	}
	d, err := detect(c, cl, bricks)
	if err != nil {
		out["detectionError"] = k8s.Unreachable
	} else {
		links, err := linksOf(c, cl, d)
		if err != nil {
			return err
		}
		var connections []string
		var vmids []int
		for _, l := range links {
			if l.How == "none" {
				may.Unlinked = append(may.Unlinked, l.Node)
				continue
			}
			if vmids = append(vmids, l.VMID); !slices.Contains(connections, l.Connection) {
				connections = append(connections, l.Connection)
			}
		}
		if may.Several = len(connections) > 1; len(connections) == 1 {
			may.Connection = &connections[0]
		}
		if id != nil {
			out["drift"] = drift{
				ACL: len(id.VMIDs) != len(vmids) || slices.ContainsFunc(id.VMIDs, func(v int) bool { return !slices.Contains(vmids, v) }),
				Labels: slices.ContainsFunc(d.Nodes, func(n k8sinfra.Node) bool {
					return slices.ContainsFunc(links, func(l k8snodes.Link) bool { return l.Node == n.Name && l.Host != "" && l.Host != n.Zone })
				}),
			}
		}
		out["detection"], out["subnetHint"] = d, subnetOf(d.Nodes)
	}
	out["bricks"], out["eligibility"] = shown, may
	return c.JSON(http.StatusOK, out)
}

// subnetOf guesses the network of the nodes from the first address.
func subnetOf(nodes []k8sinfra.Node) *string {
	for _, n := range nodes {
		if n.Address == nil {
			continue
		}
		if a, err := netip.ParseAddr(*n.Address); err == nil && a.Is4() {
			return new(netip.PrefixFrom(a, 24).Masked().String())
		}
		return nil
	}
	return nil
}

// showVolumes lists the disks on Proxmox that outlive the nodes of the cluster.
func showVolumes(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	d, err := detect(c, cl, bricks)
	if err != nil {
		return errUnreachable
	}
	return c.JSON(http.StatusOK, map[string]any{"volumes": d.Volumes})
}

type unverified struct {
	Node string `json:"node"`
	VMID int    `json:"vmid"`
}

// sync makes the storage driver follow the guests of the nodes: the labels by
// which it places volumes, and its rights on the guests.
//
// Whoever manages a cluster can give a node the name of any guest. So the driver,
// whose token the cluster holds, gets rights only on a guest that ProxCenter
// deployed as a node, or that it already has. Another one comes back as a command
// for an administrator who has looked at the node.
func sync(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	id, err := k8sinfra.IdentityOf(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	if id == nil {
		return api.Refuse(http.StatusNotFound, "not_installed")
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &cl.Row)
	if err != nil {
		return err
	}
	d, err := detect(c, cl, bricks)
	if err != nil {
		return errUnreachable
	}
	links, err := linksOf(c, cl, d)
	if err != nil {
		return err
	}
	zones := map[string]string{} // by node
	vmids, unsure, unresolved := []int{}, []unverified{}, []string{}
	for _, l := range links {
		switch {
		case l.How == "none" || l.Connection != id.Connection:
			unresolved = append(unresolved, l.Node)
		case l.How == "recorded" || slices.Contains(id.VMIDs, l.VMID):
			zones[l.Node], vmids = l.Host, append(vmids, l.VMID)
		default:
			unsure = append(unsure, unverified{l.Node, l.VMID})
		}
	}
	if len(unresolved)+len(unsure) > 0 {
		// A node that is not found now need not be gone, so nothing is revoked.
		all := slices.Clone(id.VMIDs)
		for _, v := range vmids {
			if !slices.Contains(all, v) {
				all = append(all, v)
			}
		}
		vmids = all
	}
	conn, err := c.PVE(id.Connection)
	if err != nil {
		return err
	}
	region, err := regionOf(c.Context(), c.Proxmox, conn)
	if err != nil {
		return err
	}
	labels, err := label(c.Context(), cl, region, zones)
	if err != nil {
		return k8s.Refuse(err)
	}
	var byHand []int
	for _, u := range unsure {
		byHand = append(byHand, u.VMID)
	}
	commands := id.GrantCommands(nil, byHand)
	out := map[string]any{"labels": labels}
	if len(unresolved) > 0 {
		out["unresolved"] = unresolved
	}
	if len(unsure) > 0 {
		out["unverified"] = unsure
	}
	if !id.Managed {
		out["acl"] = map[string]any{"commands": append(id.GrantCommands(id.Storages, vmids), commands...)}
		return c.JSON(http.StatusOK, out)
	}
	added, removed, err := grant(c.Context(), c.Proxmox, conn, id, vmids)
	if err != nil {
		missing := []string{}
		var refused *proxmox.StatusError
		if errors.As(err, &refused) && (refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden) {
			missing = append(missing, "Permissions.Modify")
		}
		out["acl"] = map[string]any{"missing": missing, "commands": append(id.GrantCommands(id.Storages, vmids), commands...)}
		return c.JSON(http.StatusForbidden, out)
	}
	if _, err := c.DB.Exec(context.WithoutCancel(c.Context()), `UPDATE k8s_csi_identities SET vmids = $3, updated_at = now() WHERE tenant_id = $1 AND cluster_id = $2`, cl.Tenant, cl.ID, vmids); err != nil {
		return err
	}
	acl := map[string]any{"added": added, "removed": removed}
	if len(commands) > 0 {
		acl["commands"] = commands
	}
	out["acl"] = acl
	return c.JSON(http.StatusOK, out)
}

// grant gives the driver its rights on new guests, and takes those on others away.
// It sends one change at a time and stops at the first that fails. The next sync
// sends them again, which is harmless.
func grant(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, id *k8sinfra.Identity, vmids []int) (added, removed []string, err error) {
	before, after := k8sinfra.Paths(nil, id.VMIDs), k8sinfra.Paths(nil, vmids)
	added, removed = without(after, before), without(before, after)
	send := func(path string, more ...[2]string) error {
		_, err := client.PVE(ctx, conn, proxmox.Request{Method: http.MethodPut, Path: "/access/acl",
			Body: append(proxmox.Form{{"path", path}, {"roles", k8sinfra.Role}, {"users", id.User}, {"tokens", id.Token}}, more...)})
		return err
	}
	for _, path := range added {
		if err := send(path); err != nil {
			return nil, nil, err
		}
	}
	for _, path := range removed {
		if err := send(path, [2]string{"delete", "1"}); err != nil {
			return nil, nil, err
		}
	}
	return added, removed, nil
}

func without(all, those []string) []string {
	return slices.DeleteFunc(append([]string{}, all...), func(s string) bool { return slices.Contains(those, s) })
}

// regionOf is the name of a Proxmox cluster, or of its only node.
func regionOf(ctx context.Context, client *proxmox.Client, conn proxmox.Connection) (string, error) {
	status, err := proxmox.Get[[]struct{ Type, Name string }](ctx, client, conn, "/cluster/status")
	if err != nil {
		return "", err
	}
	for _, kind := range []string{"cluster", "node"} {
		for _, s := range status {
			if s.Type == kind && s.Name != "" {
				return s.Name, nil
			}
		}
	}
	return conn.Name, nil
}

// label writes the region and the zone of the nodes where they are wrong, one node
// at a time, and returns those nodes.
func label(ctx context.Context, cl *k8s.Cluster, region string, zones map[string]string) ([]string, error) {
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	nodes, err := client.List(ctx, "/api/v1/nodes", map[string][]string{"limit": {"500"}})
	if err != nil {
		return nil, err
	}
	changed := []string{}
	for _, n := range nodes.Items {
		name := k8s.Name(n)
		zone := zones[name]
		if zone == "" || k8s.Text(n, "metadata", "labels", k8sinfra.RegionLabel) == region && k8s.Text(n, "metadata", "labels", k8sinfra.ZoneLabel) == zone {
			continue
		}
		body := k8s.Object{"metadata": k8s.Object{"labels": k8s.Object{k8sinfra.RegionLabel: region, k8sinfra.ZoneLabel: zone}}}
		if _, err := client.Send(ctx, http.MethodPatch, k8s.Path("/api/v1/nodes", name), body, k8s.MergePatch); err != nil {
			return nil, err
		}
		changed = append(changed, name)
	}
	return changed, nil
}
