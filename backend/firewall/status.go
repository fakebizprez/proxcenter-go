package firewall

import (
	"net/http"
	"regexp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

var connectionForm = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

type summary struct {
	Enabled        bool   `json:"cluster_enabled"`
	Status         string `json:"status"`
	Aliases        int    `json:"total_aliases"`
	Sets           int    `json:"total_ipsets"`
	Groups         int    `json:"total_groups"`
	Rules          int    `json:"total_cluster_rules"`
	ProtectedNodes int    `json:"protected_nodes"`
	Nodes          int    `json:"total_nodes"`
	ProtectedVMs   int    `json:"protected_vms"`
	VMs            int    `json:"total_vms"`
}

func status(c *api.Call) error {
	id := c.R.URL.Query().Get("connectionId")
	if id == "" {
		return bad("connectionId is required")
	}
	if !connectionForm.MatchString(id) {
		return bad("Invalid connectionId format")
	}
	if err := c.NotIaaS(); err != nil {
		return err
	}
	return onConnection(c, id, view, summarize)
}

// summarize counts what a cluster has. What cannot be read counts as nothing,
// so that a cluster with a broken part still has a summary.
func summarize(r *request) error {
	ctx, from := r.Context(), r.source()
	count := func(rows []object, _ error) int { return len(rows) }
	enabled := func(path string) bool {
		options, err := proxmox.Get[object](ctx, r.Proxmox, r.conn, path+"/firewall/options")
		return err == nil && options["enable"] == 1.0
	}
	s := summary{Status: "disabled", Enabled: enabled("/cluster")}
	if s.Enabled {
		s.Status = "enabled/running"
	}
	s.Aliases = count(from.aliases(ctx))
	s.Sets = count(from.sets(ctx))
	s.Groups = count(from.groups(ctx))
	s.Rules = count(from.rows(ctx, "/cluster/firewall/rules"))
	nodes, _ := from.rows(ctx, "/nodes")
	s.Nodes = len(nodes)
	for _, n := range nodes {
		if name, _ := n["node"].(string); isNode(name) && enabled("/nodes/"+proxmox.Escape(name)) {
			s.ProtectedNodes++
		}
	}
	guests, _ := from.rows(ctx, "/cluster/resources?type=vm")
	s.VMs = len(guests)
	for _, g := range guests {
		kind := "qemu"
		if g["type"] == "lxc" {
			kind = "lxc"
		}
		node, _ := g["node"].(string)
		if vmid := loose.Text(g["vmid"]); isNode(node) && vmidForm.MatchString(vmid) && enabled(pathOf(kind, node, vmid)) {
			s.ProtectedVMs++
		}
	}
	return r.JSON(http.StatusOK, s)
}
