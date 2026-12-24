package vdcgpu

import (
	"encoding/json"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// TenantMappings keeps the PCI mappings a virtual datacenter may see: none that
// covers a graphics card, which it gets only through its own quota, and none
// on a node whose cards are not known.
func TenantMappings(c *api.Call, conn proxmox.Connection, raw json.RawMessage) ([]map[string]any, error) {
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	nodes, err := proxmox.Get[[]struct{ Node, Status string }](c.Context(), c.Proxmox, conn, "/nodes")
	if err != nil {
		c.Log.Warn("cannot read the cards of a cluster", "connection", conn.ID, "error", err)
		return nil, nil
	}
	perNode, known := make([][]card, len(nodes)), make([]bool, len(nodes))
	each(len(nodes), func(i int) {
		if nodes[i].Status != "online" || nodes[i].Node == "" {
			return
		}
		entries, err := proxmox.Get[[]pciEntry](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(nodes[i].Node)+"/hardware/pci")
		if err != nil {
			c.Log.Warn("cannot read the cards of a node", "connection", conn.ID, "node", nodes[i].Node, "error", err)
			return
		}
		perNode[i], known[i] = cardsOf(nodes[i].Node, entries), true
	})
	read := map[string]bool{}
	for i, n := range nodes {
		read[n.Node] = known[i]
	}
	return withoutCards(rows, parseMappings(raw), slices.Concat(perNode...), read), nil
}

func withoutCards(rows []map[string]any, mappings map[string]mapping, cards []card, read map[string]bool) []map[string]any {
	return slices.DeleteFunc(rows, func(row map[string]any) bool {
		return slices.ContainsFunc(mappings[loose.Text(row["id"])].choices, func(c choice) bool {
			return !read[c.node] || slices.ContainsFunc(c.functions, func(f function) bool {
				return slices.ContainsFunc(cards, func(d card) bool { return d.node == c.node && !d.console && f.on(&d) })
			})
		})
	})
}
