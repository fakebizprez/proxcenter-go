package moves

import (
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// publicCard returns the public card of a guest, or nil. Its address belongs to one
// cluster, so the guest stays there until the address was taken off. See
// docs/public-addresses.md.
func publicCard(c *api.Call, at proxmox.Connection, kind, node, vmid string) (*held.Card, error) {
	number, err := strconv.Atoi(vmid)
	if err != nil {
		return nil, err
	}
	return held.At(c.Context(), c.Kit, at, kind, node, number)
}
