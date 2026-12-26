package moves

import (
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// addressOf returns the public address of a guest, or "". It belongs to one cluster, so
// its guest stays there until the address was taken off. See docs/public-addresses.md.
func addressOf(c *api.Call, connection, vmid string) (string, error) {
	number, err := strconv.Atoi(vmid)
	if err != nil {
		return "", err
	}
	card, err := held.On(c.Context(), c.DB, connection, number)
	if card == nil || err != nil {
		return "", err
	}
	return card.Address, nil
}
