package publicips

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// settleAddress answers POST settle: the provider says that an address is on no guest any
// more, where nobody can prove it, such as after a node was lost for good. Whoever says so
// has looked at the cluster and typed the address.
func (e *engine) settleAddress(c *api.Call) error {
	var in struct {
		Address string `json:"address"`
	}
	if err := c.DecodeStrict(&in); err != nil {
		return err
	}
	c.R = c.R.WithContext(context.WithoutCancel(c.Context()))
	ctx, id := c.Context(), c.Param("ipId")
	var vdc, tenant, address string
	err := c.DB.QueryRow(ctx, `SELECT vdc_id, tenant_id, address FROM public_ips WHERE id = $1 AND pool_id = $2 AND given_back_at IS NULL`, id, c.Param("id")).Scan(&vdc, &tenant, &address)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoAddress
	}
	if err != nil {
		return err
	}
	if in.Address != address {
		return wrong("address", "Type the address "+address+" to say that you have looked and that no guest uses it")
	}
	cards, err := plugs(ctx, c.DB, `WHERE c.ip_id = $2 ORDER BY c.id`, id)
	if err != nil {
		return err
	}
	said, seen := []object{}, []object{}
	for _, p := range cards {
		if p.Busy {
			return errBusy
		}
		now, err := e.stillThere(ctx, p)
		if err != nil {
			return err
		}
		said = append(said, object{"type": p.Kind, "vmid": p.VMID, "guest": p.Name, "card": p.Card, "state": p.State})
		seen = append(seen, object{"vmid": p.VMID, "cluster": now})
	}
	if err := c.Tx(func(tx pgx.Tx) error {
		if err := lock(ctx, tx, id); err != nil {
			return err
		}
		for _, p := range cards {
			tag, err := tx.Exec(ctx, `DELETE FROM public_ip_cards WHERE id = $1 AND holder = $2 AND state = $3`, p.ID, p.Holder, p.State)
			if err == nil && tag.RowsAffected() == 0 {
				err = errBusy
			}
			if err == nil {
				// Should the guest come back after all, it can send nothing there.
				err = walls.Abandon(ctx, tx, walls.Guest{Conn: proxmox.Connection{ID: p.Connection}, Kind: p.Kind, VMID: p.VMID}, walls.For{Kind: walls.Public, ID: id})
			}
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE public_ips SET problem = '' WHERE id = $1`, id); err != nil {
			return err
		}
		// What the cluster said can name a node, and is for the provider.
		return c.Audit.RecordFor(ctx, tx, tenant, audit.Entry{Action: "settle", Category: "sdn", ResourceType: "public_ip", ResourceID: id, ResourceName: address, Details: object{"vdcId": vdc, "guests": said, "seen": seen}}, "seen")
	}); err != nil {
		return err
	}
	a, err := addressByID(ctx, c.DB, vdc, id)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{a})
}

// stillThere refuses to settle a card that its guest surely has. Otherwise it returns what
// the cluster says about the guest, for the log.
func (e *engine) stillThere(ctx context.Context, p plug) (string, error) {
	w, err := e.open(ctx, p)
	if err != nil {
		return "", err
	}
	switch err := w.see(ctx); {
	case errors.Is(err, errGone):
		return "it does not list the guest", nil
	case err != nil:
		return "the guest cannot be read: " + problem(err), nil
	case w.there():
		instead := "Take the address off instead."
		if p.Owned {
			instead = "Renew or delete the load balancer instead."
		}
		return "", refuse(http.StatusConflict, "PUBLIC_IP_ON_GUEST", fmt.Sprintf("The guest %s still has the card. %s", called(p.VMID, p.Name), instead))
	case !w.known():
		return "another guest has the number, or it has lost what it was known by", nil
	}
	return "the guest does not have the card", nil
}
