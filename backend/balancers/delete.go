package balancers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const deleteRun = "balancer-delete"

var deleteSteps = []k8sruns.Step{{Key: stepMachines, Title: "Machines"}, {Key: stepAddresses, Title: "Addresses"}}

func addDeleting(k *api.Kit) {
	k8sruns.Of(k).Add(deleteRun, k8sruns.Kind{Do: deleteMachines, Resumes: true, Row: rowOf("delete")})
}

// deleteBalancer begins to delete a balancer. Its name has to be typed again. The same
// request once more changes nothing.
func deleteBalancer(c *api.Call, home vdc.Place) error {
	ctx := c.Context()
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	b, err := balancerIn(ctx, c.DB, home.ID, c.Param("balancer"), "")
	if err != nil {
		return err
	}
	if c.R.URL.Query().Get("name") != b.Name {
		return refuse(http.StatusBadRequest, "CONFIRM", "Type the name of the load balancer")
	}
	run, moment := ids.UUID(), now()
	_, err = k8sruns.Of(c.Kit).Start(c, k8sruns.New{ID: run, Kind: deleteRun, Title: "Delete the balancer", Target: b.Name, Tenant: home.Tenant, Lock: lockOf(b.ID), Plan: b.ID, Steps: deleteSteps}, func(tx pgx.Tx) error {
		if _, err := balancerIn(ctx, tx, home.ID, b.ID, " FOR UPDATE"); err != nil {
			return err
		}
		// It would be refused in the last step, when the machines are gone already.
		if err := publicips.Needed(ctx, tx, b.PublicIP, b.owner()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE balancers SET deleting_at = coalesce(deleting_at, $2), run_id = $3 WHERE id = $1`, b.ID, moment, run); err != nil {
			return fmt.Errorf("store that a balancer goes: %w", err)
		}
		return told(c, tx, home, audit.Entry{Action: "delete", ResourceType: "balancer", ResourceID: b.ID, ResourceName: b.Name, Details: object{"vdcId": home.ID, "vdc": home.Name}})
	})
	if errors.Is(err, k8sruns.ErrBusy) {
		if b.DeletingAt == nil {
			return errWorks
		}
		err = nil // it goes already
	}
	if err != nil {
		return err
	}
	return answer(c, http.StatusAccepted, home, b.ID)
}

func deleteMachines(r *k8sruns.Run, step string) error {
	w, ctx, done, err := workOf(r)
	if err != nil {
		return err
	}
	defer done()
	if step == stepAddresses {
		return w.forget(ctx)
	}
	// One that cannot be deleted does not keep the other one.
	for _, m := range slices.Clone(w.machines) {
		if stop := r.Check(); stop != nil {
			return stop
		}
		err = errors.Join(err, w.remove(ctx, &m))
	}
	return err
}

// forget gives the addresses back and deletes the row of the balancer, once nothing of its
// machines is left. Before that, two machines could have one address.
func (w *work) forget(ctx context.Context) error {
	if err := w.forgotten(ctx); err != nil {
		return err
	}
	tenantdns.Settle(w.Kit)
	return nil
}

func (w *work) forgotten(ctx context.Context) error {
	return pgx.BeginFunc(ctx, w.DB, func(tx pgx.Tx) error {
		// Whoever makes something in the virtual datacenter locks it first, too.
		if _, err := tx.Exec(ctx, `SELECT FROM vdcs WHERE id = $1 FOR KEY SHARE`, w.VDC); err != nil {
			return err
		}
		var left int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM balancer_machines WHERE balancer_id = $1`, w.ID).Scan(&left); err != nil {
			return err
		}
		if left > 0 {
			return fmt.Errorf("%d machines of the balancer are still there", left)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vdc_ipam_allocations WHERE vdc_id = $1 AND vmid IS NULL AND mac = ANY($2)`, w.VDC, []string{w.Corners[0].MAC, w.Corners[1].MAC}); err != nil {
			return fmt.Errorf("give the private addresses of a balancer back: %w", err)
		}
		mine, err := w.hasPublic(ctx, tx)
		if err != nil {
			return err
		}
		if mine {
			err = publicips.Release(ctx, tx, w.PublicIP, w.owner())
		} else {
			w.warn("The public address does not belong to this balancer any more, such as after an import, and was left alone.")
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM balancers WHERE id = $1`, w.ID); err != nil {
			return fmt.Errorf("forget a balancer: %w", err)
		}
		return tenantdns.Changed(ctx, tx, dnsKind, w.ID)
	})
}
