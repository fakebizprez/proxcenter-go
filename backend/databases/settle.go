package databases

import (
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

var errNotLost = refuse(http.StatusConflict, "NOT_LOST", "The database is where it was", nil)

// settle lets the provider say what became of a database that is lost: that the object
// with our label and another uid is it, or that it is gone.
//
// An object that a restore of the cluster brought back is older than our table, and may
// let in who may not any more. So taking it over also writes its settings again. That
// also helps when the object kept its uid, which nobody can see from here. While it was
// lost, MetalLB may have given its address to something else. Then it needs a new one.
func settle(c *api.Call) error {
	var said struct {
		Name       string `json:"name"`
		As         string `json:"as"`
		NewAddress bool   `json:"newAddress"` // because something else has the old one
	}
	if err := c.DecodeStrict(&said); err != nil {
		return err
	}
	ctx, where := c.Context(), inPlatform(c.Param("id"))
	d, err := where.one(ctx, c.DB, c.Param("database"), "")
	if err != nil {
		return err
	}
	if said.Name != d.Name {
		return errConfirm
	}
	if said.As != "found" && said.As != "gone" {
		return wrong("as", "Say found or gone")
	}
	if d.Kept != nil || d.UID == "" {
		return errNotLost
	}
	client, err := d.reach(c)
	if err != nil {
		return err
	}
	o, err := client.Get(ctx, k8s.Path(cnpg, d.Namespace, "clusters", d.Object))
	if err != nil && !k8s.IsNotFound(err) {
		return away(c, d, err)
	}
	ours := err == nil && k8s.Ours(o) && k8s.Text(o, "metadata", "labels", label) == d.ID
	switch {
	case ours && uidOf(o) == d.UID && said.As == "gone":
		return errNotLost
	case ours && said.As == "gone":
		return refuse(http.StatusConflict, "STILL_THERE", "An object with our label for this database is there. Take it over, or delete it in the cluster first", nil)
	case !ours && said.As == "found":
		return refuse(http.StatusConflict, "NOT_THERE", "There is no object with our label for this database", nil)
	}
	work, store := "forget", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE databases SET deleted_at = coalesce(deleted_at, $2) WHERE id = $1`, d.ID, time.Now().UTC())
		return err
	}
	if said.As == "found" {
		space, err := client.Get(ctx, k8s.Path(core, d.Namespace))
		if err != nil {
			return away(c, d, err)
		}
		if !k8s.Ours(space) {
			return refuse(http.StatusConflict, "NOT_THERE", "The namespace of the database is not ours any more", nil)
		}
		work, store = "settle", func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `UPDATE database_spaces SET uid = $3 WHERE platform_id = $1 AND vdc_id = $2`, d.Platform, d.VDC, uidOf(space)); err != nil {
				return err
			}
			// A size that found no room is given up here too, as with every change.
			_, err := tx.Exec(ctx, `UPDATE databases SET uid = $2, deleted_at = NULL, recover_from = NULL, recover_to = NULL, address = CASE WHEN $3 THEN NULL ELSE address END, has_room = true,
				size = coalesce(fits_size, size), vcpus = coalesce(fits_vcpus, vcpus), memory_mb = coalesce(fits_memory_mb, memory_mb), instances = coalesce(fits_instances, instances) WHERE id = $1`, d.ID, uidOf(o), said.NewAddress)
			return err
		}
	}
	if err := begin(c, d, work, func(tx pgx.Tx) error {
		again, err := where.one(ctx, tx, d.ID, " FOR UPDATE")
		if err != nil {
			return err
		}
		if again.Kept != nil || again.UID != d.UID { // somebody settled it meanwhile
			return errNotLost
		}
		return store(tx)
	}); err != nil {
		return err
	}
	d.toTheirLog(c, "settle")
	_, err = where.show(c, http.StatusAccepted, d.ID)
	return err
}
