package databases

import (
	"context"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// owner is whose a database is.
type owner struct {
	VDC        string `json:"vdcId"`
	VDCName    string `json:"vdcName"`
	Tenant     string `json:"tenantId"`
	TenantName string `json:"tenantName"`
}

// owned is a database in the list of a platform.
type owned struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Owner     owner     `json:"owner"`
	State     string    `json:"state"`
	Problem   string    `json:"problem"`
	KeptUntil *web.Time `json:"keptUntil"`
	Over      bool      `json:"over"` // its backups were kept long enough
}

// inside is a database as the provider reads it: with its place, and with all that its
// last work said. It has no password.
type inside struct {
	view
	Owner       owner         `json:"owner"`
	ClusterName string        `json:"clusterName"`
	Namespace   string        `json:"namespace"`
	Object      string        `json:"object"`
	UID         string        `json:"uid"`
	Run         *k8sruns.View `json:"run"`
}

func (d *database) owner(ctx context.Context, k *api.Kit) (owner, error) {
	o := owner{VDC: d.VDC, Tenant: d.Tenant}
	return o, k.DB.QueryRow(ctx, `SELECT coalesce((SELECT name FROM vdcs WHERE id = $1), ''), coalesce((SELECT name FROM tenants WHERE id = $2), '')`, d.VDC, d.Tenant).Scan(&o.VDCName, &o.TenantName)
}

// toTheirLog writes into the log of its tenant what the provider did to a database, with
// who it was and not from where.
func (d *database) toTheirLog(c *api.Call, action string) {
	if _, err := c.Audit.Record(context.Background(), audit.Entry{Action: action, Category: "database", ResourceType: "database", ResourceID: d.ID, ResourceName: d.Name, Tenant: d.Tenant,
		UserID: c.Caller.UserID, Email: c.Caller.Email, TokenID: c.Caller.TokenID, Details: map[string]any{"byProvider": true}}); err != nil {
		c.Log.Error("cannot write into the log of a tenant what the provider did", "tenant", d.Tenant, "error", err)
	}
}

func listOfPlatform(c *api.Call) error {
	if _, err := find(c.Context(), c.DB, c.Param("id"), ""); err != nil {
		return err
	}
	all, err := inPlatform(c.Param("id")).all(c.Context(), c.DB)
	if err != nil {
		return err
	}
	out := make([]owned, len(all))
	for i, d := range all {
		v, _, err := d.view(c.Context(), c.Kit, names{}, false)
		if err != nil {
			return err
		}
		out[i] = owned{ID: d.ID, Name: d.Name, State: v.State, Problem: v.Problem, KeptUntil: v.KeptUntil, Over: d.Kept != nil && d.Kept.Before(time.Now())}
		if out[i].Owner, err = d.owner(c.Context(), c.Kit); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, data{out})
}

func showInside(c *api.Call) error { return answerInside(c, http.StatusOK) }

func answerInside(c *api.Call, status int) error {
	d, err := inPlatform(c.Param("id")).one(c.Context(), c.DB, c.Param("database"), "")
	if err != nil {
		return err
	}
	n, err := namesFor(c.Context(), c.Kit, d.VDC, []*database{d})
	if err != nil {
		return err
	}
	in := inside{Namespace: d.Namespace, Object: d.Object, UID: d.UID}
	if in.view, in.Run, err = d.view(c.Context(), c.Kit, n, true); err != nil {
		return err
	}
	if in.Owner, err = d.owner(c.Context(), c.Kit); err != nil {
		return err
	}
	if err := c.DB.QueryRow(c.Context(), `SELECT coalesce((SELECT name FROM kubernetes_clusters WHERE id = $1), '')`, d.Cluster).Scan(&in.ClusterName); err != nil {
		return err
	}
	return c.JSON(status, data{in})
}
