package ha

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

func autoKey(c *api.Call) string { return "auto_ha:" + c.Param("id") }

// stored reads the settings of a connection over the defaults.
func stored(c *api.Call, db settings.Querier) (loose.Object, error) {
	v, _, err := settings.Get(c.Context(), db, autoKey(c), authz.DefaultTenant)
	if err != nil {
		return nil, err
	}
	return settings.Spread(map[string]any{"enabled": false, "state": "started", "group": "", "max_restart": 1.0, "max_relocate": 1.0, "comment": "Auto-HA"}, v), nil
}

// reachable refuses a connection the caller's tenant does not have.
func reachable(c *api.Call) error {
	_, err := c.PVE(c.Param("id"))
	if errors.Is(err, proxmox.ErrNotFound) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return err
}

func autoSettings(c *api.Call) error {
	if err := may(c, "node.view"); err != nil {
		return err
	}
	if err := reachable(c); err != nil {
		return err
	}
	now, err := stored(c, c.DB)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{Data: now})
}

func saveAuto(c *api.Call) error {
	if err := may(c, "node.manage"); err != nil {
		return err
	}
	if err := reachable(c); err != nil {
		return err
	}
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return err
	}
	var next map[string]any
	err = c.Tx(func(tx pgx.Tx) error {
		if err := settings.Lock(c.Context(), tx, autoKey(c), authz.DefaultTenant); err != nil {
			return err
		}
		now, err := stored(c, tx)
		if err != nil {
			return err
		}
		next = merge(now, body)
		return settings.Set(c.Context(), tx, autoKey(c), authz.DefaultTenant, next)
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{Data: next})
}

// merge takes from the body what has the right type, and the rest from now.
func merge(now, body loose.Object) map[string]any {
	out := map[string]any{}
	keep := func(name string, value any, ok bool) {
		if !ok {
			value = now[name]
		}
		out[name] = value
	}
	enabled, ok := body["enabled"].(bool)
	keep("enabled", enabled, ok)
	state := body["state"]
	keep("state", state, state == "started" || state == "stopped" || state == "enabled" || state == "disabled")
	for _, name := range []string{"group", "comment"} {
		s, ok := body[name].(string)
		keep(name, s, ok)
	}
	for _, name := range []string{"max_restart", "max_relocate"} {
		n, ok := body[name].(float64)
		keep(name, max(0, min(10, n)), ok)
	}
	return out
}

// pause keeps the high availability manager of Proxmox from being flooded.
const pause = 200 * time.Millisecond

// protectAll puts every guest that is no template under high availability.
func protectAll(c *api.Call) error {
	if err := may(c, "node.manage"); err != nil {
		return err
	}
	value, _, err := settings.Get(c.Context(), c.DB, autoKey(c), authz.DefaultTenant)
	if err != nil {
		return err
	}
	fields, _ := value.(map[string]any)
	auto := loose.Object(fields)
	if !loose.Truthy(auto["enabled"]) {
		return api.Refuse(http.StatusBadRequest, "Auto-HA is not enabled for this connection")
	}
	conn, err := c.PVE(c.Param("id"))
	if err != nil {
		return err
	}
	type row = map[string]any
	var guests, protected []row
	var work sync.WaitGroup
	work.Go(func() {
		// Without this list, Proxmox itself refuses the guests that are on it.
		protected, _ = proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/cluster/ha/resources")
	})
	guests, err = proxmox.Get[[]row](c.Context(), c.Proxmox, conn, "/cluster/resources")
	work.Wait()
	if err != nil {
		return err
	}
	has := map[string]bool{}
	for _, r := range protected {
		has[loose.Text(r["sid"])] = true
	}
	var out struct {
		Added   int      `json:"added"`
		Skipped int      `json:"skipped"`
		Errors  []string `json:"errors"`
	}
	out.Errors = []string{}
	for _, g := range guests {
		kind := map[string]string{"qemu": "vm", "lxc": "ct"}[loose.Text(g["type"])]
		if kind == "" || g["template"] == 1.0 {
			continue
		}
		sid := kind + ":" + pveform.Field(g, "vmid")
		if has[sid] {
			out.Skipped++
			continue
		}
		f := proxmox.Form{{"sid", sid}}
		if state := auto["state"]; loose.Truthy(state) {
			f.Add("state", pveform.Text(state))
		} else {
			f.Add("state", "started")
		}
		given(&f, auto, "group")
		for _, name := range []string{"max_restart", "max_relocate"} {
			if auto.Has(name) {
				f.Add(name, pveform.Text(auto[name]))
			}
		}
		given(&f, auto, "comment")
		if _, err := c.Proxmox.PVE(c.Context(), conn, proxmox.Request{Method: "POST", Path: "/cluster/ha/resources", Body: f}); err != nil {
			out.Errors = append(out.Errors, sid+": "+err.Error())
		} else {
			out.Added++
		}
		if out.Added > 0 {
			time.Sleep(pause)
		}
	}
	return c.JSON(http.StatusOK, data{Data: out})
}
