package databases

import (
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

const (
	mayView = "database.view"
	manages = "database.manage"
)

// registerTenant adds the routes for the databases of a virtual datacenter.
func registerTenant(k *api.Kit) {
	const all = "/api/v1/vdcs/{id}/databases"
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "database", ResourceType: "database", ResourceParam: "database", ResourceNameBodyField: "name", Action: action}
	}
	k.Path(all, map[string]api.Route{
		"GET": {Do: sees(listDatabases), Token: "vdc-databases"},
		"POST": {Do: changes("create", createDatabase), Token: "vdc-database-create", Audit: row("create"), Once: &once.Route{Right: manages, Makes: func(_ *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: "database", Name: body.String("name")}
		}}},
	})
	k.Path(all+"/{database}", map[string]api.Route{
		"GET":    {Do: sees(getDatabase), Token: "vdc-database-get"},
		"PATCH":  {Do: changes("update", changeDatabase), Token: "vdc-database-update", Audit: row("update")},
		"DELETE": {Do: changes("delete", inTheirs(deleteDatabase)), Token: "vdc-database-delete", Audit: row("delete")},
	})
	k.Path(all+"/{database}/continue", map[string]api.Route{"POST": {Do: changes("continue", continueWork), Token: "vdc-database-continue", Audit: row("continue")}})
	k.Path(all+"/{database}/backups", map[string]api.Route{
		"GET":    {Do: sees(listBackups), Token: "vdc-database-backups"},
		"POST":   {Do: changes("backup", takeBackup), Token: "vdc-database-backup-create", Audit: row("backup")},
		"DELETE": {Do: changes("delete_backups", inTheirs(removeBackups)), Token: "vdc-database-backups-delete", Audit: row("delete_backups")},
	})
	k.Path(all+"/{database}/password/show", map[string]api.Route{"POST": {Do: changes("password_show", showPassword), Token: "vdc-database-password-show", Audit: row("password_show")}})
	k.Path(all+"/{database}/password/reset", map[string]api.Route{"POST": {Do: changes("password_reset", resetPassword), Token: "vdc-database-password-reset", Audit: row("password_reset")}})
}

// sees lets in who may look at the databases of the virtual datacenter in the path.
func sees(do func(*api.Call, vdc.Place) error) func(*api.Call) error {
	return func(c *api.Call) error {
		v, err := vdc.May(c, mayView, c.Param("id"))
		if err != nil {
			return err
		}
		return do(c, v)
	}
}

// changes lets in who may change databases there. do answers, and returns the database it
// changed, or nil. What the provider does for a tenant is also in the log of the tenant.
func changes(action string, do func(*api.Call, vdc.Place) (*database, error)) func(*api.Call) error {
	return func(c *api.Call) error {
		v, err := vdc.May(c, manages, c.Param("id"))
		if err != nil {
			return err
		}
		d, err := do(c, v)
		if err != nil || d == nil || c.Caller.Tenant == v.Tenant {
			return err
		}
		d.toTheirLog(c, action)
		return nil
	}
}

func listDatabases(c *api.Call, v vdc.Place) error {
	var paid prices
	sees, err := seesPrices(c, v)
	if err == nil && sees {
		paid, err = pricesFor(c.Context(), c.Kit, v.ID)
	}
	if err != nil {
		return err
	}
	of, err := offers(c.Context(), c.Kit, v.ID, paid)
	if err != nil {
		return err
	}
	lets, ahead, err := lookAtOrder(c, v, of)
	if err != nil {
		return err
	}
	all, err := inVDC(v.ID).all(c.Context(), c.DB)
	if err != nil {
		return err
	}
	shown, err := views(c.Context(), c.Kit, v.ID, all)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{struct {
		Offers    []offer     `json:"offers"`
		Databases []view      `json:"databases"`
		LetsIn    []string    `json:"letsIn,omitempty"`
		Order     *orderAhead `json:"order,omitempty"`
	}{of, shown, lets, ahead}})
}

// show answers with a database as whoever looks there reads it, and returns it.
func (w in) show(c *api.Call, status int, id string) (*database, error) {
	d, err := w.one(c.Context(), c.DB, id, "")
	if err != nil {
		return nil, err
	}
	return d, w.answer(c, status, d)
}

// begun answers for a deletion that began. It can be over by now and have taken the row
// away. Then the answer has the database as d is, and not that there is none.
func (w in) begun(c *api.Call, d *database) (*database, error) {
	now, err := w.one(c.Context(), c.DB, d.ID, "")
	if err == errNoDatabase {
		last := *d
		last.gone, now, err = true, &last, nil
	}
	if err != nil {
		return nil, err
	}
	return now, w.answer(c, http.StatusAccepted, now)
}

func (w in) answer(c *api.Call, status int, d *database) error {
	if w == inPlatform(w.id) {
		return answerInside(c, status, d)
	}
	shown, err := views(c.Context(), c.Kit, d.VDC, []*database{d})
	if err != nil {
		return err
	}
	return c.JSON(status, data{shown[0]})
}

func getDatabase(c *api.Call, v vdc.Place) error {
	d, err := inVDC(v.ID).one(c.Context(), c.DB, c.Param("database"), "")
	if err != nil {
		return err
	}
	lets, ahead, err := lookAtChange(c, v, d)
	if err != nil {
		return err
	}
	shown, err := views(c.Context(), c.Kit, v.ID, []*database{d})
	if err != nil {
		return err
	}
	p, err := find(c.Context(), c.DB, d.Platform, "")
	if err == errNoPlatform { // an import took it away
		p, err = &platform{}, nil
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{struct {
		view
		Deletion []string     `json:"deletion"`
		LetsIn   []string     `json:"letsIn,omitempty"`
		Change   *changeAhead `json:"change,omitempty"`
	}{shown[0], d.deletion(shown[0], p.KeepDays), lets, ahead}})
}

func continueWork(c *api.Call, v vdc.Place) (*database, error) {
	d, err := inVDC(v.ID).one(c.Context(), c.DB, c.Param("database"), "")
	if err != nil {
		return nil, err
	}
	if err := goOn(c, d); err != nil {
		return nil, err
	}
	return inVDC(v.ID).show(c, http.StatusAccepted, d.ID)
}
