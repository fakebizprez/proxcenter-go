// Package databases lets tenants order PostgreSQL databases. They run on Kubernetes
// clusters of the provider, with the operator CloudNativePG. See docs/databases.md.
//
//   - platforms.go has the platforms, which are the clusters that serve databases
//   - check.go says what is wrong with a cluster that is to be one
//   - grants.go says how much a virtual datacenter may use, and holds it to that
//   - allowed.go works out who may connect to a database
//   - objects.go writes what a database is in its cluster
//   - images.go has the versions of PostgreSQL
//   - rows.go reads a database from our table, from which all else is made
//   - tenant.go has the routes of a virtual datacenter, and create.go the order of a database
//   - work.go does the work on a database as a run with steps, and room.go looks for nodes
//   - state.go asks a cluster how its databases are, and view.go is what a tenant reads
//   - change.go, restore.go, backups.go and delete.go have what a tenant does with a database,
//     each with its steps
//   - settle.go lets the provider say what became of one that is lost
//   - password.go shows the password to the tenant, and provider.go has what the provider reads
//   - costs.go tells the costs what databases take, and alerts.go looks for what people should know
//
// A tenant learns nothing of the cluster, its nodes, namespaces, storage and bucket.
package databases

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/showback"
)

const (
	looks   = "admin.settings.view"
	settles = "admin.settings.vdcs"
)

// Register adds the routes, the work on databases, their alerts and their meters.
func Register(k *api.Kit) {
	k8sruns.Of(k).Add(kind, k8sruns.Kind{Do: do, Resumes: true, Row: ended})
	alerts.Also(k, "databases", watching(k).findings)
	for _, m := range meters(k) {
		showback.Measure(k, m)
	}
	registerTenant(k)
	const platforms = "/api/v1/admin/database-platforms"
	row := func(param, action string) *audit.Route {
		return &audit.Route{Category: "database", ResourceType: "database_platform", ResourceParam: param, ResourceNameBodyField: "name", Action: action}
	}
	k.Path(platforms, map[string]api.Route{
		"GET": {Do: may(looks, listPlatforms)},
		"POST": {Do: may(settles, createPlatform), Audit: row("", "create"), Once: &once.Route{Right: settles, Makes: func(_ *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: "database platform", Name: body.String("name")}
		}}},
	})
	k.Path(platforms+"/check", map[string]api.Route{"POST": {Do: may(settles, checkPlatform), NoAudit: "It only looks at a cluster and a bucket"}})
	k.Path(platforms+"/{id}", map[string]api.Route{
		"GET":    {Do: may(looks, showPlatform)},
		"PUT":    {Do: may(settles, changePlatform), Audit: row("id", "update")},
		"DELETE": {Do: may(settles, removePlatform), Audit: row("id", "delete")},
	})
	k.Path(platforms+"/{id}/grants/{vdcId}", map[string]api.Route{
		"PUT":    {Do: may(settles, putGrant), Audit: row("id", "grant")},
		"DELETE": {Do: may(settles, removeGrant), Audit: row("id", "revoke")},
	})
	k.Path(platforms+"/{id}/databases", map[string]api.Route{"GET": {Do: may(looks, listOfPlatform)}})
	one := func(action string) *audit.Route {
		return &audit.Route{Category: "database", ResourceType: "database", ResourceParam: "database", ResourceNameBodyField: "name", Action: action}
	}
	k.Path(platforms+"/{id}/databases/{database}", map[string]api.Route{
		"GET":    {Do: may(looks, showInside)},
		"DELETE": {Do: onPlatform("delete", deleteDatabase), Audit: one("delete")},
	})
	k.Path(platforms+"/{id}/databases/{database}/backups", map[string]api.Route{"DELETE": {Do: onPlatform("delete_backups", removeBackups), Audit: one("delete_backups")}})
	k.Path(platforms+"/{id}/databases/{database}/settle", map[string]api.Route{"POST": {Do: may(settles, settle), Audit: one("settle")}})
}

// may lets only an administrator of the provider in. A change also puts the keys of a
// bucket into a cluster, so it takes the right to manage every cluster.
func may(permission string, do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin(permission); err != nil {
			return err
		}
		if permission == settles {
			if err := c.CanGlobally(k8s.Manage); err != nil {
				return err
			}
		}
		return do(c)
	}
}

type data struct {
	Data any `json:"data"`
}

// refuse answers a text for people, a code for programs and what helps to go on.
func refuse(status int, code, text string, more map[string]any) error {
	body := map[string]any{"error": text, "code": code}
	for k, v := range more {
		body[k] = v
	}
	return &api.Refusal{Status: status, Body: body}
}

func wrong(field, text string) error {
	return refuse(http.StatusBadRequest, "INVALID", text, map[string]any{"field": field})
}

// read reads the body of a request.
func read(c *api.Call, to any) error {
	return decode(http.MaxBytesReader(c.W, c.R.Body, 1<<20), to)
}

func decode(from io.Reader, to any) error {
	d := json.NewDecoder(from)
	d.DisallowUnknownFields()
	if err := d.Decode(to); err != nil {
		return wrong("", "The request cannot be read: "+err.Error())
	}
	return nil
}
