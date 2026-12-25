// Package templates has the images and blueprints guests are deployed from, the
// catalog of cloud images, and the list of deployments. Ported from
// legacy/frontend/src/lib/templates and its routes.
//
// Intended differences from Node:
//
//   - What belongs to a whole tenant (images, blueprints, the catalog) needs a
//     grant over the whole tenant. Node lets in a grant on any single object.
//   - Probing a storage and reading hints check the permission on the cluster
//     that is read, and a deployment is shown and removed only by someone with
//     the permission on its node.
//   - A blueprint or an image is stored together with its grants. Node keeps the
//     first when the second fails.
//   - Lookups that fail refuse. Node shows a shorter list.
//   - A deployment needs vm.create on the guest it makes, and vm.start when it
//     starts it. Saving a blueprint with it needs vm.create over the whole tenant.
//   - An image on a storage counts against a limit with its own size when the disk
//     asked for is smaller, because the disk starts as a copy of it.
//   - What a deployment reserves counts until its disk has grown, and an address
//     stays with a guest that was made or may have been.
//   - An ISO deployment without a storage for the ISO leaves no record. Node leaves
//     one that stays pending.
package templates

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	mayView   = "vm.view"
	mayCreate = "vm.create"
)

// Register adds the routes and the daily refresh of the catalog.
func Register(k *api.Kit) {
	const path = "/api/v1/templates"
	row := func(resource, param string) *audit.Route {
		return &audit.Route{Category: "templates", ResourceType: resource, ResourceParam: param}
	}
	k.Path(path+"/blueprints", map[string]api.Route{
		"GET":  {Do: listBlueprints, Token: "templates-blueprints"},
		"POST": {Do: addBlueprint, Audit: row("blueprint", "")},
	})
	k.Path(path+"/blueprints/{id}", map[string]api.Route{
		"GET":    {Do: readBlueprint, Token: "templates-blueprint-get"},
		"PUT":    {Do: changeBlueprint, Audit: row("blueprint", "id")},
		"DELETE": {Do: removeBlueprint, Audit: row("blueprint", "id")},
	})
	k.Path(path+"/custom-images", map[string]api.Route{
		"GET":  {Do: listImages},
		"POST": {Do: addImage, Audit: row("custom_image", "")},
	})
	k.Path(path+"/custom-images/{id}", map[string]api.Route{
		"GET":    {Do: readImage},
		"PUT":    {Do: changeImage, Audit: row("custom_image", "id")},
		"DELETE": {Do: removeImage, Audit: row("custom_image", "id")},
	})
	k.Path(path+"/catalog", map[string]api.Route{"GET": {Do: showCatalog, Token: "templates-catalog"}})
	k.Path(path+"/catalog/refresh", map[string]api.Route{"POST": {Do: refreshNow, Audit: &audit.Route{Category: "templates", ResourceType: "catalog", Action: "sync"}}})
	k.Path(path+"/catalog/settings", map[string]api.Route{"PUT": {Do: changeSettings, Audit: &audit.Route{Category: "templates", ResourceType: "image_catalog", Action: "update"}}})
	k.Path(path+"/check-image", map[string]api.Route{"GET": {Do: checkImage}})
	k.Path(path+"/hardware-hints", map[string]api.Route{"GET": {Do: hardwareHints}})
	k.Path(path+"/network-options", map[string]api.Route{"GET": {Do: networkOptions}})
	k.Path(path+"/deploy", map[string]api.Route{"POST": {Do: deploy, Token: "template-deploy", Audit: &audit.Route{Category: "templates", ResourceType: "template", Action: "create"},
		Once: &once.Route{Right: mayCreate, Makes: func(_ *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: "guest", ID: loose.Text(body["vmid"]), Name: body.String("vmName"), Connection: body.String("connectionId"), Node: body.String("node")}
		}}}})
	k.Path(path+"/deployments", map[string]api.Route{"GET": {Do: listDeployments}})
	k.Path(path+"/deployments/{id}", map[string]api.Route{
		"GET":    {Do: readDeployment, Token: "template-deployment-get"},
		"DELETE": {Do: removeDeployment, Audit: row("deployment", "id")},
	})
	k.Background(refreshDaily(k))
}

type data struct {
	Data any `json:"data"`
}

// enter checks a permission over the whole tenant.
func enter(c *api.Call, permission string) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	return c.Tenants.CheckTenant(c.Context(), c.TenantCaller())
}

func isProvider(c *api.Call) bool { return c.Caller.Tenant == authz.DefaultTenant }

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func userID(c *api.Call) *string {
	if c.Caller.UserID == "" {
		return nil
	}
	return &c.Caller.UserID
}

// check reads a body and checks it. what is wrong is told by field, as zod's
// flatten does.
func check(c *api.Call, form schema.Type) (map[string]any, error) {
	body, err := readJSON(c)
	if err != nil {
		return nil, err
	}
	v, issues := form.Parse(body)
	if len(issues) == 0 {
		return v.(map[string]any), nil
	}
	all, fields := []string{}, map[string][]string{}
	for _, i := range issues {
		message := i["message"].(string)
		if path := i["path"].([]any); len(path) > 0 {
			name := path[0].(string)
			fields[name] = append(fields[name], message)
		} else {
			all = append(all, message)
		}
	}
	return nil, &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{
		"error": "Invalid input", "details": map[string]any{"formErrors": all, "fieldErrors": fields}}}
}

// grants are the tenants and vDCs that may use an entry of the provider.
type grants struct {
	Tenants []string `json:"tenantIds"`
	VDCs    []string `json:"vdcIds"`
}

// loadGrants returns the grants of images or blueprints by id. column is
// image_id or blueprint_id.
func loadGrants(c *api.Call, column string, entries []string) (map[string]*grants, error) {
	out := map[string]*grants{}
	for _, id := range entries {
		out[id] = &grants{[]string{}, []string{}}
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+column+`, grantee_tenant_id, vdc_id FROM catalog_grants WHERE `+column+` = ANY($1)`, entries)
	if err != nil {
		return nil, err
	}
	var (
		id          string
		tenant, vdc *string
	)
	_, err = pgx.ForEachRow(rows, []any{&id, &tenant, &vdc}, func() error {
		if tenant != nil {
			out[id].Tenants = append(out[id].Tenants, *tenant)
		}
		if vdc != nil {
			out[id].VDCs = append(out[id].VDCs, *vdc)
		}
		return nil
	})
	return out, err
}

// replaceGrants gives an entry of the provider to exactly these tenants. The
// vDCs it is given to stay.
func replaceGrants(ctx context.Context, tx pgx.Tx, column, entry string, tenants []string, by *string) error {
	var wanted []string
	for _, id := range tenants {
		if id != authz.DefaultTenant && !slices.Contains(wanted, id) {
			wanted = append(wanted, id)
		}
	}
	rows, err := tx.Query(ctx, `SELECT id FROM tenants WHERE id = ANY($1)`, wanted)
	if err != nil {
		return err
	}
	known, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var missing []string
	for _, id := range wanted {
		if !slices.Contains(known, id) {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		return api.Refuse(http.StatusInternalServerError, "Unknown tenant: "+strings.Join(missing, ", "))
	}
	if _, err := tx.Exec(ctx, `DELETE FROM catalog_grants WHERE `+column+` = $1 AND grantee_tenant_id IS NOT NULL`, entry); err != nil {
		return err
	}
	for _, id := range wanted {
		if _, err := tx.Exec(ctx, `INSERT INTO catalog_grants (id, `+column+`, grantee_tenant_id, created_by, created_at) VALUES ($1, $2, $3, $4, $5)`,
			ids.CUID(), entry, id, by, now()); err != nil {
			return err
		}
	}
	return nil
}

// visible is the condition for the images or blueprints a tenant may use: its
// own, those of the provider for everyone, and those granted to it or to one of
// its vDCs. $1 is the tenant, $2 the vDC that counts, or "" for all.
func visible(column string) string {
	return `(t.tenant_id = $1 OR ($1 <> 'default' AND t.tenant_id = 'default' AND (t.is_shared OR EXISTS (
		SELECT 1 FROM catalog_grants g WHERE g.` + column + ` = t.id AND (g.grantee_tenant_id = $1
			OR g.vdc_id IN (SELECT id FROM vdcs WHERE CASE WHEN $2 <> '' THEN id = $2 ELSE tenant_id = $1 AND enabled END))))))`
}

// chosenVDC is the vDC the user looks at, or "" for all of the tenant.
func chosenVDC(c *api.Call) (string, error) {
	id := tenant.Chosen(c.R)
	if id == "" || isProvider(c) {
		return "", nil
	}
	var found string
	err := c.DB.QueryRow(c.Context(), `SELECT id FROM vdcs WHERE id = $1 AND tenant_id = $2 AND enabled`, id, c.Caller.Tenant).Scan(&found)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return found, err
}

// changed is the time of a row that has one.
type changed struct {
	Created web.Time `json:"createdAt" db:"created_at"`
	Updated web.Time `json:"updatedAt" db:"updated_at"`
}
