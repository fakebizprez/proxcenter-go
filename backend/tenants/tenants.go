// Package tenants has the routes the provider manages its tenants and their
// members with.
package tenants

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/rbac"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// Register adds the routes.
func Register(k *api.Kit) {
	registerIdentity(k)
	const path = "/api/v1/tenants"
	added := &audit.Route{Category: "admin", ResourceType: "tenant"}
	one := &audit.Route{Category: "admin", ResourceType: "tenant", ResourceParam: "id"}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: viewer(list), Token: "tenants-list"},
		"POST": {Do: manager(create), Token: "tenant-create", Audit: added},
	})
	k.Path(path+"/{id}", map[string]api.Route{
		"GET":    {Do: viewer(read), Token: "tenant-get"},
		"PUT":    {Do: manager(update), Token: "tenant-update", Audit: one},
		"DELETE": {Do: manager(remove), Token: "tenant-delete", Audit: one},
	})
	k.Path(path+"/{id}/users", map[string]api.Route{
		"GET":    {Do: viewer(members), Token: "tenant-users-list"},
		"POST":   {Do: manager(addMember), Token: "tenant-user-add", Audit: one},
		"DELETE": {Do: manager(removeMember), Token: "tenant-user-remove", Audit: one},
	})
}

func admin(permission string, do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin(permission); err != nil {
			return err
		}
		return do(c)
	}
}

func viewer(do func(*api.Call) error) func(*api.Call) error {
	return admin("admin.tenants.view", do)
}

func manager(do func(*api.Call) error) func(*api.Call) error { return admin("admin.tenants", do) }

type data struct {
	Data any `json:"data"`
}

var (
	success     = map[string]bool{"success": true}
	notFound    = api.Refuse(http.StatusNotFound, "Tenant not found")
	serverError = api.Refuse(http.StatusInternalServerError, "Server error") // Node's answer to a value its database refuses
	notJSON     = api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	slugForm    = regexp.MustCompile(`^[a-z0-9-]+$`)
)

func list(c *api.Call) error {
	all, err := c.Tenants.List(c.Context())
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{all})
}

func read(c *api.Call) error {
	t, err := c.Tenants.Get(c.Context(), c.Param("id"))
	if errors.Is(err, tenant.ErrNotFound) {
		return notFound
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{t})
}

// checkSlug refuses a slug with other characters. A number has the right ones,
// but Node's database then refuses it.
func checkSlug(v any) error {
	switch v := v.(type) {
	case string:
		if slugForm.MatchString(v) {
			return nil
		}
	case float64, bool:
		return serverError
	}
	return api.Refuse(http.StatusBadRequest, "slug must contain only lowercase letters, numbers, and hyphens")
}

// checkRange refuses a range that another tenant has a part of.
func checkRange(c *api.Call, r *tenant.VMIDRange, except string) error {
	if r == nil {
		return nil
	}
	id, name, err := c.Tenants.VMIDConflict(c.Context(), *r, except)
	if err == nil && id != "" {
		err = api.Refuse(http.StatusConflict, fmt.Sprintf(`VMID range overlaps the range of tenant "%s"`, name))
	}
	return err
}

func create(c *api.Call) error {
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return notJSON
	}
	if !loose.Truthy(body["name"]) || !loose.Truthy(body["slug"]) {
		return api.Refuse(http.StatusBadRequest, "name and slug are required")
	}
	if err := checkSlug(body["slug"]); err != nil {
		return err
	}
	model := body.String("operatingModel")
	if body.Has("operatingModel") && model != "iaas" && model != "msp" {
		return api.Refuse(http.StatusBadRequest, "operatingModel must be 'iaas' or 'msp'")
	}
	ids, _, err := tenant.ParseVMIDRange(tenant.Row(body))
	if err != nil {
		return err
	}
	if err := checkRange(c, ids, ""); err != nil {
		return err
	}
	name, ok := body["name"].(string)
	description, isText := body["description"].(string)
	if !ok || !isText && loose.Truthy(body["description"]) {
		return serverError
	}
	var made tenant.Tenant
	err = c.Tx(func(tx pgx.Tx) (err error) {
		made, err = c.Tenants.In(tx).Create(c.Context(), tenant.Draft{
			Slug: body.String("slug"), Name: name, Description: description, CreatedBy: c.Caller.UserID, OperatingModel: model, VMIDs: ids,
			APISelfService: body["apiSelfService"] == true, HideBuiltInCatalog: body["builtInCatalog"] == false,
		})
		if err != nil {
			return err
		}
		if err := syncServiceDesk(c.Context(), tx); err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "tenant.create", Category: "admin", ResourceType: "tenant", ResourceID: made.ID, ResourceName: made.Name})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{made})
}

// changed reads the fields of an update. Null leaves a text as it is.
func changed(body loose.Object) (change tenant.Change, ok bool) {
	ok = true
	for key, target := range map[string]**string{"name": &change.Name, "slug": &change.Slug, "description": &change.Description} {
		s, is := body.Text(key)
		*target, ok = s, ok && is
	}
	for key, target := range map[string]**bool{"enabled": &change.Enabled, "apiSelfService": &change.APISelfService, "builtInCatalog": &change.BuiltInCatalog} {
		if v, is := body[key].(bool); is {
			*target = &v
		} else if key == "enabled" && body.Has(key) {
			ok = false // only a value of another type in the other two is ignored
		}
	}
	return change, ok
}

func update(c *api.Call) error {
	id := c.Param("id")
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return notJSON
	}
	if loose.Truthy(body["slug"]) {
		if err := checkSlug(body["slug"]); err != nil {
			return err
		}
	}
	if id == authz.DefaultTenant && body["enabled"] == false {
		return api.Refuse(http.StatusBadRequest, "Cannot disable the default tenant")
	}
	ids, given, err := tenant.ParseVMIDRange(tenant.Row(body))
	if err != nil {
		return err
	}
	if ids != nil {
		t, err := c.Tenants.Get(c.Context(), id)
		if errors.Is(err, tenant.ErrNotFound) {
			return notFound
		}
		if err != nil {
			return err
		}
		if t.OperatingModel == nil {
			return api.Refuse(http.StatusBadRequest, "A VMID range is not available on the provider tenant")
		}
		if err := checkRange(c, ids, id); err != nil {
			return err
		}
	}
	change, ok := changed(body)
	if !ok {
		return serverError
	}
	change.SetVMIDs, change.VMIDs = given, ids
	var t tenant.Tenant
	err = c.Tx(func(tx pgx.Tx) (err error) {
		if t, err = c.Tenants.In(tx).Update(c.Context(), id, change); err != nil {
			return err
		}
		if body["enabled"] == true { // the service desk reaches it again
			if err := syncServiceDesk(c.Context(), tx); err != nil {
				return err
			}
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "tenant.update", Category: "admin", ResourceType: "tenant", ResourceID: id, ResourceName: t.Name, Details: body})
		return err
	})
	if errors.Is(err, tenant.ErrNotFound) {
		return notFound
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{t})
}

func remove(c *api.Call) error {
	id := c.Param("id")
	if id == authz.DefaultTenant {
		return api.Refuse(http.StatusBadRequest, "Cannot delete the default tenant")
	}
	err := c.Tx(func(tx pgx.Tx) error {
		var vdcs int
		if err := tx.QueryRow(c.Context(), `SELECT count(*) FROM vdcs WHERE tenant_id = $1`, id).Scan(&vdcs); err != nil {
			return err
		}
		if vdcs > 0 {
			return &api.Refusal{Status: http.StatusConflict, Body: map[string]string{
				"error": fmt.Sprintf("This tenant still has %d vDC(s). Delete them first.", vdcs), "code": "TENANT_HAS_VDCS"}}
		}
		gone, err := c.Tenants.In(tx).Delete(c.Context(), id)
		if err != nil {
			return err
		}
		if !gone {
			return notFound
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "tenant.delete", Category: "admin", ResourceType: "tenant", ResourceID: id})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, success)
}

func members(c *api.Call) error {
	found, err := c.Tenants.Members(c.Context(), c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{found})
}

func addMember(c *api.Call) error {
	id := c.Param("id")
	body, err := loose.Read(c.R.Body)
	if err != nil {
		return notJSON
	}
	user := body.String("userId")
	if user == "" {
		return api.Refuse(http.StatusBadRequest, "userId is required")
	}
	if err := checkTokenTarget(c, user); err != nil {
		return err
	}
	var known bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND NOT service_account)`, user).Scan(&known); err != nil {
		return err
	}
	if !known {
		return api.Refuse(http.StatusNotFound, "User not found")
	}
	role := body.String("roleId")
	if role == "" {
		role = "role_tenant_viewer"
		if id == authz.DefaultTenant {
			role = "role_viewer"
		}
	}
	if err := rbac.Check(c, c.DB, rbac.Grant{Role: role, Tenant: id, User: user, Scope: authz.Scope{Type: authz.ScopeInherit}}); err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := c.Tenants.In(tx).AddMember(c.Context(), user, id, loose.Truthy(body["isDefault"])); err != nil {
			return err
		}
		at := now()
		// A super admin needs no role, and a role held already stays the only one.
		_, err := tx.Exec(c.Context(), `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_by, granted_at)
			SELECT $1, $2, $3, 'inherit', $4, nullif($5, ''), $6::timestamp
			WHERE NOT EXISTS (SELECT 1 FROM rbac_user_roles WHERE user_id = $2
				AND (tenant_id = $4 OR role_id = $7 AND (expires_at IS NULL OR expires_at > $6)))`,
			fmt.Sprintf("tenant_add_%s_%s_%d", id, user, at.UnixMilli()), user, role, id, c.Caller.UserID, at, authz.SuperAdminRole)
		if err != nil {
			return err
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "tenant.add_user", Category: "admin", ResourceType: "tenant", ResourceID: id, Details: map[string]any{"addedUserId": user}})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, success)
}

func removeMember(c *api.Call) error {
	id := c.Param("id")
	query, _ := url.ParseQuery(c.R.URL.RawQuery)
	user := query.Get("userId")
	if user == "" { // the web interface sends it in the body
		body, _ := loose.Read(c.R.Body)
		user = body.String("userId")
	}
	if user == "" {
		return api.Refuse(http.StatusBadRequest, "userId is required")
	}
	if err := checkTokenTarget(c, user); err != nil {
		return err
	}
	err := c.Tx(func(tx pgx.Tx) error {
		if err := c.Tenants.In(tx).RemoveMember(c.Context(), user, id); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: "tenant.remove_user", Category: "admin", ResourceType: "tenant", ResourceID: id, Details: map[string]any{"removedUserId": user}})
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, success)
}
