package templates

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
)

type blueprint struct {
	ID          string          `json:"id" db:"id"`
	Tenant      string          `json:"tenantId" db:"tenant_id"`
	Name        string          `json:"name" db:"name"`
	Description *string         `json:"description" db:"description"`
	Image       string          `json:"imageSlug" db:"image_slug"`
	Hardware    json.RawMessage `json:"hardware" db:"hardware"`
	CloudInit   json.RawMessage `json:"cloudInit" db:"cloud_init"`
	Tags        *string         `json:"tags" db:"tags"`
	Public      bool            `json:"isPublic" db:"is_public"`
	Shared      bool            `json:"isShared" db:"is_shared"`
	CreatedBy   *string         `json:"createdBy" db:"created_by"`
	changed
}

const blueprintColumns = `t.id, t.tenant_id, t.name, t.description, t.image_slug, t.hardware, t.cloud_init, t.tags, t.is_public, t.is_shared, t.created_by, t.created_at, t.updated_at`

// shownBlueprint is a blueprint as others may read it.
type shownBlueprint struct {
	blueprint
	Owned  bool    `json:"ownedByCaller"`
	Grants *grants `json:"grants,omitempty"`
}

var blueprintMissing = api.Refuse(http.StatusNotFound, "Blueprint not found")

// withoutPassword takes the password out of stored cloud-init settings. Older
// rows can still have one.
func withoutPassword(cloudInit json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(cloudInit, &fields) != nil || fields["cipassword"] == nil {
		return cloudInit
	}
	delete(fields, "cipassword")
	out, _ := json.Marshal(fields) // cannot fail, it was just read
	return out
}

func findBlueprints(c *api.Call, vdc, condition string, args ...any) ([]blueprint, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT `+blueprintColumns+` FROM blueprints t WHERE `+visible("blueprint_id")+condition, append([]any{c.Caller.Tenant, vdc}, args...)...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[blueprint])
}

func showBlueprints(c *api.Call, found []blueprint) ([]shownBlueprint, error) {
	all := make([]string, len(found))
	for i, b := range found {
		all[i] = b.ID
	}
	var given map[string]*grants
	if isProvider(c) {
		var err error
		if given, err = loadGrants(c, "blueprint_id", all); err != nil {
			return nil, err
		}
	}
	out := make([]shownBlueprint, len(found))
	for i, b := range found {
		b.CloudInit = withoutPassword(b.CloudInit)
		out[i] = shownBlueprint{b, b.Tenant == c.Caller.Tenant, given[b.ID]}
	}
	return out, nil
}

func listBlueprints(c *api.Call) error {
	if err := enter(c, mayView); err != nil {
		return err
	}
	vdc, err := chosenVDC(c)
	if err != nil {
		return err
	}
	found, err := findBlueprints(c, vdc, ` ORDER BY t.created_at DESC`)
	if err != nil {
		return err
	}
	shown, err := showBlueprints(c, found)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{shown})
}

func readBlueprint(c *api.Call) error {
	if err := enter(c, mayView); err != nil {
		return err
	}
	vdc, err := chosenVDC(c)
	if err != nil {
		return err
	}
	found, err := findBlueprints(c, vdc, ` AND t.id = $3`, c.Param("id"))
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return blueprintMissing
	}
	shown, err := showBlueprints(c, found)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{shown[0]})
}

// blueprintInput is what a user can write.
type blueprintInput struct {
	Name        string          `json:"name"`
	Description *string         `json:"description"`
	Image       string          `json:"imageSlug"`
	Hardware    json.RawMessage `json:"hardware"`
	CloudInit   json.RawMessage `json:"cloudInit"`
	Tags        *string         `json:"tags"`
	Public      bool            `json:"isPublic"`
	Shared      *bool           `json:"isShared"`
	Tenants     []string        `json:"grantTenantIds"`
}

func readBlueprintInput(c *api.Call) (blueprintInput, error) {
	var in blueprintInput
	body, err := check(c, blueprintForm)
	if err != nil {
		return in, err
	}
	if cloudInit, ok := body["cloudInit"].(map[string]any); ok && cloudInit["customFile"] == nil {
		delete(cloudInit, "customFile")
	}
	raw, err := json.Marshal(body)
	if err == nil {
		err = json.Unmarshal(raw, &in)
	}
	if string(in.CloudInit) == "null" {
		in.CloudInit = nil
	}
	// Sharing is up to the provider. A tenant's blueprint stays its own.
	if !isProvider(c) {
		in.Shared, in.Tenants = nil, nil
	}
	return in, err
}

func addBlueprint(c *api.Call) error {
	if err := enter(c, mayCreate); err != nil {
		return err
	}
	in, err := readBlueprintInput(c)
	if err != nil {
		return err
	}
	var b blueprint
	err = c.Tx(func(tx pgx.Tx) error {
		at := now()
		rows, err := tx.Query(c.Context(), `INSERT INTO blueprints AS t (id, tenant_id, name, description, image_slug, hardware, cloud_init, tags, is_public, is_shared, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12) RETURNING `+blueprintColumns,
			ids.CUID(), c.Caller.Tenant, in.Name, in.Description, in.Image, in.Hardware, in.CloudInit, in.Tags, in.Public, in.Shared != nil && *in.Shared, userID(c), at)
		if err != nil {
			return err
		}
		if b, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[blueprint]); err != nil || in.Tenants == nil {
			return err
		}
		return replaceGrants(c.Context(), tx, "blueprint_id", b.ID, in.Tenants, userID(c))
	})
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "create", Category: "templates", ResourceType: "global", ResourceID: b.ID, ResourceName: b.Name, Details: map[string]any{"imageSlug": b.Image}}); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{b})
}

func changeBlueprint(c *api.Call) error {
	if err := enter(c, mayCreate); err != nil {
		return err
	}
	in, err := readBlueprintInput(c)
	if err != nil {
		return err
	}
	var b blueprint
	err = c.Tx(func(tx pgx.Tx) error {
		rows, err := tx.Query(c.Context(), `UPDATE blueprints t SET name = $3, description = $4, image_slug = $5, hardware = $6, cloud_init = $7, tags = $8, is_public = $9, is_shared = coalesce($10, is_shared), updated_at = $11
			WHERE id = $1 AND tenant_id = $2 RETURNING `+blueprintColumns,
			c.Param("id"), c.Caller.Tenant, in.Name, in.Description, in.Image, in.Hardware, in.CloudInit, in.Tags, in.Public, in.Shared, now())
		if err != nil {
			return err
		}
		if b, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[blueprint]); err != nil || in.Tenants == nil {
			return err
		}
		return replaceGrants(c.Context(), tx, "blueprint_id", b.ID, in.Tenants, nil)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return blueprintMissing
	}
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "update", Category: "templates", ResourceType: "global", ResourceID: b.ID, ResourceName: b.Name}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{b})
}

func removeBlueprint(c *api.Call) error {
	if err := enter(c, mayCreate); err != nil {
		return err
	}
	var name string
	err := c.DB.QueryRow(c.Context(), `DELETE FROM blueprints WHERE id = $1 AND tenant_id = $2 RETURNING name`, c.Param("id"), c.Caller.Tenant).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return blueprintMissing
	}
	if err != nil {
		return err
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "delete", Category: "templates", ResourceType: "global", ResourceID: c.Param("id"), ResourceName: name}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"ok": true})
}
