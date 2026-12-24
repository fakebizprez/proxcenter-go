// Package favorites keeps the guests a user has starred, per tenant.
package favorites

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Path is where the routes live.
const Path = "/api/v1/favorites"

// Register adds the routes.
func Register(k *api.Kit) {
	const own = "a user's own preference, without effect on infrastructure or security"
	k.Path(Path, map[string]api.Route{
		"GET":    {Do: list},
		"POST":   {Do: add, NoAudit: own},
		"DELETE": {Do: remove, NoAudit: own},
	})
}

type favorite struct {
	ID         string   `json:"id" db:"id"`
	Tenant     string   `json:"tenant_id" db:"tenant_id"`
	User       string   `json:"user_id" db:"user_id"`
	Key        string   `json:"vm_key" db:"vm_key"`
	Connection string   `json:"connection_id" db:"connection_id"`
	Node       string   `json:"node" db:"node"`
	Type       string   `json:"vm_type" db:"vm_type"`
	VMID       string   `json:"vmid" db:"vmid"`
	Name       *string  `json:"vm_name" db:"vm_name"`
	Created    web.Time `json:"created_at" db:"created_at"`
}

// list answers GET.
func list(c *api.Call) error {
	rows, err := c.DB.Query(c.Context(), `SELECT id, tenant_id, user_id, vm_key, connection_id, node, vm_type, vmid, vm_name, created_at
		FROM favorites WHERE user_id = $1 AND tenant_id = $2 ORDER BY created_at DESC`, c.Caller.Email, c.Caller.Tenant)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByName[favorite])
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		Data  []favorite `json:"data"`
		Count int        `json:"count"`
	}{found, len(found)})
}

const alreadyThere = "This VM is already in your favorites"

// add answers POST.
func add(c *api.Call) error {
	var body *struct {
		Connection any `json:"connectionId"`
		Node       any `json:"node"`
		Type       any `json:"vmType"`
		VMID       any `json:"vmid"`
		Name       any `json:"vmName"`
	}
	d := json.NewDecoder(c.R.Body)
	if err := d.Decode(&body); err != nil || body == nil || d.More() {
		// Node answers 500 to a body it cannot read.
		return api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	if empty(body.Connection) || empty(body.Node) || empty(body.Type) || empty(body.VMID) {
		return api.Refuse(http.StatusBadRequest, "connectionId, node, vmType and vmid are required")
	}
	connection, ok1 := body.Connection.(string)
	node, ok2 := body.Node.(string)
	kind, ok3 := body.Type.(string)
	vmid, ok4 := text(body.VMID)
	var name *string
	ok5 := true
	if !empty(body.Name) {
		var s string
		s, ok5 = body.Name.(string)
		name = &s
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return api.Refuse(http.StatusInternalServerError, "connectionId, node, vmType and vmName must be text")
	}

	id, key := newUUID(), connection+":"+node+":"+kind+":"+vmid
	_, err := c.DB.Exec(c.Context(), `INSERT INTO favorites (id, tenant_id, user_id, vm_key, connection_id, node, vm_type, vmid, vm_name, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id, c.Caller.Tenant, c.Caller.Email, key, connection, node, kind, vmid, name, time.Now().UTC().Truncate(time.Millisecond))
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" { // unique violation
		return api.Refuse(http.StatusConflict, alreadyThere)
	}
	if err != nil {
		return err
	}
	type data struct {
		ID  string `json:"id"`
		Key string `json:"vmKey"`
	}
	return c.JSON(http.StatusOK, struct {
		Success bool   `json:"success"`
		Data    data   `json:"data"`
		Message string `json:"message"`
	}{true, data{id, key}, "Favorite added"})
}

// remove answers DELETE.
func remove(c *api.Call) error {
	key := c.R.URL.Query().Get("vmKey")
	if key == "" {
		return api.Refuse(http.StatusBadRequest, "vmKey is required")
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM favorites WHERE user_id = $1 AND vm_key = $2 AND tenant_id = $3`, c.Caller.Email, key, c.Caller.Tenant)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return api.Refuse(http.StatusNotFound, "Favorite not found")
	}
	return c.JSON(http.StatusOK, struct {
		Success bool   `json:"success"`
		Message string `json:"message"`
	}{true, "Favorite removed"})
}

// empty tells whether JavaScript would treat the value as false.
func empty(v any) bool { return v == nil || v == "" || v == false || v == 0.0 }

// text writes a VM id the way JavaScript does.
func text(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case float64:
		if v > -1e21 && v < 1e21 {
			return strconv.FormatFloat(v, 'f', -1, 64), true
		}
	}
	return "", false
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
