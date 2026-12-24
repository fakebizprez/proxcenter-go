// Package favorites keeps the guests a user has starred, per tenant.
package favorites

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fakebizprez/proxcenter-go/backend/session"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Path is where the routes live.
const Path = "/api/v1/favorites"

// Handler serves the routes.
type Handler struct {
	DB  *pgxpool.Pool
	Log *slog.Logger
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

// List answers GET.
func (h *Handler) List(w http.ResponseWriter, r *http.Request, u session.User) {
	rows, err := h.DB.Query(r.Context(), `SELECT id, tenant_id, user_id, vm_key, connection_id, node, vm_type, vmid, vm_name, created_at
		FROM favorites WHERE user_id = $1 AND tenant_id = $2 ORDER BY created_at DESC`, u.Email, u.Tenant)
	if err != nil {
		web.ServerError(w, r, h.Log, err)
		return
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByName[favorite])
	if err != nil {
		web.ServerError(w, r, h.Log, err)
		return
	}
	web.JSON(w, http.StatusOK, struct {
		Data  []favorite `json:"data"`
		Count int        `json:"count"`
	}{found, len(found)})
}

const alreadyThere = "This VM is already in your favorites"

// Add answers POST.
func (h *Handler) Add(w http.ResponseWriter, r *http.Request, u session.User) {
	var body *struct {
		Connection any `json:"connectionId"`
		Node       any `json:"node"`
		Type       any `json:"vmType"`
		VMID       any `json:"vmid"`
		Name       any `json:"vmName"`
	}
	d := json.NewDecoder(r.Body)
	if err := d.Decode(&body); err != nil || body == nil || d.More() {
		// Node answers 500 to a body it cannot read.
		web.Fail(w, http.StatusInternalServerError, "The request body is not a JSON object")
		return
	}
	if empty(body.Connection) || empty(body.Node) || empty(body.Type) || empty(body.VMID) {
		web.Fail(w, http.StatusBadRequest, "connectionId, node, vmType and vmid are required")
		return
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
		web.Fail(w, http.StatusInternalServerError, "connectionId, node, vmType and vmName must be text")
		return
	}

	id, key := newUUID(), connection+":"+node+":"+kind+":"+vmid
	_, err := h.DB.Exec(r.Context(), `INSERT INTO favorites (id, tenant_id, user_id, vm_key, connection_id, node, vm_type, vmid, vm_name, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		id, u.Tenant, u.Email, key, connection, node, kind, vmid, name, time.Now().UTC().Truncate(time.Millisecond))
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" { // unique violation
		web.Fail(w, http.StatusConflict, alreadyThere)
		return
	}
	if err != nil {
		web.ServerError(w, r, h.Log, err)
		return
	}
	type data struct {
		ID  string `json:"id"`
		Key string `json:"vmKey"`
	}
	web.JSON(w, http.StatusOK, struct {
		Success bool   `json:"success"`
		Data    data   `json:"data"`
		Message string `json:"message"`
	}{true, data{id, key}, "Favorite added"})
}

// Remove answers DELETE.
func (h *Handler) Remove(w http.ResponseWriter, r *http.Request, u session.User) {
	key := r.URL.Query().Get("vmKey")
	if key == "" {
		web.Fail(w, http.StatusBadRequest, "vmKey is required")
		return
	}
	tag, err := h.DB.Exec(r.Context(), `DELETE FROM favorites WHERE user_id = $1 AND vm_key = $2 AND tenant_id = $3`, u.Email, key, u.Tenant)
	if err != nil {
		web.ServerError(w, r, h.Log, err)
		return
	}
	if tag.RowsAffected() == 0 {
		web.Fail(w, http.StatusNotFound, "Favorite not found")
		return
	}
	web.JSON(w, http.StatusOK, struct {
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
