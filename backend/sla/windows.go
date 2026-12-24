package sla

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	longestWindow = 31 * 24 * time.Hour
	longestReason = 500
)

type window struct {
	ID         string   `json:"id"`
	Scope      string   `json:"scope"`
	Connection *string  `json:"connectionId"`
	Node       *string  `json:"node"`
	VMID       *int     `json:"vmid"`
	Policy     *string  `json:"policyId"`
	Starts     web.Time `json:"startsAt"`
	Ends       web.Time `json:"endsAt"`
	Reason     string   `json:"reason"`
	CreatedBy  string   `json:"createdBy"`
	Created    web.Time `json:"createdAt"`
}

const windowColumns = ` id, scope, connection_id, node, vmid, policy_id, starts_at, ends_at, reason, created_by, created_at `

// shows reports whether a window is on something the caller may see. One on a
// policy shows to all, as policies do.
func (r reach) shows(w window) bool {
	switch {
	case w.Scope == "policy":
		return true
	case w.Connection == nil:
		return false
	case w.Scope == "node":
		return w.Node != nil && r.node(*w.Connection, *w.Node)
	}
	return slices.Contains(r.connections, *w.Connection)
}

func listWindows(c *api.Call) error {
	r, err := reachOf(c)
	if err != nil {
		return err
	}
	at, ok := page(c.R.URL.Query().Get("page"))
	if !ok {
		return code(http.StatusBadRequest, "invalid_page")
	}
	rows, err := c.DB.Query(c.Context(), `SELECT`+windowColumns+`FROM sla_maintenance_windows WHERE tenant_id = $1 ORDER BY starts_at DESC, id`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[window])
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(w window) bool { return !r.shows(w) })
	from := min((at-1)*pageSize, len(all))
	return c.JSON(http.StatusOK, map[string]any{"data": all[from:min(from+pageSize, len(all))], "total": len(all), "page": at, "pageSize": pageSize})
}

// A time without a zone would be read in the zone of the server.
var zoned = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})$`)

func instant(v any) (web.Time, bool) {
	s, _ := v.(string)
	if !zoned.MatchString(s) {
		return web.Time{}, false
	}
	t, ok := loose.Date(s)
	return web.Time{Time: t}, ok
}

func readWindow(body loose.Object) (w window, err error) {
	w.Scope = body.String("scope")
	if !slices.Contains([]string{"connection", "node", "guest", "policy"}, w.Scope) {
		return w, code(http.StatusBadRequest, "invalid_scope")
	}
	var ok1, ok2 bool
	w.Starts, ok1 = instant(body["startsAt"])
	w.Ends, ok2 = instant(body["endsAt"])
	if long := w.Ends.Sub(w.Starts.Time); !ok1 || !ok2 || long <= 0 || long > longestWindow {
		return w, code(http.StatusBadRequest, "invalid_window")
	}
	w.Reason = strings.TrimSpace(body.String("reason"))
	if w.Reason == "" || length(w.Reason) > longestReason {
		return w, code(http.StatusBadRequest, "invalid_reason")
	}
	if w.Scope == "policy" {
		id := body.String("policyId")
		w.Policy = &id
		if !refShape.MatchString(id) {
			return w, errRef
		}
		return w, nil
	}
	connection := body.String("connectionId")
	w.Connection = &connection
	if !refShape.MatchString(connection) {
		return w, errRef
	}
	switch w.Scope {
	case "node":
		node := body.String("node")
		w.Node = &node
		if !nodeShape.MatchString(node) {
			return w, errRef
		}
	case "guest":
		n, ok := vmid(body["vmid"])
		w.VMID = &n
		if !ok {
			return w, errRef
		}
	}
	return w, nil
}

// checkTarget refuses a window on something the caller may not see, or on which
// they may not manage alerts.
func (r reach) checkTarget(w window) error {
	switch w.Scope {
	case "policy":
		p, found, err := r.policy(*w.Policy)
		if err != nil {
			return err
		}
		if !found {
			return errTarget
		}
		return r.mayManage(p)
	case "node":
		if !r.node(*w.Connection, *w.Node) {
			return errTarget
		}
		return r.Can(manage, authz.Node(*w.Connection, *w.Node))
	case "guest":
		if !r.whole(*w.Connection) {
			return errGuest
		}
	default:
		if !r.whole(*w.Connection) {
			return errTarget
		}
	}
	return r.Can(manage, authz.Connection(*w.Connection))
}

// newWindow reads a window from the body.
func (r reach) newWindow() (window, error) {
	body, err := r.body()
	if err != nil {
		return window{}, err
	}
	return readWindow(body)
}

func (r reach) answer(status int, row pgx.Row) error {
	var w window
	err := row.Scan(&w.ID, &w.Scope, &w.Connection, &w.Node, &w.VMID, &w.Policy, &w.Starts, &w.Ends, &w.Reason, &w.CreatedBy, &w.Created)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	return r.JSON(status, map[string]window{"window": w})
}

func addWindow(c *api.Call) error {
	r, err := manager(c)
	if err != nil {
		return err
	}
	w, err := r.newWindow()
	if err != nil {
		return err
	}
	if err := r.checkTarget(w); err != nil {
		return err
	}
	return r.answer(http.StatusCreated, c.DB.QueryRow(c.Context(), `INSERT INTO sla_maintenance_windows (id, tenant_id, scope, connection_id, node, vmid, policy_id, starts_at, ends_at, reason, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING`+windowColumns,
		ids.CUID(), c.Caller.Tenant, w.Scope, w.Connection, w.Node, w.VMID, w.Policy, w.Starts.Time, w.Ends.Time, w.Reason, c.Caller.Email, now()))
}

// existing loads the window of the path, which the caller must see and be able
// to manage.
func (r reach) existing(id string) error {
	rows, err := r.DB.Query(r.Context(), `SELECT`+windowColumns+`FROM sla_maintenance_windows WHERE id = $1 AND tenant_id = $2`, id, r.Caller.Tenant)
	if err != nil {
		return err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[window])
	if err != nil {
		return err
	}
	if len(found) == 0 || !r.shows(found[0]) {
		return errNotFound
	}
	err = r.checkTarget(found[0])
	if err == errTarget && found[0].Scope == "policy" {
		return r.CanGlobally(manage) // the policy is gone
	}
	return err
}

func changeWindow(c *api.Call) error {
	r, err := manager(c)
	if err != nil {
		return err
	}
	id, err := r.rowID()
	if err != nil {
		return err
	}
	w, err := r.newWindow()
	if err != nil {
		return err
	}
	if err := r.existing(id); err != nil {
		return err
	}
	if err := r.checkTarget(w); err != nil {
		return err
	}
	return r.answer(http.StatusOK, c.DB.QueryRow(c.Context(), `UPDATE sla_maintenance_windows SET scope = $3, connection_id = $4, node = $5, vmid = $6, policy_id = $7, starts_at = $8, ends_at = $9, reason = $10
		WHERE id = $1 AND tenant_id = $2 RETURNING`+windowColumns,
		id, c.Caller.Tenant, w.Scope, w.Connection, w.Node, w.VMID, w.Policy, w.Starts.Time, w.Ends.Time, w.Reason))
}

func removeWindow(c *api.Call) error {
	r, err := manager(c)
	if err != nil {
		return err
	}
	id, err := r.rowID()
	if err != nil {
		return err
	}
	if err := r.existing(id); err != nil {
		return err
	}
	gone, err := c.DB.Exec(c.Context(), `DELETE FROM sla_maintenance_windows WHERE id = $1 AND tenant_id = $2`, id, c.Caller.Tenant)
	if err != nil {
		return err
	}
	if gone.RowsAffected() == 0 {
		return errNotFound // someone else was faster
	}
	return c.JSON(http.StatusOK, map[string]bool{"deleted": true})
}
