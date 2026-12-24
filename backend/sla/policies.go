package sla

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	longestName  = 120
	longestLabel = 128
	mostLabels   = 100
	lowestTarget = 90
	topTarget    = 99.999
)

// errUnavailable is what Node answers without an orchestrator, which is the
// only one to know whether the connection of a guest is measured.
var errUnavailable = code(http.StatusServiceUnavailable, "orchestrator_unavailable")

type guest struct {
	Connection string `json:"connectionId"`
	VMID       int    `json:"vmid"`
}

type policy struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Target    float64  `json:"target"`
	Guests    []guest  `json:"guests"`
	Tags      []string `json:"tags"`
	Pools     []string `json:"pools"`
	Enabled   bool     `json:"enabled"`
	CreatedBy string   `json:"createdBy"`
	Created   web.Time `json:"createdAt"`
	Updated   web.Time `json:"updatedAt"`
}

const policyColumns = ` id, name, target, guests, tags, pools, enabled, created_by, created_at, updated_at `

func scanPolicy(row pgx.Row) (p policy, err error) {
	var stored json.RawMessage
	err = row.Scan(&p.ID, &p.Name, &p.Target, &stored, &p.Tags, &p.Pools, &p.Enabled, &p.CreatedBy, &p.Created, &p.Updated)
	p.Guests = []guest{}
	var list []json.RawMessage
	_ = json.Unmarshal(stored, &list)
	for _, raw := range list {
		var g struct {
			Connection *string `json:"connectionId"`
			VMID       *int    `json:"vmid"`
		}
		if json.Unmarshal(raw, &g) == nil && g.Connection != nil && g.VMID != nil {
			p.Guests = append(p.Guests, guest{*g.Connection, *g.VMID})
		}
	}
	return p, err
}

// policy loads a policy of the tenant.
func (r reach) policy(id string) (p policy, found bool, err error) {
	p, err = scanPolicy(r.DB.QueryRow(r.Context(), `SELECT`+policyColumns+`FROM sla_policies WHERE id = $1 AND tenant_id = $2`, id, r.Caller.Tenant))
	if errors.Is(err, pgx.ErrNoRows) {
		return p, false, nil
	}
	return p, err == nil, err
}

// mayManage refuses a caller who may not manage alerts on all a policy covers.
// Tags and pools reach every connection, and so does a policy without guests,
// because anything may be added to it. Node takes a grant on any one object.
func (r reach) mayManage(p policy) error {
	if len(p.Guests) == 0 || len(p.Tags) > 0 || len(p.Pools) > 0 {
		return r.CanGlobally(manage)
	}
	for _, g := range p.Guests {
		if err := r.Can(manage, authz.Connection(g.Connection)); err != nil {
			return err
		}
	}
	return nil
}

func labels(v any) ([]string, bool) {
	out := []string{}
	if v == nil {
		return out, true
	}
	list, ok := v.([]any)
	if !ok || len(list) > mostLabels {
		return nil, false
	}
	for _, item := range list {
		s, _ := item.(string)
		if s = strings.TrimSpace(s); s == "" || length(s) > longestLabel {
			return nil, false
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, true
}

func guests(v any) ([]guest, bool) {
	out := []guest{}
	if v == nil {
		return out, true
	}
	list, ok := v.([]any)
	if !ok || len(list) > mostRows {
		return nil, false
	}
	seen := map[guest]bool{}
	for _, item := range list {
		o, _ := item.(map[string]any)
		connection, _ := o["connectionId"].(string)
		n, ok := vmid(o["vmid"])
		if !ok || !refShape.MatchString(connection) {
			return nil, false
		}
		if g := (guest{connection, n}); !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, true
}

// newPolicy reads a policy from the body. null is not the same as nothing here.
func (r reach) newPolicy() (p policy, err error) {
	body, err := r.body()
	if err != nil {
		return p, err
	}
	invalid := func(what string) (policy, error) { return p, code(http.StatusBadRequest, "invalid_"+what) }
	null := func(key string) bool { return body.Has(key) && body[key] == nil }
	p.Name = strings.TrimSpace(body.String("name"))
	if p.Name == "" || length(p.Name) > longestName {
		return invalid("name")
	}
	target, ok := body["target"].(float64)
	if p.Target = target; !ok || target < lowestTarget || target > topTarget {
		return invalid("target")
	}
	if p.Guests, ok = guests(body["guests"]); !ok || null("guests") {
		return invalid("guests")
	}
	var ok2 bool
	p.Tags, ok = labels(body["tags"])
	p.Pools, ok2 = labels(body["pools"])
	if !ok || !ok2 || null("tags") || null("pools") {
		return invalid("selector")
	}
	p.Enabled = true
	if body.Has("enabled") {
		if p.Enabled, ok = body["enabled"].(bool); !ok {
			return invalid("body")
		}
	}
	return p, nil
}

// checkPolicy refuses what the caller may not see or manage, and guests that
// are not in the old policy, because nobody can tell whether they are measured.
func (r reach) checkPolicy(p, old policy) error {
	if len(p.Pools) > 0 && !slices.ContainsFunc(r.connections, r.whole) && r.CanGlobally(view) != nil {
		return errGuest
	}
	added := false
	for _, g := range p.Guests {
		if !r.whole(g.Connection) {
			return errGuest
		}
		added = added || !slices.Contains(old.Guests, g)
	}
	if err := r.mayManage(p); err != nil {
		return err
	}
	if added {
		return errUnavailable
	}
	return nil
}

var errTaken = code(http.StatusConflict, "name_taken")

func (r reach) answerPolicy(status int, row pgx.Row) error {
	p, err := scanPolicy(row)
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return errNotFound
	case errors.As(err, &pg) && pg.Code == "23505": // unique violation
		return errTaken
	case err != nil:
		return err
	}
	return r.JSON(status, map[string]policy{"policy": p})
}

func addPolicy(c *api.Call) error {
	r, err := manager(c)
	if err != nil {
		return err
	}
	p, err := r.newPolicy()
	if err != nil {
		return err
	}
	if err := r.checkPolicy(p, policy{}); err != nil {
		return err
	}
	return r.answerPolicy(http.StatusCreated, c.DB.QueryRow(c.Context(), `INSERT INTO sla_policies (id, tenant_id, name, target, guests, tags, pools, enabled, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10) RETURNING`+policyColumns,
		ids.CUID(), c.Caller.Tenant, p.Name, p.Target, p.Guests, p.Tags, p.Pools, p.Enabled, c.Caller.Email, now()))
}

func changePolicy(c *api.Call) error {
	r, err := manager(c)
	if err != nil {
		return err
	}
	id, err := r.rowID()
	if err != nil {
		return err
	}
	p, err := r.newPolicy()
	if err != nil {
		return err
	}
	old, found, err := r.policy(id)
	if err != nil {
		return err
	}
	if !found {
		return errNotFound
	}
	if err := r.mayManage(old); err != nil {
		return err
	}
	if err := r.checkPolicy(p, old); err != nil {
		return err
	}
	return r.answerPolicy(http.StatusOK, c.DB.QueryRow(c.Context(), `UPDATE sla_policies SET name = $3, target = $4, guests = $5, tags = $6, pools = $7, enabled = $8, updated_at = $9
		WHERE id = $1 AND tenant_id = $2 RETURNING`+policyColumns, id, c.Caller.Tenant, p.Name, p.Target, p.Guests, p.Tags, p.Pools, p.Enabled, now()))
}

func removePolicy(c *api.Call) error {
	r, err := manager(c)
	if err != nil {
		return err
	}
	id, err := r.rowID()
	if err != nil {
		return err
	}
	old, found, err := r.policy(id)
	if err != nil {
		return err
	}
	if !found {
		return errNotFound
	}
	if err := r.mayManage(old); err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `DELETE FROM sla_maintenance_windows WHERE scope = 'policy' AND policy_id = $1 AND tenant_id = $2`, id, c.Caller.Tenant); err != nil {
			return err
		}
		gone, err := tx.Exec(c.Context(), `DELETE FROM sla_policies WHERE id = $1 AND tenant_id = $2`, id, c.Caller.Tenant)
		if err == nil && gone.RowsAffected() == 0 {
			return errNotFound // someone else was faster
		}
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"deleted": true})
}
