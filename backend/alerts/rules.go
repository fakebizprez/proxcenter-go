package alerts

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const rules = "/api/v1/alert-rules"

type object = map[string]any

// What a rule can be made of. The page shows these lists.
var (
	metrics = map[string]object{
		"cpu":          {"label": "CPU (%)", "unit": "%", "min": 0, "max": 100},
		"memory":       {"label": "RAM (%)", "unit": "%", "min": 0, "max": 100},
		"disk":         {"label": "Disk (%)", "unit": "%", "min": 0, "max": 100},
		"uptime":       {"label": "Uptime (days)", "unit": "days", "min": 0, "max": nil},
		"node_offline": {"label": "Node offline", "unit": "", "min": 0, "max": 1},
		"vm_stopped":   {"label": "VM stopped", "unit": "", "min": 0, "max": 1},
	}
	operators = map[string]object{
		"gt":  {"label": ">", "description": "greater than"},
		"gte": {"label": ">=", "description": "greater than or equal to"},
		"lt":  {"label": "<", "description": "less than"},
		"lte": {"label": "<=", "description": "less than or equal to"},
		"eq":  {"label": "=", "description": "equal to"},
		"neq": {"label": "!=", "description": "not equal to"},
	}
	severities = []string{"info", "warning", "critical"}
	scopes     = map[string]object{
		"all": {"label": "All"}, "connection": {"label": "Specific connection"}, "node": {"label": "Specific node"}, "vm": {"label": "Specific VM"},
	}
)

type rule struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Description   *string  `json:"description"`
	Enabled       bool     `json:"enabled"`
	Metric        string   `json:"metric"`
	MetricLabel   any      `json:"metricLabel,omitempty" db:"-"`
	Operator      string   `json:"operator"`
	OperatorLabel any      `json:"operatorLabel,omitempty" db:"-"`
	Threshold     float64  `json:"threshold"`
	Duration      int      `json:"duration"`
	Severity      string   `json:"severity"`
	ScopeType     string   `json:"scopeType"`
	ScopeTarget   *string  `json:"scopeTarget"`
	Created       web.Time `json:"createdAt"`
	Updated       web.Time `json:"updatedAt"`
}

func queryRules(c *api.Call, rest string, args ...any) ([]rule, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT id, name, description, enabled, metric, operator, threshold, duration, severity, scope_type, scope_target, created_at, updated_at
		FROM alert_rules WHERE tenant_id = $1 `+rest, append([]any{c.Caller.Tenant}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("read the alert rules: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[rule])
	if err != nil {
		return nil, fmt.Errorf("read the alert rules: %w", err)
	}
	return found, nil
}

func listRules(c *api.Call) error {
	if err := c.CanGlobally(view); err != nil {
		return err
	}
	found, err := queryRules(c, `ORDER BY created_at DESC`)
	if err != nil {
		return err
	}
	label := func(from map[string]object, key string) any {
		if known, ok := from[key]; ok {
			return known["label"]
		}
		return key
	}
	for i, r := range found {
		found[i].MetricLabel, found[i].OperatorLabel = label(metrics, r.Metric), label(operators, r.Operator)
	}
	return c.JSON(http.StatusOK, object{"data": found, "meta": object{"metrics": metrics, "operators": operators, "severities": severities, "scopeTypes": scopes}})
}

var errNoRule = api.Refuse(http.StatusNotFound, "Rule not found")

func readRule(c *api.Call) error {
	if err := c.CanGlobally(view); err != nil {
		return err
	}
	found, err := queryRules(c, `AND id = $2`, c.Param("id"))
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return errNoRule
	}
	return c.JSON(http.StatusOK, object{"data": found[0]})
}

func body(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	return o, nil
}

// readForm reads a rule as a client sends it. Node checks few types, and fails
// with 500 where a value is not the text it takes it for.
func readForm(c *api.Call, o loose.Object) (r rule, err error) {
	trimmed := func(key string) *string {
		if o[key] == nil || err != nil {
			return nil
		}
		s, isText := o[key].(string)
		if !isText {
			err = api.Refuse(http.StatusInternalServerError, key+" must be text")
			return nil
		}
		if s = schema.Trim(s); s == "" {
			return nil
		}
		return &s
	}
	refuse := func(what string) (rule, error) { return r, api.Refuse(http.StatusBadRequest, what) }
	name := trimmed("name")
	if err != nil {
		return r, err
	}
	if name == nil {
		return refuse("Name is required")
	}
	r.Name, r.Metric, r.Operator, r.Severity = *name, o.String("metric"), o.String("operator"), o.String("severity")
	if metrics[r.Metric] == nil {
		return refuse("Invalid metric")
	}
	if operators[r.Operator] == nil {
		return refuse("Invalid operator")
	}
	threshold, ok := loose.Numeric(o["threshold"])
	if !ok || math.IsInf(threshold, 0) {
		return refuse("Invalid threshold")
	}
	r.Threshold = threshold
	if !slices.Contains(severities, r.Severity) {
		return refuse("Invalid severity")
	}
	r.Enabled = o["enabled"] != false
	if duration, ok := loose.Numeric(o["duration"]); ok {
		if math.Abs(duration) > math.MaxInt32 {
			return r, api.Refuse(http.StatusInternalServerError, "duration is out of range")
		}
		r.Duration = int(duration)
	}
	r.Description, r.ScopeTarget, r.ScopeType = trimmed("description"), trimmed("scopeTarget"), "all"
	if loose.Truthy(o["scopeType"]) {
		if r.ScopeType, ok = o["scopeType"].(string); !ok && err == nil {
			err = api.Refuse(http.StatusInternalServerError, "scopeType must be text")
		}
	}
	if err == nil && r.ScopeType == "connection" && r.ScopeTarget != nil {
		err = ownConnection(c, *r.ScopeTarget)
	}
	return r, err
}

// ownConnection refuses a connection that is not there for the tenant.
func ownConnection(c *api.Call, id string) error {
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	var exists bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM "Connection" WHERE id = $1)`, id).Scan(&exists); err != nil {
		return fmt.Errorf("find the connection of a rule: %w", err)
	}
	if known, all := infra.Connections(); !exists || !all && !known.Has(id) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return nil
}

func addRule(c *api.Call) error {
	if err := c.CanGlobally(manage); err != nil {
		return err
	}
	o, err := body(c)
	if err != nil {
		return err
	}
	r, err := readForm(c, o)
	if err != nil {
		return err
	}
	id := ids.UUID()
	_, err = c.DB.Exec(c.Context(), `INSERT INTO alert_rules (id, tenant_id, name, description, enabled, metric, operator, threshold, duration, severity, scope_type, scope_target, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)`,
		id, c.Caller.Tenant, r.Name, r.Description, r.Enabled, r.Metric, r.Operator, r.Threshold, r.Duration, r.Severity, r.ScopeType, r.ScopeTarget, now())
	if err != nil {
		return fmt.Errorf("add an alert rule: %w", err)
	}
	return c.JSON(http.StatusCreated, object{"data": object{"id": id}, "message": "Rule created"})
}

func changeRule(c *api.Call) error {
	if err := c.CanGlobally(manage); err != nil {
		return err
	}
	o, err := body(c)
	if err != nil {
		return err
	}
	var id string
	err = c.DB.QueryRow(c.Context(), `SELECT id FROM alert_rules WHERE tenant_id = $1 AND id = $2`, c.Caller.Tenant, c.Param("id")).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNoRule
	}
	if err != nil {
		return fmt.Errorf("read an alert rule: %w", err)
	}
	r, err := readForm(c, o)
	if err != nil {
		return err
	}
	return change(c, "Rule updated", `UPDATE alert_rules SET name = $3, description = $4, enabled = $5, metric = $6, operator = $7, threshold = $8, duration = $9, severity = $10, scope_type = $11, scope_target = $12, updated_at = $13
		WHERE tenant_id = $1 AND id = $2`, r.Name, r.Description, r.Enabled, r.Metric, r.Operator, r.Threshold, r.Duration, r.Severity, r.ScopeType, r.ScopeTarget, now())
}

// change runs a statement about one rule and answers with a message.
func change(c *api.Call, message, statement string, args ...any) error {
	tag, err := c.DB.Exec(c.Context(), statement, append([]any{c.Caller.Tenant, c.Param("id")}, args...)...)
	if err != nil {
		return fmt.Errorf("change an alert rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errNoRule
	}
	return c.JSON(http.StatusOK, object{"message": message})
}

func switchRule(c *api.Call) error {
	if err := c.CanGlobally(manage); err != nil {
		return err
	}
	o, err := body(c)
	if err != nil {
		return err
	}
	on, message := loose.Truthy(o["enabled"]), "Rule disabled"
	if on {
		message = "Rule enabled"
	}
	return change(c, message, `UPDATE alert_rules SET enabled = $3, updated_at = $4 WHERE tenant_id = $1 AND id = $2`, on, now())
}

func removeRule(c *api.Call) error {
	if err := c.CanGlobally(manage); err != nil {
		return err
	}
	return change(c, "Rule deleted", `DELETE FROM alert_rules WHERE tenant_id = $1 AND id = $2`)
}
