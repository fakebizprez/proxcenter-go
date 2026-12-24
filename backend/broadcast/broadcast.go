// Package broadcast has the banners a super admin of the provider shows to all
// users, to tenants or to roles.
package broadcast

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	k.Path("/api/v1/settings/broadcast", map[string]api.Route{
		"GET":  {Do: list},
		"POST": {Do: create, Audit: &audit.Route{Category: "settings", ResourceType: "broadcast"}},
	})
	one := &audit.Route{Category: "settings", ResourceType: "broadcast", ResourceParam: "id"}
	k.Path("/api/v1/settings/broadcast/{id}", map[string]api.Route{
		"PUT":    {Do: update, Audit: one},
		"DELETE": {Do: remove, Audit: one},
	})
	k.Path("/api/v1/broadcasts/active", map[string]api.Route{"GET": {Do: active}})
}

const columns = `id, message, bg_color, fg_color, dismissible, enabled, starts_at, ends_at, target_kind, target_ids, created_by, created_at, updated_at`

type banner struct {
	ID          string          `json:"id" db:"id"`
	Message     string          `json:"message" db:"message"`
	Background  string          `json:"bgColor" db:"bg_color"`
	Foreground  string          `json:"fgColor" db:"fg_color"`
	Dismissible bool            `json:"dismissible" db:"dismissible"`
	Enabled     bool            `json:"enabled" db:"enabled"`
	Starts      *web.Time       `json:"startsAt" db:"starts_at"`
	Ends        *web.Time       `json:"endsAt" db:"ends_at"`
	Kind        string          `json:"targetKind" db:"target_kind"`
	Targets     json.RawMessage `json:"targetIds" db:"target_ids"`
	CreatedBy   *string         `json:"createdBy" db:"created_by"`
	Created     web.Time        `json:"createdAt" db:"created_at"`
	Updated     web.Time        `json:"updatedAt" db:"updated_at"`
}

// input is what an admin can write.
type input struct {
	Message     string     `json:"message"`
	Background  string     `json:"bgColor"`
	Foreground  string     `json:"fgColor"`
	Dismissible bool       `json:"dismissible"`
	Enabled     bool       `json:"enabled"`
	Starts      *time.Time `json:"startsAt"`
	Ends        *time.Time `json:"endsAt"`
	Kind        string     `json:"targetKind"`
	Targets     []string   `json:"targetIds"`
}

var color = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// form checks a banner.
var form = func() schema.Type {
	hex := func(name string) schema.Field {
		return schema.Field{Name: name, Type: schema.String().Pattern("/^#[0-9a-fA-F]{6}$/", color.MatchString, name+" must be #rrggbb")}
	}
	date := schema.OptionalDate().Refine(func(v any) bool { _, ok := parseDate(v); return ok }, "Invalid date").
		Transform(func(v any) any { at, _ := parseDate(v); return at })
	return schema.Object(
		schema.Field{Name: "message", Type: schema.String().Trim().
			Refine(func(v any) bool { return v != "" }, "message is required").
			Refine(func(v any) bool { return settings.Len(v.(string)) <= 500 }, "message is too long")},
		hex("bgColor"), hex("fgColor"),
		schema.Field{Name: "dismissible", Type: schema.Bool().Default(true)},
		schema.Field{Name: "enabled", Type: schema.Bool().Default(true)},
		schema.Field{Name: "startsAt", Type: date}, schema.Field{Name: "endsAt", Type: date},
		schema.Field{Name: "targetKind", Type: schema.Enum("all", "tenants", "roles")},
		schema.Field{Name: "targetIds", Type: schema.List(schema.String().Min(1)).Default([]any{})},
	).Refine(func(v any) bool {
		b := v.(map[string]any)
		return b["targetKind"] == "all" || len(b["targetIds"].([]any)) > 0
	}, "targetIds is required for this target", "targetIds").Refine(func(v any) bool {
		b := v.(map[string]any)
		from, _ := b["startsAt"].(*web.Time)
		to, _ := b["endsAt"].(*web.Time)
		return from == nil || to == nil || to.After(from.Time)
	}, "endsAt must be after startsAt", "endsAt").Transform(func(v any) any {
		if b := v.(map[string]any); b["targetKind"] == "all" {
			b["targetIds"] = []any{}
		}
		return v
	})
}()

// parseDate reads a date in the ISO forms JavaScript has. Without a zone, a
// date alone is UTC and a time is local. As in Node, a day must be the same
// one in UTC, so that no date silently becomes another.
func parseDate(v any) (*web.Time, bool) {
	s, _ := v.(string)
	if s == "" {
		return nil, true
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04Z07:00", "2006-01-02", "2006-01", "2006", "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		zone := time.UTC
		if strings.HasSuffix(layout, ":05") || strings.HasSuffix(layout, ":04") {
			zone = time.Local
		}
		at, err := time.ParseInLocation(layout, s, zone)
		if err != nil {
			continue
		}
		at = at.UTC().Truncate(time.Millisecond)
		return &web.Time{Time: at}, len(layout) < len("2006-01-02") || at.Format("2006-01-02") == s[:10]
	}
	return nil, false
}

func read(c *api.Call) (input, error) {
	var in input
	body, err := settings.Body(c)
	if err != nil {
		return in, api.Refuse(http.StatusBadRequest, "Invalid input")
	}
	issues, err := form.Decode(body, &in)
	if len(issues) > 0 {
		err = &api.Refusal{Status: http.StatusBadRequest, Body: struct {
			Error  string         `json:"error"`
			Issues []schema.Issue `json:"issues"`
		}{"Invalid input", issues}}
	}
	return in, err
}

func list(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	banners, err := query(c, `SELECT `+columns+` FROM broadcast_messages ORDER BY created_at`)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		Data []banner `json:"data"`
	}{banners})
}

func query(c *api.Call, sql string, args ...any) ([]banner, error) {
	rows, err := c.DB.Query(c.Context(), sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[banner])
}

// save runs a statement that returns a banner, and logs the change with it.
func save(c *api.Call, action, sql string, args ...any) (banner, error) {
	var saved banner
	err := c.Tx(func(tx pgx.Tx) error {
		rows, err := tx.Query(c.Context(), sql, args...)
		if err != nil {
			return err
		}
		if saved, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[banner]); errors.Is(err, pgx.ErrNoRows) {
			return api.Refuse(http.StatusNotFound, "Not found")
		} else if err != nil {
			return err
		}
		e := audit.Entry{Action: action, Category: "settings", ResourceType: "broadcast_message", ResourceID: saved.ID}
		if action != "delete" {
			e.ResourceName = first(saved.Message, 80)
			e.Details = map[string]any{"targetKind": saved.Kind, "enabled": saved.Enabled}
		}
		_, err = c.Audit.RecordTx(c.Context(), tx, e)
		return err
	})
	return saved, err
}

// first returns the first n UTF-16 units, as slice does in JavaScript.
func first(s string, n int) string {
	units := utf16.Encode([]rune(s))
	return string(utf16.Decode(units[:min(n, len(units))]))
}

func create(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	in, err := read(c)
	if err != nil {
		return err
	}
	saved, err := save(c, "create", `INSERT INTO broadcast_messages (message, bg_color, fg_color, dismissible, enabled, starts_at, ends_at, target_kind, target_ids, updated_at, id, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $10) RETURNING `+columns, append(in.values(), settings.NewCUID(), c.Caller.UserID)...)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, saved)
}

func (in input) values() []any {
	return []any{in.Message, in.Background, in.Foreground, in.Dismissible, in.Enabled, in.Starts, in.Ends, in.Kind, in.Targets, time.Now().UTC().Truncate(time.Millisecond)}
}

func update(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	in, err := read(c)
	if err != nil {
		return err
	}
	saved, err := save(c, "update", `UPDATE broadcast_messages SET message = $1, bg_color = $2, fg_color = $3, dismissible = $4, enabled = $5, starts_at = $6, ends_at = $7,
		target_kind = $8, target_ids = $9, updated_at = $10 WHERE id = $11 RETURNING `+columns, append(in.values(), c.Param("id"))...)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, saved)
}

func remove(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	if _, err := save(c, "delete", `DELETE FROM broadcast_messages WHERE id = $1 RETURNING `+columns, c.Param("id")); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}

// shown is what a user sees of a banner: not who else sees it, nor who wrote it.
type shown struct {
	ID          string   `json:"id"`
	Message     string   `json:"message"`
	Background  string   `json:"bgColor"`
	Foreground  string   `json:"fgColor"`
	Dismissible bool     `json:"dismissible"`
	Updated     web.Time `json:"updatedAt"`
}

// active answers any user with the banners meant for them.
func active(c *api.Call) error {
	out := []shown{}
	mine, err := forCaller(c)
	if err != nil {
		// No banner is worth a broken page.
		c.Log.Error("cannot read the banners", "error", err)
	}
	for _, b := range mine {
		out = append(out, shown{b.ID, b.Message, b.Background, b.Foreground, b.Dismissible, b.Updated})
	}
	return c.JSON(http.StatusOK, struct {
		Data []shown `json:"data"`
	}{out})
}

func forCaller(c *api.Call) ([]banner, error) {
	now := time.Now().UTC()
	var roles []string
	var old *string
	err := c.DB.QueryRow(c.Context(), `SELECT role, ARRAY(SELECT role_id FROM rbac_user_roles
		WHERE user_id = $1 AND tenant_id = $2 AND (expires_at IS NULL OR expires_at > $3)) FROM users WHERE id = $1`,
		c.Caller.UserID, c.Caller.Tenant, now).Scan(&old, &roles)
	if err != nil {
		return nil, err
	}
	if len(roles) == 0 && old != nil {
		roles = []string{*old}
	}
	banners, err := query(c, `SELECT `+columns+` FROM broadcast_messages
		WHERE enabled AND (starts_at IS NULL OR starts_at <= $1) AND (ends_at IS NULL OR ends_at >= $1) ORDER BY created_at`, now)
	return slices.DeleteFunc(banners, func(b banner) bool { return !b.isFor(c.Caller.Tenant, roles) }), err
}

// isFor reports whether someone in a tenant with these roles sees the banner.
// An unknown kind of target is for nobody.
func (b banner) isFor(tenant string, roles []string) bool {
	var raw []any
	_ = json.Unmarshal(b.Targets, &raw) // anything but a list names nobody
	names := func(ok func(string) bool) bool {
		return slices.ContainsFunc(raw, func(v any) bool { s, _ := v.(string); return s != "" && ok(s) })
	}
	switch b.Kind {
	case "all":
		return true
	case "tenants":
		return names(func(id string) bool { return id == tenant })
	case "roles":
		return names(func(id string) bool {
			return slices.ContainsFunc(roles, func(r string) bool { return roleID(r) == roleID(id) })
		})
	}
	return false
}

// roleID writes a role in its long form. A user without any is a viewer.
func roleID(role string) string {
	role = schema.Trim(role)
	if role == "" {
		role = "viewer"
	}
	if strings.HasPrefix(role, "role_") {
		return role
	}
	return "role_" + role
}
