package compliance

import (
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// profile says which checks count, and how much. Switches are numbers in the
// answers.
type profile struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description *string  `json:"description"`
	Framework   *string  `json:"framework_id"`
	Active      int      `json:"is_active"`
	Connection  *string  `json:"connection_id"`
	Author      *string  `json:"created_by"`
	Created     web.Time `json:"created_at"`
	Updated     web.Time `json:"updated_at"`

	Checks *[]profileCheck `json:"checks,omitempty" db:"-"`
}

type profileCheck struct {
	ID       string  `json:"id"`
	Profile  string  `json:"profile_id"`
	Check    string  `json:"check_id"`
	Enabled  int     `json:"enabled"`
	Weight   float64 `json:"weight"`
	Control  *string `json:"control_ref"`
	Category *string `json:"category"`
}

var errNoProfile = api.Refuse(http.StatusNotFound, "Profile not found")

func queryProfiles(c *api.Call, db querier, rest string, args ...any) ([]profile, error) {
	rows, err := db.Query(c.Context(), `SELECT id, name, description, framework_id, is_active::int, connection_id, created_by, created_at, updated_at
		FROM compliance_profiles WHERE tenant_id = $1 `+rest, append([]any{c.Caller.Tenant}, args...)...)
	if err != nil {
		return nil, fmt.Errorf("read the compliance profiles: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[profile])
	if err != nil {
		return nil, fmt.Errorf("read the compliance profiles: %w", err)
	}
	return found, nil
}

// readChecks adds its checks to a profile.
func readChecks(c *api.Call, db querier, p *profile) error {
	rows, err := db.Query(c.Context(), `SELECT id, profile_id, check_id, enabled::int, weight, control_ref, category FROM compliance_profile_checks WHERE profile_id = $1 AND tenant_id = $2`, p.ID, c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("read the checks of a profile: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[profileCheck])
	if err != nil {
		return fmt.Errorf("read the checks of a profile: %w", err)
	}
	p.Checks = &found
	return nil
}

func readProfile(c *api.Call, db querier, id string) (profile, error) {
	found, err := queryProfiles(c, db, `AND id = $2`, id)
	if err != nil {
		return profile{}, err
	}
	if len(found) == 0 {
		return profile{}, errNoProfile
	}
	return found[0], readChecks(c, db, &found[0])
}

func listProfiles(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	found, err := queryProfiles(c, c.DB, `AND ($2 = '' OR connection_id IS NULL OR connection_id = $2) ORDER BY created_at DESC`, c.R.URL.Query().Get("connectionId"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": found})
}

func getProfile(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	p, err := readProfile(c, c.DB, c.Param("profileId"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": p})
}

// optional reads a text that may be missing, where an empty one counts as
// missing.
func optional(o loose.Object, field string) (*string, error) {
	if !loose.Truthy(o[field]) {
		return nil, nil
	}
	s, ok := o[field].(string)
	if !ok {
		return nil, wrongType(field)
	}
	return &s, nil
}

func addProfile(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	form, err := body(c)
	if err != nil {
		return err
	}
	if !loose.Truthy(form["name"]) {
		return api.Refuse(http.StatusBadRequest, "Name is required")
	}
	name, err := optional(form, "name")
	if err != nil {
		return err
	}
	description, err := optional(form, "description")
	if err != nil {
		return err
	}
	connection, err := optional(form, "connection_id")
	if err != nil {
		return err
	}
	if connection != nil {
		if err := ownConnection(c, *connection); err != nil {
			return err
		}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	p := profile{ID: ids.UUID(), Name: *name, Description: description, Connection: connection, Author: &c.Caller.UserID, Created: web.Time{Time: now}, Updated: web.Time{Time: now}}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO compliance_profiles (id, tenant_id, name, description, is_active, connection_id, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, false, $5, $6, $7, $7)`,
		p.ID, c.Caller.Tenant, p.Name, p.Description, p.Connection, p.Author, now); err != nil {
		return fmt.Errorf("store a compliance profile: %w", err)
	}
	return c.JSON(http.StatusCreated, object{"data": p})
}

func putProfile(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	var p profile
	err := c.Tx(func(tx pgx.Tx) error {
		id := c.Param("profileId")
		if _, err := readProfile(c, tx, id); err != nil {
			return err
		}
		form, err := body(c)
		if err != nil {
			return err
		}
		if form.Has("name") || form.Has("description") {
			name, isText := form.Text("name")
			description, fits := form.Text("description")
			if form.Has("name") && name == nil || !isText || !fits {
				return wrongType("name or description")
			}
			if _, err := tx.Exec(c.Context(), `UPDATE compliance_profiles SET name = coalesce($3, name), description = CASE WHEN $4 THEN $5 ELSE description END, updated_at = $6 WHERE id = $1 AND tenant_id = $2`,
				id, c.Caller.Tenant, name, form.Has("description"), description, time.Now().UTC().Truncate(time.Millisecond)); err != nil {
				return fmt.Errorf("change a compliance profile: %w", err)
			}
		}
		if checks, isList := form["checks"].([]any); isList {
			if err := replaceChecks(c, tx, id, checks); err != nil {
				return err
			}
		}
		p, err = readProfile(c, tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"data": p})
}

func replaceChecks(c *api.Call, tx pgx.Tx, id string, checks []any) error {
	if _, err := tx.Exec(c.Context(), `DELETE FROM compliance_profile_checks WHERE profile_id = $1 AND tenant_id = $2`, id, c.Caller.Tenant); err != nil {
		return fmt.Errorf("replace the checks of a profile: %w", err)
	}
	for _, item := range checks {
		sent, isObject := item.(object)
		check := loose.Object(sent)
		name, isText := check["check_id"].(string)
		weight, isNumber := 1.0, true // the default of the column
		if check.Has("weight") {
			weight, isNumber = check["weight"].(float64)
		}
		if !isObject || !isText || !isNumber {
			return wrongType("checks")
		}
		control, err := optional(check, "control_ref")
		if err != nil {
			return err
		}
		category, err := optional(check, "category")
		if err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `INSERT INTO compliance_profile_checks (id, tenant_id, profile_id, check_id, enabled, weight, control_ref, category) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			ids.UUID(), c.Caller.Tenant, id, name, loose.Truthy(check["enabled"]), weight, control, category); err != nil {
			return fmt.Errorf("store a check of a profile: %w", err)
		}
	}
	if _, err := tx.Exec(c.Context(), `UPDATE compliance_profiles SET updated_at = $3 WHERE id = $1 AND tenant_id = $2`, id, c.Caller.Tenant, time.Now().UTC().Truncate(time.Millisecond)); err != nil {
		return fmt.Errorf("change a compliance profile: %w", err)
	}
	return nil
}

func deleteProfile(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	done, err := c.DB.Exec(c.Context(), `DELETE FROM compliance_profiles WHERE id = $1 AND tenant_id = $2`, c.Param("profileId"), c.Caller.Tenant)
	if err != nil {
		return fmt.Errorf("delete a compliance profile: %w", err)
	}
	if done.RowsAffected() == 0 {
		return errNoProfile
	}
	return c.JSON(http.StatusOK, object{"success": true})
}

// activateProfile makes one profile the one in use, on one connection or on
// all. "none" only switches off the others.
func activateProfile(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	id := c.Param("profileId")
	if id != "none" {
		if _, err := readProfile(c, c.DB, id); err != nil {
			return err
		}
	}
	form, err := loose.ReadOr(c.R.Body)
	if err != nil {
		return errBody
	}
	connection, err := optional(form, "connection_id")
	if err != nil {
		return err
	}
	if connection != nil {
		if err := ownConnection(c, *connection); err != nil {
			return err
		}
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `UPDATE compliance_profiles SET is_active = false WHERE tenant_id = $1 AND ($2::text IS NULL OR connection_id IS NULL OR connection_id = $2)`, c.Caller.Tenant, connection); err != nil {
			return fmt.Errorf("switch off the compliance profiles: %w", err)
		}
		if _, err := tx.Exec(c.Context(), `UPDATE compliance_profiles SET is_active = true WHERE tenant_id = $1 AND id = $2`, c.Caller.Tenant, id); err != nil {
			return fmt.Errorf("switch on a compliance profile: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, object{"success": true})
}
