package templates

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// deployment is the record of a guest that was made from an image.
type deployment struct {
	ID         string          `json:"id" db:"id"`
	Tenant     string          `json:"tenantId" db:"tenant_id"`
	Blueprint  *string         `json:"blueprintId" db:"blueprint_id"`
	Name       *string         `json:"blueprintName" db:"blueprint_name"`
	Connection string          `json:"connectionId" db:"connection_id"`
	Node       string          `json:"node" db:"node"`
	VMID       int             `json:"vmid" db:"vmid"`
	VMName     *string         `json:"vmName" db:"vm_name"`
	Image      *string         `json:"imageSlug" db:"image_slug"`
	Config     json.RawMessage `json:"config" db:"config"`
	Status     string          `json:"status" db:"status"`
	Step       *string         `json:"currentStep" db:"current_step"`
	Error      *string         `json:"error" db:"error"`
	Task       *string         `json:"taskUpid" db:"task_upid"`
	Started    *web.Time       `json:"startedAt" db:"started_at"`
	Completed  *web.Time       `json:"completedAt" db:"completed_at"`
	// Made tells a client with a key whether the guest of a deployment that failed is
	// there. Without it nobody knows.
	Made *bool `json:"guestMade,omitempty" db:"-"`
	changed
}

// guestMade is where the settings of a record keep deployment.Made. The table is
// that of Node, and has no column for it.
const guestMade = "guestMade"

const deploymentColumns = `id, tenant_id, blueprint_id, blueprint_name, connection_id, node, vmid, vm_name, image_slug, config, status, current_step, error, task_upid, started_at, completed_at, created_at, updated_at`

// clean takes out the password an older row can hold, and the names of hosts
// the caller may not know. It fills in Made.
func (d deployment) clean(hosts []string) deployment {
	var config map[string]json.RawMessage
	if json.Unmarshal(d.Config, &config) == nil && (config["cloudInit"] != nil || config[guestMade] != nil) {
		if config["cloudInit"] != nil {
			config["cloudInit"] = withoutPassword(config["cloudInit"])
		}
		if config[guestMade] != nil {
			_ = json.Unmarshal(config[guestMade], &d.Made) // we wrote it
			delete(config, guestMade)
		}
		d.Config, _ = json.Marshal(config) // cannot fail, it was just read
	}
	if d.Error != nil {
		text := proxmox.HideHosts(*d.Error, hosts)
		d.Error = &text
	}
	return d
}

// sees tells whether the caller may see a deployment, by the guest it makes.
func sees(c *api.Call, scope tenant.RoleScope, d deployment) (bool, error) {
	vmid := strconv.Itoa(d.VMID)
	if !scope.ShowsRecord(tenant.Record{Connection: d.Connection, Node: d.Node, VMID: vmid}) {
		return false, nil
	}
	if !scope.ByGuest() {
		return true, nil
	}
	err := c.Can(mayView, authz.VM(d.Connection, d.Node, "qemu", vmid))
	var refused *api.Refusal
	if errors.As(err, &refused) {
		return false, nil
	}
	return err == nil, err
}

var leadingNumber = regexp.MustCompile(`^\s*([+-]?\d+)`)

func listDeployments(c *api.Call) error {
	scope, err := c.Scope(mayView)
	if err != nil {
		return err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return err
	}
	q := c.R.URL.Query()
	limit := 50
	if text := q.Get("limit"); text != "" {
		n := leadingNumber.FindStringSubmatch(text)
		if n == nil {
			return api.Refuse(http.StatusInternalServerError, "limit must be a number")
		}
		if limit, err = strconv.Atoi(n[1]); err != nil {
			return api.Refuse(http.StatusInternalServerError, "limit is out of range")
		}
		limit = min(limit, 200)
	}
	where, args := `WHERE tenant_id = $1`, []any{c.Caller.Tenant}
	if status := q.Get("status"); status != "" {
		where, args = where+` AND status = $2`, append(args, status)
	} else if q.Get("activeOnly") == "true" {
		where += ` AND status IN ('pending', 'downloading', 'creating', 'configuring', 'starting')`
	}
	order := ` ORDER BY created_at DESC`
	if limit < 0 { // the last ones, as Prisma has it
		order = ` ORDER BY created_at`
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+deploymentColumns+` FROM deployments `+where+order, args...)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByName[deployment])
	if err != nil {
		return err
	}
	hosts, err := c.Loader.HiddenHosts(c.Context(), c.Caller.Tenant)
	if err != nil {
		return err
	}
	out := []deployment{}
	for _, d := range all {
		if len(out) == max(limit, -limit) {
			break
		}
		seen, err := sees(c, scope, d)
		if err != nil {
			return err
		}
		if seen {
			out = append(out, d.clean(hosts))
		}
	}
	if limit < 0 {
		slices.Reverse(out)
	}
	return c.JSON(http.StatusOK, data{out})
}

func findDeployment(c *api.Call) (*deployment, error) {
	rows, err := c.DB.Query(c.Context(), `SELECT `+deploymentColumns+` FROM deployments WHERE id = $1 AND tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	d, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[deployment])
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &d, err
}

func readDeployment(c *api.Call) error {
	scope, err := c.Scope(mayView)
	if err != nil {
		return err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return err
	}
	missing := api.Refuse(http.StatusNotFound, "Deployment not found")
	d, err := findDeployment(c)
	if err != nil {
		return err
	}
	if d == nil {
		return missing
	}
	if seen, err := sees(c, scope, *d); err != nil {
		return err
	} else if !seen {
		return missing
	}
	hosts, err := c.Loader.HiddenHosts(c.Context(), c.Caller.Tenant)
	if err != nil {
		return err
	}
	shown := d.clean(hosts)
	if c.Caller.UserID != "" {
		return c.JSON(http.StatusOK, data{shown})
	}
	// A token follows the progress. The settings are for the retry of a user.
	raw, err := json.Marshal(shown)
	if err != nil {
		return err
	}
	var progress map[string]json.RawMessage
	if err := json.Unmarshal(raw, &progress); err != nil {
		return err
	}
	delete(progress, "config")
	return c.JSON(http.StatusOK, data{progress})
}

// removeDeployment removes a record. The deployment itself goes on, and as in
// Node the answer is the same when there was none.
func removeDeployment(c *api.Call) error {
	if _, err := c.Scope(mayCreate); err != nil {
		return err
	}
	if err := c.Tenants.CheckTenant(c.Context(), c.TenantCaller()); err != nil {
		return err
	}
	d, err := findDeployment(c)
	if err != nil {
		return err
	}
	if d != nil {
		if err := c.Can(mayCreate, authz.Node(d.Connection, d.Node)); err != nil {
			return err
		}
		if _, err := c.DB.Exec(c.Context(), `DELETE FROM deployments WHERE id = $1`, d.ID); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, map[string]bool{"ok": true})
}
