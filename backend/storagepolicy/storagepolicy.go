// Package storagepolicy has the storage policies of a cluster: the speed
// limits of the disks on one shared storage, for the virtual datacenters that
// get the policy. Ported from legacy/frontend/src/lib/vdc/storagePolicies.ts
// and app/api/v1/admin/connections/[id]/storage-policies.
//
// Intended differences from Node:
//
//   - A pool that cannot be read stops the list of disks and the application of
//     a policy. Node leaves the guests of that pool out and reports success.
//   - A guest whose limits could not be written is reported as an error, in the
//     stream and in the audit log. Node calls it unchanged.
//   - A policy cannot be given to a vDC while it is deleted or moved to another
//     storage.
package storagepolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const path = "/api/v1/admin/connections/{id}/storage-policies"
	row := func(param, action string) *audit.Route {
		return &audit.Route{Category: "storage", ResourceType: "storage_policy", ResourceParam: param, Action: action}
	}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: list, Token: "storage-policies-list"},
		"POST": {Do: admin(create), Token: "storage-policy-create", Audit: row("id", "")},
	})
	k.Path(path+"/{policyId}", map[string]api.Route{
		"PUT":    {Do: admin(change), Token: "storage-policy-update", Audit: row("policyId", "")},
		"DELETE": {Do: admin(remove), Token: "storage-policy-delete", Audit: row("policyId", "")},
	})
	k.Path(path+"/{policyId}/apply", map[string]api.Route{"POST": {Do: admin(apply), Audit: row("policyId", "apply")}})
	k.Path(path+"/{policyId}/disks", map[string]api.Route{"GET": {Do: admin(disks)}})
}

// admin lets only those in who manage the virtual datacenters.
func admin(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin("admin.settings.vdcs"); err != nil {
			return err
		}
		return do(c)
	}
}

// Policy is a storage policy.
type Policy struct {
	ID          string   `json:"id"`
	Connection  string   `json:"connectionId"`
	Name        string   `json:"name"`
	Description *string  `json:"description"`
	Storage     string   `json:"storageId"`
	IOPSRd      *int     `json:"iopsRd"`
	IOPSWr      *int     `json:"iopsWr"`
	MBpsRd      *int     `json:"mbpsRd"`
	MBpsWr      *int     `json:"mbpsWr"`
	VDCs        *int     `json:"vdcCount,omitempty"`
	CreatedAt   web.Time `json:"createdAt"`
	UpdatedAt   web.Time `json:"updatedAt"`
}

const columns = `p.id, p.connection_id, p.name, p.description, p.storage_id, p.iops_rd, p.iops_wr, p.mbps_rd, p.mbps_wr`

type data struct {
	Data any `json:"data"`
}

func notFound() error { return api.Refuse(http.StatusNotFound, "Storage policy not found") }

func refusef(status int, format string, args ...any) error {
	return api.Refuse(status, fmt.Sprintf(format, args...))
}

func list(c *api.Call) error {
	const permission = "admin.settings.view"
	if err := c.ProviderOnly(); err != nil {
		return err
	}
	// The guard of a token has checked the connection, so one that is limited
	// to some connections may read here.
	if c.Caller.Kind == principal.Session || !c.Caller.Holds(permission) || !c.Caller.Connections.Has(c.Param("id")) {
		if err := c.CanGlobally(permission); err != nil {
			return err
		}
	}
	rows, _ := c.DB.Query(c.Context(), `SELECT `+columns+`, (SELECT count(*)::int FROM vdc_storage_policies a WHERE a.policy_id = p.id), p.created_at, p.updated_at
		FROM storage_policies p WHERE p.connection_id = $1 ORDER BY p.name`, c.Param("id"))
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Policy])
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{found})
}

// wanted reads the policy in a request and checks that its storage can have one.
func wanted(c *api.Call) (Policy, error) {
	in, err := loose.Read(c.R.Body)
	if err != nil && !errors.Is(err, loose.ErrNull) {
		return Policy{}, api.Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	p := Policy{Connection: c.Param("id"), Name: strings.TrimSpace(loose.Text(in["name"])), Storage: strings.TrimSpace(loose.Text(in["storageId"]))}
	if text, ok := in["description"].(string); ok {
		p.Description = &text
	}
	const longest = 64
	if p.Name == "" || len(utf16.Encode([]rune(p.Name))) > longest {
		return p, refusef(http.StatusBadRequest, "Storage policy name is required (1-%d characters)", longest)
	}
	if p.Storage == "" {
		return p, api.Refuse(http.StatusBadRequest, "Storage policy storageId is required")
	}
	for _, limit := range []struct {
		name string
		to   **int
	}{{"iopsRd", &p.IOPSRd}, {"iopsWr", &p.IOPSWr}, {"mbpsRd", &p.MBpsRd}, {"mbpsWr", &p.MBpsWr}} {
		if in[limit.name] == nil {
			continue
		}
		n, ok := loose.Integer(in[limit.name])
		if !ok || n <= 0 {
			return p, refusef(http.StatusBadRequest, "Storage policy %s must be a positive integer or null", limit.name)
		}
		*limit.to = &n
	}
	conn, err := c.PVE(p.Connection)
	if err != nil {
		return p, err
	}
	config, err := proxmox.Get[map[string]any](c.Context(), c.Proxmox, conn, "/storage/"+proxmox.Escape(p.Storage))
	content := strings.Split(strings.ReplaceAll(loose.Text(config["content"]), " ", ""), ",")
	switch {
	case err != nil:
		c.Log.Warn("cannot read the storage of a policy", "storage", p.Storage, "error", err)
		return p, refusef(http.StatusBadRequest, `Storage policy storage "%s" not found on this connection`, p.Storage)
	case !loose.Truthy(config["shared"]):
		return p, refusef(http.StatusBadRequest, `Storage policy storage "%s" must be a shared storage`, p.Storage)
	case !slices.Contains(content, "images") && !slices.Contains(content, "rootdir"):
		return p, refusef(http.StatusBadRequest, `Storage policy storage "%s" must advertise images or rootdir content`, p.Storage)
	}
	return p, nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return api.Refuse(http.StatusConflict, "A storage policy with this name or storage already exists on this connection")
	}
	return err
}

// record writes the row of a change in its transaction.
func record(c *api.Call, tx pgx.Tx, action string, p Policy, details map[string]any) error {
	details["connectionId"] = p.Connection
	_, err := c.Audit.RecordTx(c.Context(), tx, audit.Entry{Action: action, Category: "settings", ResourceType: "storage-policy", ResourceID: p.ID, ResourceName: p.Name, Details: details})
	return err
}

func create(c *api.Call) error {
	p, err := wanted(c)
	if err != nil {
		return err
	}
	at := now()
	p.ID, p.CreatedAt.Time, p.UpdatedAt.Time = ids.UUID(), at, at
	err = c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(c.Context(), `INSERT INTO storage_policies (id, connection_id, name, description, storage_id, iops_rd, iops_wr, mbps_rd, mbps_wr, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)`,
			p.ID, p.Connection, p.Name, p.Description, p.Storage, p.IOPSRd, p.IOPSWr, p.MBpsRd, p.MBpsWr, at); err != nil {
			return err
		}
		return record(c, tx, "create", p, map[string]any{"storageId": p.Storage})
	})
	if err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusCreated, data{p})
}

// find reads the policy of the request. With lock, nobody can assign, change or
// delete it until the transaction ends.
func find(c *api.Call, tx authz.Querier, lock string) (p Policy, err error) {
	err = tx.QueryRow(c.Context(), `SELECT `+columns+`, p.created_at FROM storage_policies p WHERE p.id = $1 AND p.connection_id = $2 `+lock, c.Param("policyId"), c.Param("id")).
		Scan(&p.ID, &p.Connection, &p.Name, &p.Description, &p.Storage, &p.IOPSRd, &p.IOPSWr, &p.MBpsRd, &p.MBpsWr, &p.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, notFound()
	}
	return p, err
}

// users names the vDCs that have a policy, in quotes.
func users(c *api.Call, tx pgx.Tx, id string) (string, error) {
	var names *string
	err := tx.QueryRow(c.Context(), `SELECT string_agg('"' || v.name || '"', ', ' ORDER BY a.created_at, a.id) FROM vdc_storage_policies a JOIN vdcs v ON v.id = a.vdc_id WHERE a.policy_id = $1`, id).Scan(&names)
	if names == nil {
		return "", err
	}
	return *names, err
}

func change(c *api.Call) error {
	if _, err := find(c, c.DB, ""); err != nil {
		return err
	}
	p, err := wanted(c)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		old, err := find(c, tx, "FOR UPDATE")
		if err != nil {
			return err
		}
		p.ID, p.CreatedAt, p.UpdatedAt.Time = old.ID, old.CreatedAt, now()
		if old.Storage != p.Storage {
			names, err := users(c, tx, p.ID)
			if err != nil {
				return err
			}
			if names != "" {
				return api.Refuse(http.StatusConflict, "Storage policy storage cannot be changed while assigned to vDCs: "+names)
			}
		}
		if _, err := tx.Exec(c.Context(), `UPDATE storage_policies SET name = $2, description = $3, storage_id = $4, iops_rd = $5, iops_wr = $6, mbps_rd = $7, mbps_wr = $8, updated_at = $9 WHERE id = $1`,
			p.ID, p.Name, p.Description, p.Storage, p.IOPSRd, p.IOPSWr, p.MBpsRd, p.MBpsWr, p.UpdatedAt.Time); err != nil {
			return err
		}
		return record(c, tx, "update", p, map[string]any{"storageId": p.Storage})
	})
	if err != nil {
		return taken(err)
	}
	return c.JSON(http.StatusOK, data{p})
}

func remove(c *api.Call) error {
	err := c.Tx(func(tx pgx.Tx) error {
		p, err := find(c, tx, "FOR UPDATE")
		if err != nil {
			return err
		}
		names, err := users(c, tx, p.ID)
		if err != nil {
			return err
		}
		if names != "" {
			return api.Refuse(http.StatusConflict, "Storage policy is in use by vDC "+names)
		}
		if _, err := tx.Exec(c.Context(), `DELETE FROM storage_policies WHERE id = $1`, p.ID); err != nil {
			return err
		}
		return record(c, tx, "delete", p, map[string]any{})
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}

// send writes one line of a stream.
func send(w http.ResponseWriter, line any) error {
	body, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(body, '\n')); err != nil {
		return err
	}
	return http.NewResponseController(w).Flush()
}
