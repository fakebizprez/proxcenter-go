package migrations

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Runner runs the jobs. The engine is the only one.
type Runner interface {
	// Instance is the name of this server on the jobs it runs.
	Instance() string
	// Start runs a job that was made for this server. r is the request that
	// asked for it.
	Start(r *http.Request, job string)
	// Cancelled tells a run at once that its row says so.
	Cancelled(job string)
	// Pump starts the next jobs of a batch.
	Pump(batch string)
}

// routes answers the routes that need the runner.
type routes struct{ Runner }

// start makes one migration and runs it.
func (r routes) start(c *api.Call) error {
	if _, err := may(c); err != nil {
		return err
	}
	raw, err := io.ReadAll(c.R.Body)
	if err != nil {
		return err
	}
	var v any
	if json.Unmarshal(raw, &v) != nil || !loose.Truthy(v) {
		return bad("Invalid JSON")
	}
	o, _ := v.(object)
	w := &wish{Object: o, source: loose.Object(o).String("sourceConnectionId"), target: loose.Object(o).String("targetConnectionId"), storage: loose.Object(o).String("targetStorage"), config: object{}}
	vm := &newVM{Object: o}
	if err := cmp.Or(vm.read(w), w.read()); err != nil {
		return err
	}
	if err := w.admit(c, vm.Node); err != nil {
		return err
	}
	if err := w.readRun(); err != nil {
		return err
	}
	kind, sub, address, err := endsOf(c, w.source, w.target)
	if err := cmp.Or(err, w.fits(kind, sub)); err != nil {
		return err
	}
	if w.limit != nil {
		w.config["copyRateLimit"] = w.limit
	}
	if w.macs != nil {
		if err := w.freeAddresses(c, vm.Node); err != nil {
			return err
		}
	}
	return r.run(c, Job{Source: w.source, VM: vm.ID, VMName: vm.name, Host: &address, Target: w.target, Node: vm.Node, Storage: w.storage}, vm.stored(w))
}

// lockSource keeps two requests at the same moment from both making a job of a
// machine of a source.
func lockSource(ctx context.Context, tx pgx.Tx, source string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "migration-create:"+source)
	return err
}

// run stores a job for this server and runs it.
func (r routes) run(c *api.Call, j Job, config object) error {
	id := ids.CUID()
	err := c.Tx(func(tx pgx.Tx) error {
		if err := lockSource(c.Context(), tx, j.Source); err != nil {
			return err
		}
		if err := notMoving(c.Context(), tx, c.Caller.Tenant, j.Source, j.VM); err != nil {
			return err
		}
		_, err := tx.Exec(c.Context(), `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, source_vm_name, source_host, target_connection_id, target_node, target_storage, config, status, current_step, created_by, owner_instance_id, started_at, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', 'pending', $11, $12, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`,
			id, c.Caller.Tenant, j.Source, j.VM, j.VMName, j.Host, j.Target, j.Node, j.Storage, config, c.Caller.UserID, r.Instance())
		return err
	})
	if err != nil {
		return err
	}
	r.Start(audit.Later(c.R), id)
	return ok(c, object{"jobId": id, "status": "pending"})
}

// showAddresses lists the network cards of all guests of a cluster.
var showAddresses = nodessh.AsRoot(`grep -H "^net" /etc/pve/nodes/*/qemu-server/*.conf /etc/pve/nodes/*/lxc/*.conf`) + " 2>/dev/null || true"

var (
	guestCard   = regexp.MustCompile(`/([0-9]+)\.conf:.*`)
	cardAddress = regexp.MustCompile(`[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}`)
)

// freeAddresses refuses addresses that a guest of the target has.
func (w *wish) freeAddresses(c *api.Call, node string) error {
	conn, err := c.PVE(w.target)
	if err != nil {
		return err
	}
	at, err := NodeAddress(c.Context(), c.DB, conn, node)
	if err != nil {
		return err
	}
	r, err := c.SSH.Run(c.Context(), conn.ID, at, nodessh.Command{Op: nodessh.OpGuestMACs, Line: showAddresses})
	if err != nil {
		return err
	}
	if !r.Success {
		return api.Refuse(http.StatusBadGateway, "Could not check the custom MAC addresses against the target cluster: "+cmp.Or(r.Error, "SSH command failed"))
	}
	guests := map[string]string{}
	for line := range strings.Lines(r.Output) {
		if of := guestCard.FindStringSubmatch(line); of != nil {
			if mac := cardAddress.FindString(line); mac != "" {
				guests[strings.ToUpper(mac)] = of[1]
			}
		}
	}
	var taken []string
	for _, mac := range w.macs {
		if guest := guests[mac]; guest != "" {
			taken = append(taken, fmt.Sprintf("%s (VM %s)", mac, guest))
		}
	}
	if taken != nil {
		return api.Refuse(http.StatusConflict, "MAC address already used on the target cluster: "+strings.Join(taken, ", "))
	}
	return nil
}

// again runs a migration that did not complete once more, as a new job.
func (r routes) again(c *api.Call) error {
	j, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	if j.Status != "failed" && j.Status != "cancelled" {
		return bad("Cannot retry a " + j.Status + " job")
	}
	if !loose.Truthy(j.Config) {
		return bad("No config saved for retry")
	}
	config := j.config()
	if err := wishIn(config, j.Job).admit(c, j.Node); err != nil {
		return err
	}
	if _, own := config["copyRateLimit"]; j.Batch != nil && !own {
		limit, err := batchLimit(c.Context(), c.DB, c.Caller.Tenant, *j.Batch)
		if err != nil {
			return err
		}
		if limit != nil {
			config["copyRateLimit"] = limit
		}
	}
	return r.run(c, j.Job, config)
}

// wishIn is what a stored job asks for, as far as rights depend on it.
func wishIn(config object, j Job) *wish {
	w := &wish{Object: config, source: j.Source, target: j.Target, storage: j.Storage, config: config}
	w.device = w.String("copyVmk")
	if n, ok := config["targetVmid"].(float64); ok {
		w.vmid = int(n)
	}
	tagged := func(v any) bool { return loose.Truthy(v) }
	w.tagged = tagged(config["vlanTag"])
	for _, name := range []string{"nics", "networkMap"} {
		list, _ := config[name].([]any)
		for _, v := range list {
			o, _ := v.(object)
			w.tagged = w.tagged || tagged(o["vlanTag"])
			if mac, _ := o["mac"].(string); mac != "" && o["macMode"] == "custom" {
				w.macs = append(w.macs, mac)
			}
		}
	}
	return w
}

// cancel ends a job. What it made is undone by the server that runs it.
func (r routes) cancel(c *api.Call) error {
	if _, err := find(c, c.DB, ""); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	id := ""
	err = change(c, func(j withLog) (string, []any, error) {
		if over(j.Status) {
			return "", nil, bad("Cannot cancel a " + j.Status + " job")
		}
		id = j.ID
		return `status = 'cancelled', current_step = 'cancelled', completed_at = now() AT TIME ZONE 'UTC', cancel_removes_target = cancel_removes_target OR $2`, []any{body["removeTarget"] == true}, nil
	})
	if err != nil {
		return err
	}
	r.Cancelled(id)
	return ok(c, object{"status": "cancelled"})
}

// JobRights reports whether a user still holds what a stored job of a batch
// needs for its adapter and its cards. The right to migrate at all is that of
// its batch.
func JobRights(g authz.Grants, tenant string, j Job, config object) bool {
	w := wishIn(config, j)
	if w.device != "" && !g.Can("connection.manage", authz.Connection(j.Source)) {
		return false
	}
	if tenant == authz.DefaultTenant {
		return true
	}
	on := w.guest(j.Node)
	return (w.macs == nil || g.Can("vm.config.nic.mac", on)) && (!w.tagged || g.Can("vm.config.nic.vlan", on))
}

// NodeAddress is where a migration finds a node: at its stored address, or else
// at that of the connection.
func NodeAddress(ctx context.Context, db authz.Querier, conn proxmox.Connection, name string) (nodessh.Target, error) {
	var address string
	var own, shared int
	err := db.QueryRow(ctx, `SELECT coalesce(nullif(trim(m."sshAddress"), ''), m.ip, ''), coalesce(m."sshPort", 0), coalesce(c."sshPort", 0)
		FROM "Connection" c LEFT JOIN "ManagedHost" m ON m."connectionId" = c.id AND m.node = $2 AND m.enabled WHERE c.id = $1`, conn.ID, name).Scan(&address, &own, &shared)
	if err != nil {
		return nodessh.Target{}, fmt.Errorf("find the address of a node: %w", err)
	}
	port := func(n int) int {
		if n < 1 || n > 65535 {
			return 0
		}
		return n
	}
	return nodessh.Target{Host: cmp.Or(address, proxmox.Hostname(conn.BaseURL)), Port: cmp.Or(port(own), port(shared), 22)}, nil
}

// Quoted writes a text as JSON.stringify does.
func Quoted(s string) string { return quoted(s) }

// SpeedOf is what the job may copy at now, in MiB a second, 0 for no limit, and
// why.
func SpeedOf(ctx context.Context, db authz.Querier, id string) (rate int, reason string, err error) {
	rows, err := db.Query(ctx, `SELECT `+columns+` FROM migration_jobs WHERE id = $1`, id)
	if err != nil {
		return 0, "", err
	}
	j, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[withConfig])
	if err != nil {
		return 0, "", err
	}
	own, _ := limitOf(j.config()["copyRateLimit"])
	if j.Batch != nil {
		if own, err = batchLimit(ctx, db, j.Tenant, *j.Batch); err != nil {
			return 0, "", err
		}
	}
	host, _, err := settingOf(ctx, db, j.Tenant, j.Source, "migrationCopyRateLimitPerHostMBps")
	if err != nil {
		return 0, "", err
	}
	return speed(ctx, db, j, own, host, time.Now())
}
