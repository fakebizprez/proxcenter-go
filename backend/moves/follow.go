package moves

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/provision"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

// row is a move in the database.
type row struct {
	id, tenant, name, status, task, by string
	from, node, vmid, home             string
	to, target                         string
	landing                            landing
	mapping
	remove  bool
	created time.Time
}

func (mv *mover) read(c *api.Call, id string) (*row, error) {
	r := row{id: id}
	err := c.DB.QueryRow(c.Context(), `SELECT tenant_id, coalesce(guest_name, ''), status, coalesce(upid, ''), coalesce(requested_by, ''), source_connection_id, source_node, vmid::text, source_vdc_id,
		target_connection_id, target_vdc_id, target_node, target_vmid::text, storage_map, bridge_map, delete_source, created_at FROM vdc_moves WHERE id = $1`, id).Scan(
		&r.tenant, &r.name, &r.status, &r.task, &r.by, &r.from, &r.node, &r.vmid, &r.home, &r.to, &r.target, &r.landing.node, &r.landing.vmid, &r.Storages, &r.Bridges, &r.remove, &r.created)
	return &r, err
}

// beat shows that somebody follows a move. mine is false when the move ended or
// someone else took it.
func (mv *mover) beat(c *api.Call, id string) (mine bool, err error) {
	tag, err := c.DB.Exec(c.Context(), `UPDATE vdc_moves SET heartbeat_at = $3, updated_at = $3 WHERE id = $1 AND holder = $2 AND `+activeMove, id, mv.holder, now())
	return err == nil && tag.RowsAffected() == 1, err
}

// mine is beat for the moment before something that must not happen twice. A
// database that does not answer counts as no.
func (mv *mover) mine(c *api.Call, id string) bool {
	mine, err := mv.beat(c, id)
	if !mine {
		c.Log.Warn("not going on with a move that is no longer followed here", "move", id, "error", err)
	}
	return mine
}

const beatEvery = 30 * time.Second

// pulse is mine for a loop, and asks the database only now and then unless it
// must be sure.
func (mv *mover) pulse(c *api.Call, id string) func(sure bool) bool {
	var last time.Time
	return func(sure bool) bool {
		if sure {
			return mv.mine(c, id)
		}
		if time.Since(last) < beatEvery {
			return true
		}
		last = time.Now()
		mine, err := mv.beat(c, id)
		return mine || err != nil
	}
}

// fail ends a move with a sentence for its owner.
func (mv *mover) fail(c *api.Call, id, message string) {
	if r := []rune(message); len(r) > 500 {
		message = string(r[:500])
	}
	_, err := c.DB.Exec(c.Context(), `UPDATE vdc_moves SET status = 'failed', error = $2, finished_at = $3, updated_at = $3, holder = NULL WHERE id = $1 AND `+activeMove, id, message, now())
	if err != nil {
		c.Log.Error("cannot store the end of a move", "move", id, "error", err)
	}
}

// begin marks a move as followed by this process. It is false when it is.
func (mv *mover) begin(id string) bool {
	mv.mu.Lock()
	defer mv.mu.Unlock()
	if mv.following[id] {
		return false
	}
	mv.following[id] = true
	return true
}

func (mv *mover) end(id string) {
	mv.mu.Lock()
	defer mv.mu.Unlock()
	delete(mv.following, id)
}

// follow takes a move to its end. After an error the row stays as it is, and the
// job that takes up moves tries again.
func (mv *mover) follow(c *api.Call, id string) {
	if !mv.begin(id) {
		return
	}
	defer mv.end(id)
	c, cancel := background(c)
	defer cancel()
	if err := mv.followOn(c, id); err != nil && !errors.Is(err, errTaken) {
		c.Log.Error("cannot follow a move, it is taken up again later", "move", id, "error", err)
	}
}

func (mv *mover) followOn(c *api.Call, id string) error {
	r, err := mv.read(c, id)
	if err != nil {
		return err
	}
	from, err := open(c, r.from, r.tenant)
	if err != nil {
		return err
	}
	if r.status == "finalizing" {
		// Whether the source is still there was only in the memory of the one
		// who followed before.
		left := false
		if r.remove {
			_, err := proxmox.Get[object](c.Context(), c.Proxmox, from, at(r.node, "qemu", r.vmid)+"/config")
			if left = err == nil; err != nil && !gone(err) {
				return err
			}
		}
		return mv.finish(c, r, left)
	}
	if r.status != "copying" || r.task == "" {
		return nil
	}
	to, err := open(c, r.to, r.tenant)
	if err != nil {
		return err
	}
	j := journey{from: from, to: to, kind: "qemu", task: r.task, node: r.node, vmid: r.vmid, landing: r.landing, remove: r.remove, every: 5 * time.Second, mine: mv.pulse(c, id)}
	end, exit, left, err := j.watch(c)
	switch {
	case err != nil:
		return err
	case end == copied:
		return mv.finish(c, r, r.remove && left)
	case end == failed:
		mv.fail(c, id, "The copy failed ("+exit+"); the VM stays in its source vDC")
	case end == unclear:
		mv.fail(c, id, unclearEnd)
	default:
		mv.fail(c, id, "The copy did not finish in time; check the migration task on the source cluster")
	}
	return nil
}

const unclearEnd = "It is not known how the copy ended; check the migration task on the source cluster"

type warning struct {
	Code    string `json:"code"`
	Context object `json:"context,omitempty"`
}

// finish makes a machine that has arrived part of its new datacenter: its pool,
// the limits of its storage policies and its addresses. left says that the
// source is still there although it should not be.
func (mv *mover) finish(c *api.Call, r *row, left bool) error {
	tag, err := c.DB.Exec(c.Context(), `UPDATE vdc_moves SET status = 'finalizing', heartbeat_at = $3, updated_at = $3 WHERE id = $1 AND holder = $2 AND `+activeMove, r.id, mv.holder, now())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errTaken
	}
	target, err := one(c.Context(), c.DB, `v.id = $1`, r.target)
	if err != nil {
		return err
	}
	if target == nil {
		mv.fail(c, r.id, "The target vDC no longer exists; the VM landed outside any vDC")
		return nil
	}
	home, err := one(c.Context(), c.DB, `v.id = $1`, r.home)
	if err != nil {
		return err
	}
	to, err := open(c, r.to, r.tenant)
	if err != nil {
		return err
	}
	var warnings []warning
	if left {
		warnings = append(warnings, warning{Code: "SOURCE_LEFT"})
	}
	if err := joinPool(c, to, target.pool, r.landing.vmid); err != nil {
		mv.fail(c, r.id, "The VM landed on the target cluster but could not join the vDC pool: "+err.Error())
		return nil
	}
	if err := r.limit(c, to, home, target); err != nil {
		c.Log.Warn("cannot write the limits of storage policies after a move", "move", r.id, "error", err)
		warnings = append(warnings, warning{Code: "CAPS_NOT_APPLIED"})
	}
	kept := false
	if home != nil && r.remove && !left {
		from, err := open(c, r.from, r.tenant)
		if err == nil {
			err = leavePool(c, from, home.pool, r.vmid)
		}
		if err != nil {
			c.Log.Warn("cannot take a moved machine out of its old pool", "move", r.id, "error", err)
			kept = true
		}
	}
	here := walls.Guest{Conn: to, Kind: "qemu", Node: r.landing.node}
	if here.VMID, err = strconv.Atoi(r.landing.vmid); err != nil {
		return err
	}
	wall, err := walls.Arrive(c.Context(), c.Kit, here, r.from, r.Bridges)
	if err != nil {
		return err
	}
	err = c.Tx(func(tx pgx.Tx) error {
		released, err := r.moveAddresses(c.Context(), tx, target)
		if err != nil {
			return err
		}
		warnings = append(warnings, released...)
		if err := guests.MoveWall(c.Context(), tx, r.from, r.vmid, r.to, r.landing.vmid, target.id, !r.remove || left); err != nil {
			return err
		}
		if kept {
			warnings = append(warnings, warning{Code: "SOURCE_POOL_ENTRY_LEFT"})
		}
		var stored any
		if len(warnings) > 0 {
			stored = warnings
		}
		tag, err := tx.Exec(c.Context(), `UPDATE vdc_moves SET status = 'done', warnings = $2, finished_at = $3, updated_at = $3, holder = NULL WHERE id = $1 AND status = 'finalizing'`, r.id, stored, now())
		if err == nil && tag.RowsAffected() == 0 {
			err = errTaken
		}
		return err
	})
	if err != nil {
		return err
	}
	if wall != nil {
		if err := wall.Protect(c.Context()); err != nil {
			c.Log.Warn("a machine has no wall after a move", "move", r.id, "error", err)
		}
	} else {
		wallArrives(c, to, "qemu", r.landing)
	}
	from := r.home
	if home != nil {
		from = home.name
	}
	codes := []string{}
	for _, w := range warnings {
		codes = append(codes, w.Code)
	}
	if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "migrate", Category: "vms", ResourceType: "qemu", ResourceID: r.landing.vmid, ResourceName: r.name, Tenant: r.tenant, Email: r.by,
		Details: object{"kind": "vdc-move", "moveId": r.id, "fromVdc": from, "toVdc": target.name, "warnings": codes}}); err != nil {
		c.Log.Error("cannot record a move", "move", r.id, "error", err)
	}
	return nil
}

// wallArrives brings the wall of a guest up to date where it is now. The job does it
// when this fails.
func wallArrives(c *api.Call, to proxmox.Connection, kind string, at landing) {
	vmid, err := strconv.Atoi(at.vmid)
	if err == nil {
		err = walls.Refresh(c.Context(), c.Kit, walls.Guest{Conn: to, Kind: kind, Node: at.node, VMID: vmid})
	}
	if err != nil {
		c.Log.Warn("the wall of a guest is not up to date after a move", "connection", to.ID, "vmid", at.vmid, "error", err)
	}
}

// joinPool puts a guest into a pool. A lost answer is checked.
func joinPool(c *api.Call, conn proxmox.Connection, pool, vmid string) error {
	path := "/pools/" + proxmox.Escape(pool)
	_, err := change(c, conn, http.MethodPut, path, proxmox.Form{{"vms", vmid}, {"allow-move", "1"}})
	if err == nil {
		return nil
	}
	if now, read := proxmox.Get[struct{ Members []object }](c.Context(), c.Proxmox, conn, path); read == nil && find(now.Members, vmid) != nil {
		return nil
	}
	return err
}

// limit writes the limits of the target's storage policies on the disks that
// came along.
func (r *row) limit(c *api.Call, conn proxmox.Connection, home, target *datacenter) error {
	path := at(r.landing.node, "qemu", r.landing.vmid) + "/config"
	config, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, path)
	if err != nil {
		return err
	}
	came := map[string]bool{} // storages of the target, with whether a policy limited the disks before
	for from, to := range r.Storages {
		came[to] = came[to] || home != nil && home.policyOn(from) != nil
	}
	limits := target.limits()
	var form proxmox.Form
	for _, key := range slices.Sorted(maps.Keys(config)) {
		line := loose.Text(config[key])
		d, ok := provision.ParseDrive(line)
		had, mapped := came[d.Storage]
		if !ok || !mapped || !dataDisk.MatchString(key) || d.Option("media") == "cdrom" {
			continue
		}
		if next := limited(line, limits, had); next != line {
			form.Add(key, next)
		}
	}
	if len(form) == 0 {
		return nil
	}
	_, err = change(c, conn, http.MethodPut, path, form)
	return err
}

// moveAddresses gives the addresses of the machine to its new datacenter. Only a
// network that both have in common keeps them. The others are released.
func (r *row) moveAddresses(ctx context.Context, tx pgx.Tx, target *datacenter) (out []warning, err error) {
	type address struct{ ID, IP, Bridge, Wide string }
	rows, err := tx.Query(ctx, `SELECT a.id, a.ip, n.pve_name, coalesce(w.tenant_network_id, '') FROM vdc_ipam_allocations a JOIN vdc_vnets n ON n.id = a.vnet_id
		LEFT JOIN tenant_network_members w ON w.vnet_id = n.id WHERE a.connection_id = $1 AND a.vmid = $2::int AND a.vdc_id = $3 ORDER BY a.id FOR UPDATE OF a`, r.from, r.vmid, r.home)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[address])
	if err != nil {
		return nil, err
	}
	vmid, _ := strconv.Atoi(r.landing.vmid)
	for _, a := range all {
		i := slices.IndexFunc(target.networks, func(n network) bool { return a.Wide != "" && n.Wide == a.Wide && n.Bridge == r.Bridges[a.Bridge] })
		if i >= 0 {
			_, err = tx.Exec(ctx, `UPDATE vdc_ipam_allocations SET vdc_id = $2, vnet_id = $3, connection_id = $4, vmid = $5 WHERE id = $1`, a.ID, target.id, target.networks[i].VNet, r.to, vmid)
		} else {
			_, err = tx.Exec(ctx, `DELETE FROM vdc_ipam_allocations WHERE id = $1`, a.ID)
			out = append(out, warning{Code: "ADDRESS_RELEASED", Context: object{"ip": a.IP}})
		}
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

const (
	leaseName      = "vdc-moves" // of Node too
	leaseFor       = 3 * time.Minute
	reconcileFirst = 15 * time.Second
	reconcileEvery = time.Minute
	staleAfter     = 2 * time.Minute
	// giveUpAfter ends a move whose copy could not be looked up for so long.
	giveUpAfter = 24 * time.Hour
)

// reconcile takes up the moves nobody follows, after a restart for example. One
// process does it at a time.
func (mv *mover) reconcile(ctx context.Context, k *api.Kit) {
	held := lease.New(k.DB, k.Getenv, leaseName, leaseFor)
	defer held.Release()
	for wait := reconcileFirst; ; wait = reconcileEvery {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		mine, err := held.Take(ctx)
		if err == nil && mine {
			err = mv.takeUp(ctx, k)
		}
		if err != nil && ctx.Err() == nil {
			k.Log.Error("cannot take up moves", "error", err)
		}
	}
}

// takeUp looks once for moves that nobody follows.
func (mv *mover) takeUp(ctx context.Context, k *api.Kit) error {
	type stale struct {
		ID, Status string
		Beat       *time.Time
	}
	rows, err := k.DB.Query(ctx, `SELECT id, status, heartbeat_at FROM vdc_moves WHERE `+activeMove+` AND (heartbeat_at IS NULL OR heartbeat_at < $1) ORDER BY heartbeat_at NULLS FIRST LIMIT 20`, now().Add(-staleAfter))
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stale])
	if err != nil {
		return err
	}
	c := system(ctx, k)
	for _, s := range all {
		// Whoever changes the row first has it.
		claim := func(set string, args ...any) (bool, error) {
			tag, err := k.DB.Exec(ctx, `UPDATE vdc_moves SET `+set+`, heartbeat_at = $1, updated_at = $1 WHERE id = $2 AND status = $3 AND heartbeat_at IS NOT DISTINCT FROM $4`,
				append([]any{now(), s.ID, s.Status, s.Beat}, args...)...)
			return err == nil && tag.RowsAffected() == 1, err
		}
		mine, err := claim(`holder = $5`, mv.holder)
		if err != nil {
			return err
		}
		if !mine {
			continue
		}
		if s.Status == "queued" {
			if mine, err = mv.findQueued(c, s.ID); err != nil {
				k.Log.Error("cannot look for the copy of a move", "move", s.ID, "error", err)
			}
		}
		if mine {
			go mv.guarded(c, s.ID, func() { mv.follow(c, s.ID) })
		}
	}
	return nil
}

// findQueued looks whether the copy of a move started before anyone stored its
// task. It is true when it did.
func (mv *mover) findQueued(c *api.Call, id string) (bool, error) {
	r, err := mv.read(c, id)
	if err != nil {
		return false, err
	}
	state, task := unknown, ""
	if conn, err := open(c, r.from, r.tenant); err == nil {
		task, state = findCopy(c, conn, r.node, r.vmid, r.landing, r.created.Add(-30*time.Second), 1, 0)
	}
	switch {
	case state == started:
		_, err := c.DB.Exec(c.Context(), `UPDATE vdc_moves SET status = 'copying', upid = $2, updated_at = $3 WHERE id = $1 AND status = 'queued'`, id, task, now())
		return err == nil, err
	case state == notStarted:
		mv.fail(c, id, "Interrupted before the copy started; the VM was not moved")
	case time.Since(r.created) > giveUpAfter:
		mv.fail(c, id, "The source cluster could not be read to confirm the copy; check the migration task on the source cluster")
	}
	return false, nil
}
