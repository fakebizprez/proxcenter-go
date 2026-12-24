package migrations

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/hypervisors"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// newVM is a machine of a new batch.
type newVM struct {
	loose.Object
	batchVM
	name   *string
	config object
}

// create makes a batch, or nothing when one of its machines is refused, and
// starts its first jobs.
func (r routes) create(c *api.Call) error {
	if _, err := may(c); err != nil {
		return err
	}
	w, vms, together, err := wishOf(c)
	if err != nil {
		return err
	}
	var from struct{ kind, sub, address string }
	for i, vm := range vms {
		err := func() error {
			if err := vm.read(w); err != nil {
				return err
			}
			if i == 0 {
				if err := w.read(); err != nil {
					return err
				}
			}
			if err := w.admit(c, vm.Node); err != nil {
				return err
			}
			if i == 0 {
				if err := w.readRun(); err != nil {
					return err
				}
				from.kind, from.sub, from.address, err = endsOf(c, w.source, w.target)
				if err := cmp.Or(err, w.fits(from.kind, from.sub)); err != nil {
					return err
				}
			}
			return notMoving(c.Context(), c.DB, c.Caller.Tenant, w.source, vm.ID)
		}()
		if err != nil {
			return about(err, vm.Object["sourceVmId"])
		}
	}
	conn, err := w.wholly(c)
	if err != nil {
		return err
	}
	if err := w.ready(c, conn, from.kind, vms); err != nil {
		return err
	}

	batch, jobs := ids.CUID(), []string{}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := lockSource(c.Context(), tx, w.source); err != nil {
			return err
		}
		if _, err := tx.Exec(c.Context(), `INSERT INTO migration_batches (id, tenant_id, created_by, source_connection_id, target_connection_id, concurrency, copy_rate_limit, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'running', now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`, batch, c.Caller.Tenant, c.Caller.UserID, w.source, w.target, together, w.limit); err != nil {
			return err
		}
		for i, vm := range vms {
			if err := notMoving(c.Context(), tx, c.Caller.Tenant, w.source, vm.ID); err != nil {
				return about(err, vm.ID)
			}
			job := ids.CUID()
			if _, err := tx.Exec(c.Context(), `INSERT INTO migration_jobs (id, tenant_id, source_connection_id, source_vm_id, source_vm_name, source_host, target_connection_id, target_node, target_storage, config, status, current_step, created_by, batch_id, batch_order, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'queued', 'queued', $11, $12, $13, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC')`,
				job, c.Caller.Tenant, w.source, vm.ID, vm.name, from.address, w.target, vm.Node, w.storage, vm.stored(w), c.Caller.UserID, batch, i); err != nil {
				return err
			}
			jobs = append(jobs, job)
		}
		return nil
	})
	if err != nil {
		return err
	}
	r.Pump(batch)
	return ok(c, object{"batchId": batch, "jobIds": jobs})
}

// about adds to a refusal which machine it is about.
func about(err error, vm any) error {
	var r *api.Refusal
	if !errors.As(err, &r) {
		return err
	}
	body := object{"error": r.Error(), "sourceVmId": vm}
	if m, ok := r.Body.(object); ok {
		body["error"], body["jobId"] = m["error"], m["jobId"]
	}
	return &api.Refusal{Status: r.Status, Body: body}
}

const (
	usualTogether = 5
	mostTogether  = 20
)

// wishOf reads what the machines of a batch have in common, the machines, and
// how many may move at once.
func wishOf(c *api.Call) (w *wish, vms []*newVM, together int, err error) {
	raw, err := io.ReadAll(c.R.Body)
	if err != nil {
		return nil, nil, 0, err
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		v = nil
	}
	o, valid := entry(v)
	if !valid {
		return nil, nil, 0, bad("Invalid JSON")
	}
	w = &wish{Object: o, source: o.String("sourceConnectionId"), target: o.String("targetConnectionId"), storage: o.String("targetStorage"), config: object{}}
	limit, _, err := settingOf(c.Context(), c.DB, c.Caller.Tenant, w.target, "migrationMaxParallel")
	if err != nil {
		return nil, nil, 0, err
	}
	if limit < 1 {
		limit = usualTogether
	}
	limit = min(limit, mostTogether)
	together = 1
	if v := o["concurrency"]; v != nil {
		if together, valid = loose.Whole(v); !valid || together < 1 || together > limit {
			return nil, nil, 0, bad("concurrency must be an integer between 1 and " + strconv.Itoa(limit))
		}
	}
	list, _ := o["vms"].([]any)
	seen := map[string]bool{}
	valid, disks, twice := len(list) > 0 && len(list) <= mostMachines, o.Has("disks"), false
	for _, v := range list {
		vm, known := entry(v)
		id := loose.Text(vm["sourceVmId"])
		valid, disks, twice = valid && known, disks || vm.Has("disks"), twice || seen[id]
		seen[id] = true
		vms = append(vms, &newVM{Object: vm})
	}
	switch {
	case !valid:
		err = bad("vms must list between 1 and 500 VMs")
	case disks:
		err = bad("disks (per-disk storage) is not available for a batch: every VM of a batch goes to targetStorage")
	case setsAddress(o["nics"]):
		err = bad(`A batch cannot set a custom MAC address: use macPolicy "keep" or "regenerate"`)
	case twice:
		err = bad("A VM appears twice in the batch")
	}
	return w, vms, together, err
}

// setsAddress reports whether a card gets an address of the caller, which many
// machines would then share.
func setsAddress(cards any) bool {
	list, _ := cards.([]any)
	return slices.ContainsFunc(list, func(v any) bool {
		o, _ := entry(v)
		return o["macMode"] == "custom" || set(o["mac"])
	})
}

// read reads what is about one machine.
func (vm *newVM) read(w *wish) (err error) {
	vm.ID, vm.Node, vm.Estimate = vm.String("sourceVmId"), vm.String("targetNode"), estimate(vm.Object["diskBytes"])
	switch {
	case w.source == "" || !loose.Truthy(vm.Object["sourceVmId"]) || w.target == "" || vm.Node == "" || w.storage == "":
		return bad("Missing required fields")
	case !machineForm.MatchString(vm.ID):
		return bad("Invalid sourceVmId")
	case !nodeForm.MatchString(vm.Node):
		return bad("Invalid targetNode")
	}
	vm.config = object{}
	for _, name := range []string{"vcenterDatacenter", "vcenterCluster", "vcenterHost"} {
		text, err := plain(vm.Object, name)
		if err != nil {
			return err
		}
		if text != "" {
			vm.config[name] = text
		}
	}
	if vm.Name, err = plain(vm.Object, "sourceVmName"); err != nil {
		return err
	}
	if v, sent := vm.Object["sourceVmName"]; sent {
		vm.config["sourceVmName"] = v
	}
	if vm.Name == "" {
		vm.Name = vm.ID
	} else {
		vm.name = &vm.Name
	}
	return nil
}

// stored is the config of the job of a machine.
func (vm *newVM) stored(w *wish) object {
	out := object{"sourceConnectionId": w.source, "sourceVmId": vm.ID, "targetConnectionId": w.target, "targetNode": vm.Node, "targetStorage": w.storage}
	for _, from := range []object{w.config, vm.config} {
		for name, v := range from {
			out[name] = v
		}
	}
	return out
}

// admit checks the rights to move a machine to a node.
func (w *wish) admit(c *api.Call, node string) error {
	if err := owns(c, w.source, w.target); err != nil {
		return err
	}
	if err := mayMove(c, w.source, w.target, node); err != nil {
		return err
	}
	// Choosing an adapter changes a setting of the whole host of a vCenter.
	if w.device != "" {
		if err := c.Can("connection.manage", authz.Connection(w.source)); err != nil {
			return err
		}
	}
	// A tenant needs the right to choose a VLAN or an address, as for a card it
	// changes.
	if c.Caller.Tenant == authz.DefaultTenant {
		return nil
	}
	on := w.guest(node)
	if w.macs != nil {
		if err := c.Can("vm.config.nic.mac", on); err != nil {
			return err
		}
	}
	if w.tagged {
		return c.Can("vm.config.nic.vlan", on)
	}
	return nil
}

// guest is what a right on the cards of the new machine is checked on: the
// machine when its number is chosen, or else the target.
func (w *wish) guest(node string) authz.Resource {
	if w.vmid != 0 {
		return authz.VM(w.target, node, "qemu", strconv.Itoa(w.vmid))
	}
	return authz.Connection(w.target)
}

// endsOf reads the source, and makes sure that the target is a cluster.
func endsOf(c *api.Call, source, target string) (kind, sub, address string, err error) {
	err = c.DB.QueryRow(c.Context(), `SELECT type, coalesce(sub_type, ''), "baseUrl" FROM "Connection" WHERE id = $1 AND tenant_id = $2 AND type IN ('vmware', 'xcpng', 'hyperv', 'nutanix')`, source, c.Caller.Tenant).Scan(&kind, &sub, &address)
	if errors.Is(err, pgx.ErrNoRows) {
		err = api.Refuse(http.StatusNotFound, "Source hypervisor connection not found (must be vmware, xcpng, hyperv, or nutanix)")
	}
	if err != nil {
		return "", "", "", err
	}
	if of, err := kindOf(c, target); of != "pve" || err != nil {
		if err == nil || errors.Is(err, errNoConnection) {
			err = api.Refuse(http.StatusNotFound, "Proxmox connection not found")
		}
		return "", "", "", err
	}
	return kind, sub, address, nil
}

// notMoving refuses a machine that has a job which is not over.
func notMoving(ctx context.Context, db authz.Querier, tenant, source, vm string) error {
	var id, status string
	err := db.QueryRow(ctx, `SELECT id, status FROM migration_jobs WHERE tenant_id = $1 AND source_connection_id = $2 AND source_vm_id = $3 AND status NOT IN ('completed', 'failed', 'cancelled') ORDER BY started_at DESC LIMIT 1`,
		tenant, source, vm).Scan(&id, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return &api.Refusal{Status: http.StatusConflict, Body: object{
		"error": "A migration of this source VM is already in progress (job " + id + ", " + status + "). Wait for it to finish or cancel it before starting another.", "jobId": id,
	}}
}

// wholly checks the rights that a batch needs besides those for its machines:
// to view both ends, which the last checks read, and to migrate between all of
// both, as steering the batch does.
func (w *wish) wholly(c *api.Call) (proxmox.Connection, error) {
	for _, right := range []string{"connection.view", permission} {
		for _, id := range []string{w.source, w.target} {
			if err := c.Can(right, authz.Connection(id)); err != nil {
				return proxmox.Connection{}, err
			}
		}
	}
	return c.PVE(w.target)
}

// ready makes sure that the nodes can take the machines, because otherwise every
// job would start and fail.
func (w *wish) ready(c *api.Call, conn proxmox.Connection, kind string, all []*newVM) error {
	vms, nodes := make([]batchVM, len(all)), []string{}
	for i, vm := range all {
		vms[i] = vm.batchVM
		if !slices.Contains(nodes, vm.Node) {
			nodes = append(nodes, vm.Node)
		}
	}
	if w.is("warm") {
		if kind == "vmware" {
			plan, err := placeCopies(c, conn, w.source, w.device, vms, nodes, false)
			if err != nil {
				return err
			}
			if err := troubles(plan.Problems, func(p any) string {
				u, _ := p.(unreachable)
				return u.Message
			}); err != nil {
				return err
			}
		}
		problems, err := unready(c, conn, w.source, kind, nodes)
		if err != nil {
			return err
		}
		if err := troubles(problems, func(p unprepared) string { return p.Message }); err != nil {
			return err
		}
	}
	sizes, err := sizesOf(c, w.source, vms)
	if err != nil {
		return err
	}
	space := fit(w.storage, vms, sizes, func(node string) (storageStatus, error) { return readStorage(c, conn, node, w.storage) })
	return troubles(space.Problems, func(s shortage) string { return s.Message })
}

// troubles refuses a batch with problems.
func troubles[T any](problems []T, worded func(T) string) error {
	if len(problems) == 0 {
		return nil
	}
	var texts []string
	for _, p := range problems {
		texts = append(texts, worded(p))
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: struct {
		web.Error
		Problems []T `json:"problems"`
	}{web.Error{Error: strings.Join(texts, "; ")}, problems}}
}

// unprepared is a node that cannot run a warm migration.
type unprepared struct {
	Node    string   `json:"node"`
	Missing []string `json:"missing"`
	Message string   `json:"message"`
}

const readyTime = 30 * time.Second

// unready lists the nodes that lack what a warm migration reads its source
// with. One that does not answer in time counts as such.
func unready(c *api.Call, conn proxmox.Connection, source, kind string, nodes []string) ([]unprepared, error) {
	version := ""
	if kind == "vmware" {
		s, known, err := openSource(c, source, kind)
		if err != nil || !known {
			return nil, cmp.Or(err, errNoConnection)
		}
		if version, err = hypervisors.APIVersionOf(c.Context(), s); err != nil {
			if _, err := told(err); err != nil {
				return nil, err
			}
		}
	}
	ctx, cancel := context.WithTimeout(c.Context(), readyTime)
	defer cancel()
	found := each(ctx, nodes, atOnce, func(ctx context.Context, name string) (readiness, error) {
		n, err := runNode(c, conn, name)
		if err != nil {
			return readiness{}, err
		}
		if kind == "xcpng" {
			return n.blockTools(ctx)
		}
		r, err := n.library(ctx, kitFolder)
		if v := judgeSource(version, r.Library); err == nil && v != nil && v.Blocked {
			r.OK, r.Error = false, v.Message
		}
		return r, err
	})
	if err := c.Context().Err(); err != nil {
		return nil, err
	}
	var out []unprepared
	for i, name := range nodes {
		r := found[i]
		if r == nil {
			out = append(out, unprepared{name, []string{}, name + ": the warm-migration readiness check failed or did not answer in time"})
			continue
		}
		if r.OK {
			continue
		}
		why := cmp.Or(r.Error, "missing "+strings.Join(r.Missing, ", "))
		if r.Error == "" && len(r.Missing) == 0 {
			why = "not ready"
		}
		out = append(out, unprepared{name, r.Missing, name + " is not ready for warm migration: " + why})
	}
	return out, nil
}
