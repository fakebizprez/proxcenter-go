package provision

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/firewall"
	"github.com/fakebizprez/proxcenter-go/backend/gpu"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

type cloneInput struct {
	Name, Storage, Target, Snapname string
	HA                              bool

	full, saysFull bool
	vmid           int
	body           loose.Object // as it came
}

func readClone(c *api.Call) (in cloneInput, err error) {
	v, err := readJSON(c)
	if err != nil {
		return in, err
	}
	issues, err := cloneForm.Decode(v, &in)
	if err != nil {
		return in, err
	}
	body, ok := v.(map[string]any)
	if !ok {
		return in, wrong(issues)
	}
	in.body = body
	add := func(name, message string) {
		issues = append(issues, s.Issue{"path": []any{name}, "message": message})
	}
	switch id := body["newid"].(type) {
	case float64:
		n, whole := loose.Whole(id)
		if !whole {
			add("newid", "Invalid input")
		} else if n < 100 {
			add("newid", "Too small: expected number to be >=100")
		}
		in.vmid = n
	case string:
		n, ok := loose.Whole(id)
		if id == "" {
			add("newid", "Too small: expected string to have >=1 characters")
		} else if !ok || n < 1 {
			add("newid", "Invalid input")
		}
		in.vmid = n
	default:
		add("newid", "Invalid input")
	}
	switch full := body["full"].(type) {
	case bool:
		in.full, in.saysFull = full, true
	case float64:
		in.full, in.saysFull = full == 1, true
	default:
		if in.body.Has("full") {
			add("full", "Invalid input")
		}
	}
	return in, wrong(issues)
}

func (p *progress) clone(c *api.Call) error {
	kind := c.Param("type")
	if kind != "qemu" && kind != "lxc" {
		return bad("Type must be 'qemu' or 'lxc'")
	}
	if err := c.Can("vm.clone", onPath(c)); err != nil {
		return err
	}
	g, err := open(c, false)
	if err != nil {
		return err
	}
	in, err := readClone(c)
	if err != nil {
		return err
	}
	if err := c.Tenants.CheckVMID(c.Context(), c.Clusters(), c.Caller.Tenant, in.vmid); err != nil {
		return err
	}
	mine, err := cluster(c, g.conn.ID)
	if err != nil {
		return err
	}
	copied := guest{g.conn, g.kind, g.node, strconv.Itoa(in.vmid)}
	if in.Target != "" {
		copied.node = in.Target
	}
	if err := tenant.CheckGuestPath(copied.kind, copied.node, copied.vmid); err != nil {
		return err
	}
	var policies map[string]tenant.StoragePolicy
	if mine != nil {
		policies = mine.Policies
		if in.Storage != "" {
			if err := checkTarget(mine, in.Storage, `Storage "`+in.Storage+`" is not authorised for this tenant.`); err != nil {
				return err
			}
		}
	}

	from := "/config"
	if in.Snapname != "" {
		from = "/snapshot/" + proxmox.Escape(in.Snapname) + "/config"
	}
	source, err := proxmox.Get[object](c.Context(), c.Proxmox, g.conn, g.path(from))
	if err != nil {
		return err
	}
	var hold quota.Hold
	defer hold.Release()
	pool, unlock, err := copied.forCopy(c, g, in, source, &hold)
	if err != nil {
		return err
	}
	defer unlock()
	if err := checkNetworks(c, g.conn.ID, in.body); err != nil {
		return err
	}
	managed := false
	if g.kind == "qemu" {
		cards, err := managedCards(c.Context(), c.Kit, g.conn.ID, source)
		if err != nil {
			return err
		}
		managed = len(cards) > 0
	}
	if in.HA {
		err := CheckHA(c, g.conn, func() ([]string, error) {
			if in.Storage != "" {
				return []string{in.Storage}, nil
			}
			return storagesOf(source), nil
		})
		if err != nil {
			return err
		}
	}

	brought, err := copied.broughtBy(c, pool, source)
	if err != nil {
		return err
	}
	original := g.walled()
	wall, err := walls.Expect(c.Context(), c.Kit, copied.walled(), source, &original)
	if err != nil {
		return err
	}
	raw, err := post(c, g.conn, g.path("/clone"), in.form(g.kind, pool))
	task := taskOf(raw)
	hold.Settle(c.Kit, g.conn, g.node, task, err)
	unlock()
	if err != nil {
		wall.Failed(c.Context(), err)
		return err
	}
	p.follow(c, g, copied, in, task, brought, managed, wall, policies)

	details := object{"newVmId": in.vmid}
	if in.body.Has("name") {
		details["newName"] = in.Name
	}
	if in.HA {
		details["ha"] = true
	}
	if err := g.record(c, "clone", details); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, struct {
		Data    json.RawMessage `json:"data"`
		Message string          `json:"message"`
	}{raw, "Clone operation started"})
}

// form is what Proxmox gets. It takes a storage and a format only with full=1.
func (in cloneInput) form(kind, pool string) proxmox.Form {
	form := proxmox.Form{}
	for _, key := range pveform.Keys(in.body) {
		value := in.body[key]
		if key == "full" || key == "ha" || kind == "lxc" && key == "format" || value == nil || value == "" {
			continue
		}
		switch {
		case key == "newid":
			value = strconv.Itoa(in.vmid)
		case key == "name" && kind == "lxc":
			key = "hostname"
		}
		form.Add(key, pveform.Text(value))
	}
	if in.saysFull {
		form.Add("full", pveform.Flag(in.full))
	}
	if pool != "" {
		pveform.Set(&form, "pool", pool)
	}
	return form
}

// forCopy holds a copy to the limits of the caller's virtual datacenter, if it
// has one there, and returns the pool the copy must be in. unlock lets others
// ask for graphics cards again: call it when Proxmox has the request.
func (g guest) forCopy(c *api.Call, from guest, in cloneInput, source object, hold *quota.Hold) (pool string, unlock func(), err error) {
	none := func() {}
	d, err := quota.Of(c.Context(), c.DB, c.Caller.Tenant, g.conn.ID, from.node)
	if d == nil || err != nil {
		return "", none, err
	}
	if !d.Has(g.node) {
		return "", none, quota.ErrNode
	}
	more := &growth{}
	// Proxmox copies the disks of anything but a template.
	if in.full || source["template"] != 1.0 {
		if more, err = sizes(source, g.kind); err != nil {
			return "", none, err
		}
		more = more.onto(in.Storage)
	}
	vcpus, err := processors(c, d, g.conn, g.node, g.kind, source)
	if err != nil {
		return "", none, err
	}
	err = d.Reserve(c, g.conn, from.node, g.vmid, quota.Amount{
		VCPUs: vcpus, Memory: Memory(source), Storage: more.all, ByStorage: more.on, VMs: 1,
	}, hold)
	if err != nil || g.kind != "qemu" {
		return d.Pool, none, err
	}
	devices := gpu.HostPCI(source)
	if in.Snapname == "" {
		// A card that leaves a running guest goes with the copy all the same.
		held, err := gpu.HeldDevices(c, g.conn, from.node, from.vmid)
		if err != nil {
			return "", none, err
		}
		for key, values := range held {
			if len(values) > 0 {
				devices[key] = values[0]
			}
		}
	}
	unlock, err = g.admit(c, d, devices, "", hold)
	return d.Pool, unlock, err
}

// admit holds the graphics cards of a new guest to the limits of a virtual
// datacenter.
func (g guest) admit(c *api.Call, d *quota.Datacenter, devices object, replaced string, hold *quota.Hold) (unlock func(), err error) {
	if len(devices) == 0 {
		return func() {}, nil
	}
	unlock, err = gpu.LockDatacenter(c, d.ID)
	if err != nil {
		return nil, err
	}
	release, err := gpu.Admit(c, g.conn, d.ID, d.Pool, g.node, g.vmid, devices, replaced)
	if err != nil {
		unlock()
		return nil, err
	}
	hold.Add(release)
	return unlock, nil
}

// managedCards returns the network cards of a configuration that are on a
// network whose addresses are managed here.
func managedCards(ctx context.Context, k *api.Kit, connection string, config object) ([]string, error) {
	var cards []string
	for _, key := range pveform.Keys(config) {
		if !isCard(key) {
			continue
		}
		subnet, err := ipam.ByBridge(ctx, k.DB, connection, bridgeOf(text(config[key])))
		if err != nil {
			return nil, err
		}
		if subnet != nil {
			cards = append(cards, key)
		}
	}
	return cards, nil
}

// follow finishes a copy when its task has ended: the public card of its source goes, then
// come its addresses, its wall, the limits of its disks and high availability. The copy
// itself always stays. High availability starts it, so it comes last, and not with that
// card or without the wall.
func (p *progress) follow(c *api.Call, from, copied guest, in cloneInput, task string, brought *publicips.Brought, managed bool, wall *walls.New, policies map[string]tenant.StoragePolicy) {
	var steps []string
	if brought != nil {
		steps = append(steps, "public-card")
	}
	if managed {
		steps = append(steps, "ipam")
	}
	if wall != nil {
		steps = append(steps, "walls")
	}
	if len(policies) > 0 {
		steps = append(steps, "qos")
	}
	if in.HA {
		steps = append(steps, "ha")
	}
	end := p.begin(copied.conn.ID, copied.vmid, steps...)
	if len(steps) == 0 {
		return
	}
	k, ctx := c.Kit, audit.Later(c.R).Context()
	done := func(step string, err error) {
		if err != nil {
			k.Log.Error("a copied guest is not finished", "connection", copied.conn.ID, "vmid", copied.vmid, "step", step, "error", err)
		}
		end(step, err)
	}
	wait := func(w proxmox.TaskWait) error {
		if task == "" {
			return nil
		}
		return k.Proxmox.WaitForTask(ctx, from.conn, from.node, task, w)
	}
	go func() {
		var public error
		if brought != nil {
			if public = wait(proxmox.TaskWait{AcceptWarnings: true}); public == nil {
				public = publicips.TakeOut(ctx, k, copied.walled(), brought)
			}
			if public != nil {
				public = errors.New(firewall.Said(public))
			}
			done("public-card", public)
		}
		if managed {
			err := wait(proxmox.TaskWait{})
			if err == nil {
				err = copied.giveAddresses(ctx, k, in.Name)
			}
			done("ipam", copied.orRelease(ctx, k, err))
		}
		var open error
		if wall != nil {
			if open = wait(proxmox.TaskWait{AcceptWarnings: true}); open == nil {
				open = wall.Protect(ctx)
			} else if ended := (*proxmox.TaskError)(nil); errors.As(open, &ended) {
				wall.Failed(ctx, open)
			}
			if open != nil {
				open = errors.New(firewall.Said(open))
			}
			done("walls", open)
		}
		if len(policies) > 0 {
			if err := wait(proxmox.TaskWait{}); err != nil {
				done("qos", taskFailed{err})
			} else {
				done("qos", guests.WriteLimits(ctx, k.Proxmox, copied.conn, copied.kind, copied.node, copied.vmid, policies))
			}
		}
		if in.HA {
			err := wait(proxmox.TaskWait{AcceptWarnings: true})
			switch {
			case err != nil:
			case public != nil:
				err = errors.New("the copy was not started, because it may still have the public card of its source")
			case open != nil:
				err = errors.New("the copy was not started, because it has no wall")
			}
			if err == nil {
				err = AddHA(ctx, k.Proxmox, copied.conn, copied.kind, copied.vmid, "started")
			}
			done("ha", err)
		}
	}()
}

type taskFailed struct{ error }

func (e taskFailed) Error() string { return "the clone task did not end: " + e.error.Error() }

func (g guest) put(ctx context.Context, k *api.Kit, form proxmox.Form) error {
	_, err := k.Proxmox.PVE(ctx, g.conn, proxmox.Request{Method: http.MethodPut, Path: g.path("/config"), Body: form})
	return err
}

// giveAddresses gives a copy its own addresses on the networks where they are
// managed here. Proxmox copies those of the source, both of the card and of the
// machine.
func (g guest) giveAddresses(ctx context.Context, k *api.Kit, name string) error {
	config, err := proxmox.Get[object](ctx, k.Proxmox, g.conn, g.path("/config"))
	if err != nil {
		return err
	}
	cards, err := managedCards(ctx, k, g.conn.ID, config)
	if err != nil {
		return err
	}
	if len(cards) > 0 {
		form := proxmox.Form{}
		for _, key := range cards {
			form.Add(key, ipam.WithoutMAC(text(config[key])))
		}
		if err := g.put(ctx, k, form); err != nil {
			return err
		}
		if config, err = proxmox.Get[object](ctx, k.Proxmox, g.conn, g.path("/config")); err != nil {
			return err
		}
	}
	for _, key := range cards {
		delete(config, "ipconfig"+key[3:]) // that of the source, which keeps it
	}
	return g.syncAddresses(ctx, k, name, config)
}

// syncAddresses stores the addresses of a new guest and writes those that
// differ into its configuration.
func (g guest) syncAddresses(ctx context.Context, k *api.Kit, name string, config object) error {
	vmid, err := strconv.Atoi(g.vmid)
	if err != nil {
		return err
	}
	if name == "" {
		name = text(config["name"])
	}
	var host *string
	if name != "" {
		host = &name
	}
	fixes, _, err := addressPool(k, g.conn).Sync(ctx, vmid, host, nil, config)
	if err == nil {
		err = g.oneWay(ctx, k, config, fixes)
	}
	if err == nil && len(fixes) > 0 {
		form := proxmox.Form{}
		for _, key := range sorted(fixes) {
			form.Add(key, fixes[key])
		}
		if err = g.put(ctx, k, form); err != nil {
			err = noAddresses{err}
		}
	}
	return err
}

// orRelease removes the addresses of a new guest that could not get them. They
// stay when the guest may have them after all.
func (g guest) orRelease(ctx context.Context, k *api.Kit, err error) error {
	vmid, bad := strconv.Atoi(g.vmid)
	if err == nil || bad != nil || proxmox.MaybeDone(err) {
		return err
	}
	if e := ipam.ReleaseGuest(ctx, k.DB, g.conn.ID, vmid); e != nil {
		k.Log.Error("cannot release the addresses of a guest", "connection", g.conn.ID, "vmid", g.vmid, "error", e)
	}
	return err
}

type noAddresses struct{ error }

func (e noAddresses) Error() string {
	return "the clone config could not take its addresses: " + e.error.Error()
}
func (e noAddresses) Unwrap() error { return e.error }
