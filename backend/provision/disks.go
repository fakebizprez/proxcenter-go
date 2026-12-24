package provision

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/quota"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

var tpm = regexp.MustCompile(`^tpmstate[0-9]+$`)

func moveDisk(c *api.Call) error {
	if err := c.Can(hardware, onPath(c)); err != nil {
		return err
	}
	in := struct {
		Disk, Storage, Format string
		DeleteSource          bool
	}{}
	if err := readForm(c, moveForm, &in); err != nil {
		return err
	}
	g, err := open(c, false)
	if err != nil {
		return err
	}
	if g.kind == "qemu" && tpm.MatchString(in.Disk) {
		now, err := proxmox.Get[struct{ Status string }](c.Context(), c.Proxmox, g.conn, g.path("/status/current"))
		if err != nil {
			return err
		}
		if now.Status == "running" {
			return &api.Refusal{Status: http.StatusConflict, Body: object{
				"error": "The TPM state cannot be moved while the VM is running. Shut the VM down, then move it.", "code": "TPM_MOVE_WHILE_RUNNING",
			}}
		}
	}
	mine, err := cluster(c, g.conn.ID)
	if err != nil {
		return err
	}
	var hold quota.Hold
	limited := false
	if mine != nil {
		if err := checkTarget(mine, in.Storage, `Storage "`+in.Storage+`" is not authorised for this tenant.`); err != nil {
			return err
		}
		if err := g.reserveMove(c, in.Disk, in.Storage, in.DeleteSource, &hold); err != nil {
			return err
		}
		_, limited = mine.Policies[in.Storage]
	}

	// Proxmox names the volume of a container otherwise, and refuses a format.
	name, action := "disk", "/move_disk"
	if g.kind == "lxc" {
		name, action = "volume", "/move_volume"
	}
	form := proxmox.Form{{name, in.Disk}, {"storage", in.Storage}}
	if in.DeleteSource {
		form.Add("delete", "1")
	}
	if in.Format != "" && g.kind == "qemu" {
		form.Add("format", in.Format)
	}
	raw, err := post(c, g.conn, g.path(action), form)
	task := taskOf(raw)
	hold.Settle(c.Kit, g.conn, g.node, task, err)
	if err != nil {
		return err
	}
	if limited && g.kind == "qemu" {
		k, ctx := c.Kit, context.WithoutCancel(c.Context())
		go func() {
			if err := g.limitDisk(ctx, k, task, in.Disk, in.Storage, mine.Policies); err != nil {
				k.Log.Error("cannot set the limits of a disk that was moved", "connection", g.conn.ID, "vmid", g.vmid, "disk", in.Disk, "error", err)
			}
		}()
	}
	if err := g.record(c, "update", object{"disk": in.Disk, "targetStorage": in.Storage}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, started{true, raw, "Move of disk " + in.Disk + " to " + in.Storage + " started"})
}

// reserveMove holds the move of a disk to the limits of the datacenter.
func (g guest) reserveMove(c *api.Call, disk, storage string, moves bool, hold *quota.Hold) error {
	d, err := quota.Of(c.Context(), c.DB, c.Caller.Tenant, g.conn.ID, g.node)
	if err != nil {
		return err
	}
	config, err := g.config(c)
	if err != nil {
		return err
	}
	line, problem := parseDrive(text(config[disk]))
	if d == nil || problem != "" || line.storage == "" {
		return nil // Proxmox refuses it
	}
	mb := mib(line.option("size"))
	if mb <= 0 {
		return unverifiable
	}
	add := quota.Amount{ByStorage: map[string]float64{storage: mb}}
	if !moves {
		add.Storage = mb
	}
	return d.Reserve(c, g.conn, g.node, g.vmid, add, hold)
}

// limitDisk waits for a disk to arrive on another storage and gives it the speed
// limits of that one. Proxmox keeps those of the old.
func (g guest) limitDisk(ctx context.Context, k *api.Kit, task, disk, storage string, policies map[string]tenant.StoragePolicy) error {
	if task != "" {
		if err := k.Proxmox.WaitForTask(ctx, g.conn, g.node, task, proxmox.TaskWait{}); err != nil {
			return err
		}
	}
	config, err := proxmox.Get[object](ctx, k.Proxmox, g.conn, g.path("/config"))
	if err != nil {
		return err
	}
	line := text(config[disk])
	stamped := guests.WithLimits(line, policies)
	if d, problem := parseDrive(line); problem != "" || d.storage != storage || stamped == line {
		return nil
	}
	return g.put(ctx, k, proxmox.Form{{disk, stamped}})
}

func growDisk(c *api.Call) error {
	if err := c.Can(hardware, onPath(c)); err != nil {
		return err
	}
	var in struct{ Disk, Size string }
	if err := readForm(c, growForm, &in); err != nil {
		return err
	}
	g, err := open(c, false)
	if err != nil {
		return err
	}
	var hold quota.Hold
	if err := g.reserveGrowth(c, in.Disk, in.Size, &hold); err != nil {
		return err
	}
	var raw json.RawMessage
	raw, err = c.Proxmox.PVE(c.Context(), g.conn, proxmox.Request{Method: http.MethodPut, Path: g.path("/resize"), Body: proxmox.Form{{"disk", in.Disk}, {"size", in.Size}}})
	hold.Settle(c.Kit, g.conn, g.node, taskOf(raw), err)
	if err != nil {
		return err
	}
	if err := g.record(c, "update", object{"disk": in.Disk, "size": in.Size}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, started{true, raw, "Disk " + in.Disk + " resized by " + in.Size})
}

// reserveGrowth holds a larger disk to the storages and the limits of the
// datacenter.
func (g guest) reserveGrowth(c *api.Call, disk, size string, hold *quota.Hold) error {
	d, err := quota.Of(c.Context(), c.DB, c.Caller.Tenant, g.conn.ID, g.node)
	if d == nil || err != nil {
		return err
	}
	config, err := g.config(c)
	if err != nil {
		return err
	}
	mine, err := cluster(c, g.conn.ID)
	if err != nil {
		return err
	}
	line, _ := parseDrive(text(config[disk]))
	if mine != nil && line.storage != "" && !mine.Writable.Has(line.storage) {
		return forbidden(`Storage "` + line.storage + `" is not authorised for this tenant.`)
	}
	mb, ok := grows(size, line.option("size"))
	if !ok {
		return bad("The new size of a disk must be a number with a unit, such as +10G")
	}
	if mb == 0 {
		return nil
	}
	add := quota.Amount{Storage: mb}
	if line.storage != "" {
		add.ByStorage = map[string]float64{line.storage: mb}
	}
	return d.Reserve(c, g.conn, g.node, g.vmid, add, hold)
}
