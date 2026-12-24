package clusters

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// replicationView reads the storages and resources of a cluster, on which both
// routes about replication build.
func replicationView(c *api.Call) (k cluster, storages, resources []row, err error) {
	if k, err = open(c, view); err != nil {
		return
	}
	var (
		work   sync.WaitGroup
		second error
	)
	work.Go(func() { storages, _, err = k.rows("/storage") })
	work.Go(func() { resources, _, second = k.rows("/cluster/resources") })
	work.Wait()
	// A site that cannot be read is not one without storages.
	if err == nil {
		err = second
	}
	return
}

// replicationStorages lists the storages guests can be replicated from.
func replicationStorages(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	_, storages, resources, err := replicationView(c)
	if err != nil {
		return err
	}
	zfs, rbd, engines := []row{}, []row{}, []string{}
	for _, s := range storages {
		if loose.Truthy(s["disable"]) || !slices.Contains(strings.Split(text(s["content"]), ","), "images") {
			continue
		}
		name, pool := s["storage"], or(s["pool"], s["storage"])
		if s["type"] == "rbd" {
			rbd = append(rbd, row{"storage": name, "pool": pool})
		}
		if s["type"] != "zfspool" {
			continue
		}
		nodes := peerList(s["nodes"])
		for _, r := range resources {
			if r["type"] != "storage" || r["plugintype"] != "zfspool" || text(r["storage"]) != text(name) || len(nodes) > 0 && !slices.Contains(nodes, text(r["node"])) {
				continue
			}
			size, _ := loose.Numeric(r["maxdisk"])
			used, _ := loose.Numeric(r["disk"])
			free := max(0, size-used)
			zfs = append(zfs, row{"storage": name, "node": r["node"], "pool": pool, "availBytes": free, "totalBytes": size, "availFormatted": formatBytes(free), "active": r["status"] == "available"})
		}
	}
	if len(rbd) > 0 {
		engines = append(engines, "rbd")
	}
	if len(zfs) > 0 {
		engines = append(engines, "zfs")
	}
	return c.JSON(http.StatusOK, row{"engines": engines, "zfs": zfs, "rbd": rbd})
}

// replicable lists the guests with a disk on the storages of an engine.
func replicable(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	kind, ok := map[string]string{"rbd": "rbd", "zfs": "zfspool"}[c.R.URL.Query().Get("engine")]
	if !ok {
		return api.Refuse(http.StatusBadRequest, "engine must be rbd or zfs")
	}
	k, storages, resources, err := replicationView(c)
	if err != nil {
		return err
	}
	on := tenant.Set{}
	for _, s := range storages {
		if s["type"] == kind {
			on[text(s["storage"])] = struct{}{}
		}
	}
	guests := slices.DeleteFunc(resources, func(r row) bool {
		return len(on) == 0 || !isGuest(r) || r["template"] == 1.0 || r["vmid"] == nil
	})
	found := make([]row, len(guests))
	each(len(guests), func(i int) {
		g := guests[i]
		v, err := k.get("/nodes/" + proxmox.Escape(text(g["node"])) + "/" + text(g["type"]) + "/" + proxmox.Escape(loose.Text(g["vmid"])) + "/config")
		config, ok := v.(row)
		if err != nil || !ok {
			return // one guest that cannot be read must not hide the others
		}
		disks := replicableVM(config, on)
		if g["type"] == "lxc" {
			disks = replicableCT(config, on)
		}
		if disks != nil {
			disks["vmid"], disks["node"], disks["type"] = g["vmid"], g["node"], g["type"]
		}
		found[i] = disks
	})
	return c.JSON(http.StatusOK, slices.DeleteFunc(found, func(r row) bool { return r == nil }))
}

var (
	anyDrive = regexp.MustCompile(`^(virtio|scsi|sata|ide|efidisk|tpmstate)[0-9]+$`)
	ctDevice = regexp.MustCompile(`^dev[0-9]+$`)
)

const gib = 1 << 30

// replicableVM sums the disks of a VM that would be replicated. It returns nil
// when there are none. mixed means that others are on another storage.
func replicableVM(config row, on tenant.Set) row {
	disks, size, mixed, unsupported := 0, 0.0, false, false
	for key, v := range config {
		if !anyDrive.MatchString(key) {
			continue
		}
		line := loose.Text(v)
		options := strings.Split(line, ",")
		storage, _, named := strings.Cut(options[0], ":")
		switch {
		case slices.Contains(options[1:], "replicate=0"), slices.Contains(options[1:], "media=cdrom"):
		case !named:
			unsupported = true
		case on.Has(storage):
			disks++
			size += driveSize(line) / gib
		default:
			mixed = true
		}
	}
	if disks == 0 {
		return nil
	}
	return row{"diskGb": loose.Round(size, 1), "mixed": mixed, "unsupported": unsupported}
}

// replicableCT does the same for a container, by the rules the orchestrator
// applies to a mount point: a path of the host is refused, one left out of
// backups or replication is skipped, and any other must be on the engine.
func replicableCT(config row, on tenant.Set) row {
	disks, size, elsewhere, reason := 0, 0.0, false, ""
	refuse := func(why string) {
		if reason == "" {
			reason = why
		}
	}
	for _, key := range sorted(keysOf(config)) {
		if ctDevice.MatchString(key) {
			refuse("devicePassthrough")
			continue
		}
		if !ctDisk.MatchString(key) {
			continue
		}
		line := loose.Text(config[key])
		options := strings.Split(line, ",")
		volume := strings.TrimPrefix(options[0], "volume=")
		storage, _, _ := strings.Cut(volume, ":")
		switch {
		case strings.HasPrefix(volume, "/dev/"):
			refuse("deviceMount")
		case strings.HasPrefix(volume, "/"):
			refuse("bindMount")
		case key != "rootfs" && (slices.Contains(options[1:], "backup=0") || slices.Contains(options[1:], "replicate=0")):
		case on.Has(storage):
			disks++
			size += driveSize(line) / gib
		default:
			elsewhere = true
		}
	}
	if disks == 0 {
		return nil
	}
	if elsewhere {
		refuse("disk")
	}
	out := row{"diskGb": loose.Round(size, 1), "mixed": false, "unsupported": reason != ""}
	if reason != "" {
		out["unsupportedReason"] = reason
	}
	return out
}

func keysOf(r row) tenant.Set {
	out := tenant.Set{}
	for key := range r {
		out[key] = struct{}{}
	}
	return out
}
