package provision

import (
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

var (
	volumeID    = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9._-]*):(.+)$`)
	inFolder    = regexp.MustCompile(`(?:^|/)([0-9]+)/[^/]+$`)
	guestVolume = regexp.MustCompile(`^(?:vm|base|basevol|subvol)-([0-9]+)-`)
	freshVolume = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9]+)?|cloudinit)$`)
	anyOption   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*)=(.*)$`)
)

// ownedBy returns the guest that a volume belongs to. free means that anyone
// may use it: a new one, an ISO image or a file to import. Without an owner and
// not free, nobody can tell whose it is.
func ownedBy(id string, copied bool) (owner string, free bool) {
	m := volumeID.FindStringSubmatch(id)
	if m == nil {
		return "", false
	}
	name := m[2]
	if !copied && (freshVolume.MatchString(name) || strings.HasPrefix(name, "iso/")) || copied && strings.HasPrefix(name, "import/") {
		return "", true
	}
	if m := inFolder.FindStringSubmatch(name); m != nil {
		return m[1], false
	}
	if m := guestVolume.FindStringSubmatch(name[strings.LastIndexByte(name, '/')+1:]); m != nil {
		return m[1], false
	}
	return "", false
}

// volumesIn returns the volumes a disk line names: those it holds, and those it
// copies.
func volumesIn(line string) (held, copied []string) {
	for part := range strings.SplitSeq(line, ",") {
		part = strings.TrimSpace(part)
		m := anyOption.FindStringSubmatch(part)
		switch {
		case m == nil:
			if volumeID.MatchString(part) {
				held = append(held, part)
			}
		case m[1] == "file" || m[1] == "volume":
			if volumeID.MatchString(m[2]) {
				held = append(held, m[2])
			}
		case m[1] == "import-from":
			copied = append(copied, m[2])
		}
	}
	return held, copied
}

// checkVolumes refuses a request that attaches or copies the disk of a guest on
// which the caller may not change the hardware: the right on one guest opens
// only its own disks. now is the configuration of the guest, nil for a new one.
func checkVolumes(c *api.Call, conn proxmox.Connection, kind, vmid string, body loose.Object, now map[string]any) error {
	var mine []string
	for key, v := range now {
		if line, ok := v.(string); ok && isDisk(key, kind) {
			held, _ := volumesIn(line)
			mine = append(mine, held...)
		}
	}
	type foreign struct{ key, owner string } // "" when the owner is not known
	var all []foreign
	named := false
	for _, key := range pveform.Keys(body) {
		if !isDisk(key, kind) {
			continue
		}
		held, copied := volumesIn(text(body[key]))
		for i, id := range slices.Concat(held, copied) {
			owner, free := ownedBy(id, i >= len(held))
			if free || i < len(held) && slices.Contains(mine, id) || owner == vmid && slices.Contains(mine, id) {
				continue
			}
			if owner == vmid {
				owner = ""
			}
			named = named || owner != ""
			all = append(all, foreign{key, owner})
		}
	}
	if len(all) == 0 {
		return nil
	}
	var guests []map[string]any
	if named {
		var err error
		if guests, err = proxmox.Get[[]map[string]any](c.Context(), c.Proxmox, conn, "/cluster/resources?type=vm"); err != nil {
			return err
		}
	}
	for _, f := range all {
		no := forbidden(f.key + ": this volume is not one of this guest's disks. Attaching or importing it needs the hardware right on the guest it belongs to.")
		at := slices.IndexFunc(guests, func(g map[string]any) bool { return f.owner != "" && loose.Text(g["vmid"]) == f.owner })
		on := authz.Connection(conn.ID)
		if at >= 0 && loose.Text(guests[at]["node"]) != "" {
			node, kind := loose.Text(guests[at]["node"]), "qemu"
			if guests[at]["type"] == "lxc" {
				kind = "lxc"
			}
			err := c.Tenants.CheckGuests(c.Context(), c.Clusters(), c.Caller.Tenant, tenant.GuestCheck{Connection: conn.ID, Type: kind, Node: node, VMIDs: []string{f.owner}})
			if err != nil {
				return no
			}
			on = authz.VM(conn.ID, node, kind, f.owner)
		} else if c.Caller.Tenant != authz.DefaultTenant {
			return no
		}
		if ok, err := may(c, hardware, on); err != nil {
			return err
		} else if !ok {
			return no
		}
	}
	return nil
}

// CheckUserData refuses a cicustom line that reads from a storage on which the
// caller may not see the content.
func CheckUserData(c *api.Call, connection string, v any) error {
	storages, ok := userDataStorages(v)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "cicustom: expected user=, network=, meta= or vendor= followed by storage:snippets/file")
	}
	for _, storage := range storages {
		if ok, err := may(c, "storage.content", authz.Storage(connection, storage)); err != nil {
			return err
		} else if !ok {
			return forbidden(`cicustom: storage "` + storage + `" is outside your scope.`)
		}
	}
	return nil
}
