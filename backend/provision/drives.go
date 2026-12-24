package provision

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/pveform"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

var (
	dataDisk   = regexp.MustCompile(`^(?:scsi|virtio|ide|sata)[0-9]+$`)
	otherDisk  = regexp.MustCompile(`^(?:efidisk|tpmstate|unused)[0-9]+$`)
	volumeDisk = regexp.MustCompile(`^(?:rootfs|mp[0-9]+)$`) // of a container
	takenOff   = regexp.MustCompile(`^unused[0-9]+$`)

	driveOption = regexp.MustCompile(`^([a-z][a-z0-9_-]*)=(.*)$`)
	storageID   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
	volumeName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+ ()/-]*$`)
	newVolume   = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?$`)
	ownerFolder = regexp.MustCompile(`^([0-9]+)/`)
	ownerName   = regexp.MustCompile(`^(?:vm|base|subvol)-([0-9]+)-`)
	sizeForm    = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)([KMGT])?$`)
	growthForm  = regexp.MustCompile(`(?i)^\+?([0-9]+(?:\.[0-9]+)?)\s*([GMTK])?`)
	userData    = regexp.MustCompile(`^(?:user|network|meta|vendor)=([A-Za-z][A-Za-z0-9._-]*):(.+)$`)
)

func isDisk(key, kind string) bool {
	if kind == "lxc" {
		return volumeDisk.MatchString(key) || takenOff.MatchString(key)
	}
	return dataDisk.MatchString(key) || otherDisk.MatchString(key)
}

// drive is a disk line, such as "local-lvm:vm-100-disk-0,size=32G". A new disk
// is written "local-lvm:32", with its size in GiB.
type drive struct {
	storage string // "" for a drive with nothing in it
	volume  string
	options [][2]string
	size    float64 // of a new disk, in GiB
}

func (d drive) option(name string) string {
	for _, o := range d.options {
		if o[0] == name {
			return o[1]
		}
	}
	return ""
}

func validVolume(name string) bool {
	return volumeName.MatchString(name) && !slices.Contains(strings.Split(name, "/"), "..")
}

// parseDrive reads a disk line, and says what is wrong with it.
func parseDrive(line string) (d drive, problem string) {
	if line = strings.TrimSpace(line); line == "" {
		return d, "Empty drive value"
	}
	head, rest, more := strings.Cut(line, ",")
	if more {
		for part := range strings.SplitSeq(rest, ",") {
			part = strings.TrimSpace(part)
			m := driveOption.FindStringSubmatch(part)
			if m == nil {
				return d, `Unsupported drive option "` + part + `"`
			}
			if slices.ContainsFunc(d.options, func(o [2]string) bool { return o[0] == m[1] }) {
				return d, `Duplicate drive option "` + m[1] + `"`
			}
			d.options = append(d.options, [2]string{m[1], m[2]})
		}
	}
	if head = strings.TrimSpace(head); head == "none" {
		return d, ""
	}
	storage, volume, ok := strings.Cut(head, ":")
	switch {
	case !ok || storage == "" || strings.HasPrefix(head, "/"):
		return d, `Unsupported drive reference "` + head + `" (expected storage:volume)`
	case !storageID.MatchString(storage):
		return d, `Invalid storage name "` + storage + `"`
	case !validVolume(volume):
		return d, `Unsupported volume reference "` + volume + `"`
	}
	d.storage, d.volume = storage, volume
	if newVolume.MatchString(volume) {
		d.size, _ = strconv.ParseFloat(volume, 64)
	}
	return d, ""
}

// Drive is a disk line in parts. Storage is empty for a drive with nothing in it.
type Drive struct {
	Storage, Volume string
	Options         [][2]string
}

// Option returns an option of the line, or "".
func (d Drive) Option(name string) string { return drive{options: d.Options}.option(name) }

// ParseDrive reads a disk line. ok is false when it is not in the usual form.
func ParseDrive(line string) (d Drive, ok bool) {
	in, problem := parseDrive(line)
	return Drive{in.storage, in.volume, in.options}, problem == ""
}

// IsDisk reports whether an option of a guest is a disk.
func IsDisk(key, kind string) bool { return isDisk(key, kind) }

// MiB reads a size as Proxmox writes it, such as "32G". It is 0 when it cannot.
func MiB(size string) float64 { return mib(size) }

// ownerOf returns the number of the guest a volume belongs to, or "".
func ownerOf(volume string) string {
	if m := ownerFolder.FindStringSubmatch(volume); m != nil {
		return m[1]
	}
	if m := ownerName.FindStringSubmatch(volume); m != nil {
		return m[1]
	}
	return ""
}

// checkDrive says why a tenant may not have a disk, or "".
func checkDrive(line, vmid string, mine *tenant.Cluster) (d drive, problem string) {
	d, problem = parseDrive(line)
	if problem != "" {
		return d, problem
	}
	if d.storage != "" && !mine.Storages.Has(d.storage) {
		return d, `storage "` + d.storage + `" is not authorised for this tenant.`
	}
	if d.storage != "" && mine.LibraryOnly(d.storage) && d.option("media") != "cdrom" {
		return d, `storage "` + d.storage + `" is a read-only ISO library and cannot hold a disk.`
	}
	if owner := ownerOf(d.volume); owner != "" && owner != vmid {
		return d, "volume belongs to guest " + owner + ", not this guest."
	}
	source := d.option("import-from")
	if source == "" {
		if slices.ContainsFunc(d.options, func(o [2]string) bool { return o[0] == "import-from" }) {
			return d, "unsupported import-from reference (expected storage:volume)"
		}
		return d, ""
	}
	storage, volume, ok := strings.Cut(source, ":")
	if owner := ownerOf(volume); d.storage != "" && owner != "" && owner != vmid {
		return d, "import source belongs to guest " + owner + ", not this guest."
	}
	if !ok || storage == "" || strings.HasPrefix(source, "/") || !validVolume(volume) {
		return d, "unsupported import-from reference (expected storage:volume)"
	}
	if !mine.Storages.Has(storage) {
		return d, `import storage "` + storage + `" is not authorised for this tenant.`
	}
	return d, ""
}

// growth is the room that new disks take, in MiB.
type growth struct {
	all     float64
	on      map[string]float64 // by storage
	imports []imported
}

type imported struct {
	storage, source string
	declared        float64
}

func (g *growth) add(storage string, mb float64) {
	if g.on == nil {
		g.on = map[string]float64{}
	}
	g.on[storage] += mb
	g.all += mb
}

func forbidden(message string) error { return api.Refuse(http.StatusForbidden, message) }

// checkDrives holds the disks of a request to the storages of the tenant's
// virtual datacenter, and writes the speed limits of their policies on them.
func checkDrives(c *api.Call, mine *tenant.Cluster, kind, vmid string, body loose.Object) (*growth, error) {
	g := &growth{}
	if kind == "qemu" {
		if state := pveform.Text(body["vmstatestorage"]); body.Has("vmstatestorage") && state != "" && !mine.Writable.Has(state) {
			return nil, forbidden("vmstatestorage: this storage is not part of your vDC.")
		}
		if body.Has("cicustom") {
			storages, ok := userDataStorages(body["cicustom"])
			if !ok || slices.ContainsFunc(storages, func(s string) bool { return !mine.Storages.Has(s) }) {
				return nil, forbidden("cicustom: this storage is not part of your vDC.")
			}
		}
	}
	for _, key := range pveform.Keys(body) {
		if !isDisk(key, kind) {
			continue
		}
		line := text(body[key])
		d, problem := checkDrive(line, vmid, mine)
		if problem != "" {
			return nil, forbidden(key + ": " + problem)
		}
		if d.option("media") == "cdrom" && mine.Libraries.Has(d.storage) {
			name := d.volume[strings.LastIndexByte(d.volume, '/')+1:]
			if strings.HasPrefix(name, "custom-") {
				slug, all, err := c.Tenants.Slugs(c.Context(), c.Caller.Tenant)
				if err != nil {
					return nil, err
				}
				if owner, uploaded := tenant.FileOwner(name, all); !uploaded || owner == "" || owner != slug {
					return nil, forbidden(key + `: ISO "` + name + `" is not yours to mount.`)
				}
			}
		}
		if kind == "qemu" && dataDisk.MatchString(key) && d.storage != "" {
			body[key] = guests.WithLimits(line, mine.Policies)
		}
		declared := loose.Round(d.size*1024, 0)
		if declared > 0 {
			g.add(d.storage, declared)
		}
		if source := d.option("import-from"); source != "" && d.storage != "" {
			g.imports = append(g.imports, imported{d.storage, source, declared})
		}
	}
	return g, nil
}

// measure adds the real size of the disks that are copied from another volume,
// because the request says 0 for them.
func (g *growth) measure(c *api.Call, conn proxmox.Connection, node string) error {
	type volume struct {
		ID   string `json:"volid"`
		Size any    `json:"size"`
	}
	lists := map[string][]volume{}
	for _, i := range g.imports {
		storage, _, _ := strings.Cut(i.source, ":")
		list, known := lists[storage]
		if !known {
			var err error
			list, err = proxmox.Get[[]volume](c.Context(), c.Proxmox, conn, "/nodes/"+proxmox.Escape(node)+"/storage/"+proxmox.Escape(storage)+"/content")
			if err != nil {
				c.Log.Warn("cannot measure a disk to copy", "connection", conn.ID, "storage", storage, "error", err)
				return unverifiable
			}
			lists[storage] = list
		}
		at := slices.IndexFunc(list, func(v volume) bool { return v.ID == i.source })
		if at < 0 {
			return unverifiable
		}
		bytes, ok := loose.Numeric(list[at].Size)
		if !ok || bytes <= 0 {
			return unverifiable
		}
		if more := loose.Round(bytes/(1<<20), 0) - i.declared; more > 0 {
			g.add(i.storage, more)
		}
	}
	return nil
}

func scaled(number, unit, standard string) float64 {
	n, err := strconv.ParseFloat(number, 64)
	if err != nil {
		return 0
	}
	switch strings.ToUpper(unit + standard)[:1] {
	case "T":
		n *= 1 << 20
	case "G":
		n *= 1 << 10
	case "K":
		n /= 1 << 10
	}
	return loose.Round(n, 0)
}

// mib reads a size as Proxmox writes it, such as "32G", in MiB.
func mib(size string) float64 {
	m := sizeForm.FindStringSubmatch(strings.TrimSpace(size))
	if m == nil {
		return 0
	}
	return scaled(m[1], m[2], "M")
}

// grows returns by how many MiB a resize makes a disk larger. size is a new
// size, or what to add when it starts with "+". ok is false when it is neither.
func grows(size, now string) (mb float64, ok bool) {
	size = strings.TrimSpace(size)
	m := growthForm.FindStringSubmatch(size)
	if m == nil {
		return 0, false
	}
	mb = scaled(m[1], m[2], "G")
	if !strings.HasPrefix(size, "+") {
		mb = max(0, mb-mib(now))
	}
	return mb, true
}

// userDataStorages returns the storages that a cicustom line reads from.
func userDataStorages(v any) (storages []string, ok bool) {
	for part := range strings.SplitSeq(text(v), ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		m := userData.FindStringSubmatch(part)
		if m == nil || slices.Contains(strings.Split(m[2], "/"), "..") {
			return nil, false
		}
		storages = append(storages, m[1])
	}
	return storages, true
}

// text is String(v ?? "") in JavaScript.
func text(v any) string {
	if v == nil {
		return ""
	}
	return pveform.Text(v)
}
