package provision

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ipam"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/walls"
)

var (
	isoImage  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*:iso/[^,=;\\]+$`)
	cloudInit = regexp.MustCompile(`(?:^|[:/])vm-[0-9]+-cloudinit(?:\.\w+)?$`)
)

// disc is a CD or DVD drive with what is in it.
type disc struct {
	image   string
	options map[string]string
}

// readDisc reads the line of a drive. It returns nil for a disk, for the drive
// of cloud-init and for a line it cannot read.
func readDisc(v any) *disc {
	line, _ := v.(string)
	if line == "cdrom" {
		return &disc{"cdrom", map[string]string{}}
	}
	parts := strings.Split(line, ",")
	d := &disc{parts[0], map[string]string{}}
	if d.image == "" || strings.Contains(d.image, "=") || slices.Contains(strings.Split(d.image, "/"), "..") {
		return nil
	}
	for _, part := range parts[1:] {
		key, value, _ := strings.Cut(part, "=")
		if _, twice := d.options[key]; twice || key == "" {
			return nil
		}
		d.options[key] = value
	}
	if d.options["media"] != "cdrom" || cloudInit.MatchString(d.image) {
		return nil
	}
	return d
}

// changesDisc reports whether a change of a drive only puts another image in it,
// or takes it out.
func changesDisc(before, after any) bool {
	old, new := readDisc(before), readDisc(after)
	if old == nil || new == nil || new.image != "none" && !isoImage.MatchString(new.image) {
		return false
	}
	if _, copies := new.options["import-from"]; copies {
		return false
	}
	delete(old.options, "media")
	delete(new.options, "media")
	if _, says := new.options["size"]; !says {
		delete(old.options, "size")
	}
	if len(old.options) != len(new.options) {
		return false
	}
	for key, value := range old.options {
		if now, there := new.options[key]; !there || now != value {
			return false
		}
	}
	return true
}

func (g guest) pool(c *api.Call) ipam.Pool {
	return addressPool(c.Kit, g.conn)
}

// addressPool gives out addresses that no other guest may use.
func addressPool(k *api.Kit, conn proxmox.Connection) ipam.Pool {
	return ipam.Pool{DB: k.DB, Proxmox: k.Proxmox, Conn: conn, Room: walls.Room(k, conn)}
}

// unavailable words the refusal of an address.
func unavailable(err error) error {
	var taken *ipam.Taken
	switch {
	case errors.As(err, &taken):
		return api.Refuse(http.StatusConflict, "IP unavailable: "+taken.IP)
	case errors.Is(err, ipam.ErrFull):
		return api.Refuse(http.StatusConflict, "Subnet is full — no free IP available")
	}
	return err
}
