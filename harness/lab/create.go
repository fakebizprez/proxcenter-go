package lab

import (
	"crypto/rand"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// notConfig are the parameters of a creation that say how, and not what.
var notConfig = []string{"vmid", "archive", "ostemplate", "restore", "storage", "unique", "start", "pool"}

var (
	newDisk   = regexp.MustCompile(`^([a-z][\w.-]*):(cloudinit|[0-9.]+)((?:,.*)?)$`)
	fromImage = regexp.MustCompile(`,import-from=([^,]+)`)
)

// create makes a machine as create_vm in PVE::API2::Qemu does: its disks are empty
// or start as a copy of an image, its cards get an address, and it gets an
// identity of its own.
func (c *Cluster) create(node string, vmid int, form url.Values, trouble Trouble) any {
	switch {
	case c.guests[vmid] != nil:
		return taken("create", vmid, c.guests[vmid])
	case form.Get("pool") != "" && !slices.Contains(c.pools, form.Get("pool")):
		return refuse(500, "pool '%s' does not exist", form.Get("pool"))
	}
	config, disks := obj{}, 0
	for key := range form {
		if !slices.Contains(notConfig, key) {
			config[key] = form.Get(key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(form)) {
		line := form.Get(key)
		switch bus := strings.TrimRight(key, "0123456789"); {
		case bus == "net":
			config[key] = withMAC(line)
		case slices.Contains(drives, bus) && newDisk.MatchString(line):
			m := newDisk.FindStringSubmatch(line)
			if m[2] == "cloudinit" {
				config[key] = fmt.Sprintf("%s:vm-%d-cloudinit,media=cdrom", m[1], vmid)
				continue
			}
			if image := fromImage.FindStringSubmatch(m[3]); image != nil {
				if !c.hasFile(image[1]) {
					return refuse(500, "volume '%s' does not exist", image[1])
				}
				m[2], m[3] = strconv.Itoa(imageSize), fromImage.ReplaceAllString(m[3], "")
			}
			options := strings.FieldsFunc(m[3]+",size="+m[2]+"G", func(r rune) bool { return r == ',' })
			slices.Sort(options)
			config[key] = fmt.Sprintf("%s:vm-%d-disk-%d,%s", m[1], vmid, disks, strings.Join(options, ","))
			disks++
		}
	}
	if config["smbios1"] == nil {
		config["smbios1"] = "uuid=" + uuid()
	}
	if config["vmgenid"] == nil {
		config["vmgenid"] = uuid()
	}
	g := &Guest{Kind: "qemu", Node: node, Status: "stopped", Config: obj{"lock": "create"}}
	c.guests[vmid] = g
	return c.task(node, "qmcreate", vmid, trouble, func() {
		g.Pool = form.Get("pool")
		if g.Config = config; on(form.Get("start")) {
			g.boot()
		}
	}, func() { delete(c.guests, vmid) })
}

// taken refuses a number that a guest has already, as check_vmid_unused does.
func taken(what string, vmid int, g *Guest) refusal {
	return refuse(500, "unable to %s VM %d - %s %d already exists on node '%s'", what, vmid, map[string]string{"qemu": "VM", "lxc": "CT"}[g.Kind], vmid, g.Node)
}

// withMAC gives a card such as "virtio,bridge=vmbr0" an address.
func withMAC(line string) string {
	model, rest, _ := strings.Cut(line, ",")
	if !slices.Contains(models, model) || strings.Contains(rest, "macaddr=") {
		return line
	}
	b := random(3)
	return fmt.Sprintf("%s=BC:24:11:%02X:%02X:%02X,%s", model, b[0], b[1], b[2], rest)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return b
}

func uuid() string {
	b := random(16)
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
