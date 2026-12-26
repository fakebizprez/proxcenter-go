package lab

import (
	"crypto/rand"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// notConfig are the parameters of a creation that say how, and not what.
var notConfig = []string{"vmid", "archive", "ostemplate", "restore", "storage", "unique", "start", "pool", "force", "bwlimit", "live-restore", "allow-identity-mismatch"}

var newDisk = regexp.MustCompile(`^([a-z][\w.-]*):(cloudinit|[0-9.]+)((?:,.*)?)$`)

// create makes a machine or a container as create_vm in PVE::API2::Qemu and
// PVE::API2::LXC do: its cards get an address, and a machine gets an identity of
// its own. Its disks are empty, or come from an image.
func (c *Cluster) create(node, kind string, vmid int, form url.Values, trouble Trouble) any {
	switch {
	case c.guests[vmid] != nil:
		return refuse(500, "unable to create VM %d - VM %d already exists on node '%s'", vmid, vmid, c.guests[vmid].Node)
	case c.noPool(form.Get("pool")) != nil:
		return c.noPool(form.Get("pool"))
	}
	config, disks, imported := obj{}, 0, false
	for key := range form {
		if !slices.Contains(notConfig, key) {
			config[key] = form.Get(key)
		}
	}
	for _, key := range slices.Sorted(maps.Keys(form)) {
		line := form.Get(key)
		switch bus := strings.TrimRight(key, "0123456789"); {
		case bus == "net":
			config[key] = withMAC(kind, line)
		case slices.Contains(drives, bus) && newDisk.MatchString(line):
			m := newDisk.FindStringSubmatch(line)
			if m[2] == "cloudinit" {
				config[key] = fmt.Sprintf("%s:vm-%d-cloudinit,media=cdrom", m[1], vmid)
				continue
			}
			options, size := []string{}, m[2]+"G"
			for part := range strings.SplitSeq(m[3], ",") {
				if image, isImage := strings.CutPrefix(part, "import-from="); !isImage && part != "" {
					options = append(options, part)
				} else if isImage && !slices.Contains(c.images, image) {
					return refuse(500, "volume '%s' does not exist", image)
				} else if isImage {
					size, imported = "4G", true
				}
			}
			options = append(options, "size="+size)
			slices.Sort(options)
			config[key] = fmt.Sprintf("%s:vm-%d-disk-%d,%s", m[1], vmid, disks, strings.Join(options, ","))
			disks++
		}
	}
	if kind == "qemu" && config["smbios1"] == nil {
		config["smbios1"] = "uuid=" + uuid()
	}
	if kind == "qemu" && config["vmgenid"] == nil {
		config["vmgenid"] = uuid()
	}
	g := &Guest{Kind: kind, Node: node, Status: "stopped", Pool: form.Get("pool"), Config: obj{"lock": "create"}}
	c.guests[vmid] = g
	return c.task(node, map[string]string{"qemu": "qmcreate", "lxc": "vzcreate"}[kind], vmid, trouble, func() {
		if imported && c.Fresh != nil {
			g.Inside = c.Fresh(vmid, maps.Clone(config))
			g.Silent = g.Inside == nil
		}
		if g.Config = config; on(form.Get("start")) {
			g.boot()
		}
	}, func() { delete(c.guests, vmid) })
}

func isCard(key string) bool {
	return strings.HasPrefix(key, "net") && strings.Trim(key[3:], "0123456789") == ""
}

// withMAC gives a card such as "virtio,bridge=vmbr0" an address, unless it has
// one.
func withMAC(kind, line string) string {
	g := Guest{Kind: kind, Config: obj{"net0": line}}
	if line == "" || g.card("net0").mac != "" {
		return line
	}
	if kind == "lxc" {
		return line + ",hwaddr=" + newMAC()
	}
	model, rest, more := strings.Cut(line, ",")
	if !slices.Contains(models, model) {
		return line
	}
	if line = model + "=" + newMAC(); more {
		line += "," + rest
	}
	return line
}

func newMAC() string {
	b := random(3)
	return fmt.Sprintf("BC:24:11:%02X:%02X:%02X", b[0], b[1], b[2])
}

// renew gives a guest what a clone, and a restore with new addresses, does not
// take from its source.
func renew(kind string, config obj) {
	for key, v := range config {
		line, isText := v.(string)
		if !isCard(key) || !isText {
			continue
		}
		old := (&Guest{Kind: kind, Config: config}).card(key).mac
		parts := strings.Split(line, ",")
		for i, part := range parts {
			if name, value, _ := strings.Cut(part, "="); old != "" && strings.EqualFold(value, old) {
				parts[i] = name + "=" + newMAC()
			}
		}
		config[key] = strings.Join(parts, ",")
	}
	if kind == "lxc" {
		return
	}
	id := []string{"uuid=" + uuid()}
	old, _ := config["smbios1"].(string)
	for part := range strings.SplitSeq(old, ",") {
		if part != "" && !strings.HasPrefix(part, "uuid=") {
			id = append(id, part)
		}
	}
	if config["smbios1"] = strings.Join(id, ","); config["vmgenid"] != nil {
		config["vmgenid"] = uuid()
	}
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
