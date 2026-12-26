package lab

import (
	"cmp"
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
var notConfig = []string{"vmid", "archive", "ostemplate", "restore", "storage", "unique", "start", "pool", "force", "bwlimit", "live-restore", "allow-identity-mismatch"}

var (
	newDisk   = regexp.MustCompile(`^([a-z][\w.-]*):(cloudinit|[0-9.]+)((?:,.*)?)$`)
	fromImage = regexp.MustCompile(`,import-from=([^,]+)`)
)

// create makes a machine or a container as create_vm in PVE::API2::Qemu and
// PVE::API2::LXC do: its disks are empty or start as a copy of an image, its cards
// get an address, and a machine gets an identity of its own.
func (c *Cluster) create(node, kind string, vmid int, form url.Values, trouble Trouble) any {
	switch {
	case c.guests[vmid] != nil:
		return taken("create", vmid, c.guests[vmid])
	case c.retired(vmid) != "":
		return refuse(500, "unable to create VM %d - %s", vmid, c.retired(vmid))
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
			if image := fromImage.FindStringSubmatch(m[3]); image != nil {
				if !c.hasFile(image[1]) {
					return refuse(500, "volume '%s' does not exist", image[1])
				}
				m[2], m[3], imported = strconv.Itoa(imageSize), fromImage.ReplaceAllString(m[3], ""), true
			}
			options := strings.FieldsFunc(m[3]+",size="+m[2]+"G", func(r rune) bool { return r == ',' })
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
	if no := c.mayPlug(config); no != nil {
		return no
	}
	g := &Guest{Kind: kind, Node: node, Status: "stopped", Config: obj{"lock": "create"}}
	c.guests[vmid] = g
	return c.task(node, map[string]string{"qemu": "qmcreate", "lxc": "vzcreate"}[kind], vmid, trouble, func() {
		g.Pool = form.Get("pool")
		if imported && c.Fresh != nil {
			g.Inside = c.Fresh(vmid, maps.Clone(config))
			g.Silent = g.Inside == nil
		}
		if g.Config = config; on(form.Get("start")) {
			g.boot()
		}
	}, func() { delete(c.guests, vmid) })
}

// taken refuses a number that a guest has already, as check_vmid_unused does.
func taken(what string, vmid int, g *Guest) refusal {
	return refuse(500, "unable to %s VM %d - %s %d already exists on node '%s'", what, vmid, map[string]string{"qemu": "VM", "lxc": "CT"}[g.Kind], vmid, g.Node)
}

// reaches refuses a clone onto a node or a storage where its disks cannot go, or nil.
func (c *Cluster) reaches(node, store string, from *Guest) any {
	if !slices.Contains(c.nodes, node) {
		return refuse(500, "no such cluster node '%s'", node)
	}
	all := c.stores()
	find := func(name string) obj {
		if i := slices.IndexFunc(all, func(s obj) bool { return s["storage"] == name }); i >= 0 {
			return all[i]
		}
		return nil
	}
	if store != "" && find(store) == nil {
		return refuse(500, "storage '%s' does not exist", store)
	}
	if node == from.Node {
		return nil
	}
	for key, v := range from.Config {
		line, _ := v.(string)
		name, _, _ := strings.Cut(line, ":")
		if s := find(cmp.Or(store, name)); slices.Contains(drives, strings.TrimRight(key, "0123456789")) && (s == nil || !on(s["shared"])) {
			return refuse(500, "can't clone to non-shared storage '%s'", cmp.Or(store, name))
		}
	}
	return nil
}

// copyDisks gives the disks of a clone names of their own, on another storage when one
// is named.
func copyDisks(config obj, to int, store string) {
	disks := 0
	for _, key := range slices.Sorted(maps.Keys(config)) {
		line, _ := config[key].(string)
		name, volume, found := strings.Cut(line, ":")
		if !found || !slices.Contains(drives, strings.TrimRight(key, "0123456789")) {
			continue
		}
		volume, options, more := strings.Cut(volume, ",")
		if strings.HasSuffix(volume, "-cloudinit") {
			volume = fmt.Sprintf("vm-%d-cloudinit", to)
		} else {
			volume = fmt.Sprintf("vm-%d-disk-%d", to, disks)
			disks++
		}
		config[key] = cmp.Or(store, name) + ":" + volume
		if more {
			config[key] = config[key].(string) + "," + options
		}
	}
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
