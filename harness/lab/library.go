package lab

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// imageSize is how large every image in a library is, in GiB.
const imageSize = 2

// Next is the number that the cluster would offer now.
func (c *Cluster) Next() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.next()
}

// Library adds a storage for files, such as "import/debian.qcow2", "iso/setup.iso",
// or "9000/vm-9000-disk-0.qcow2" for the disk of a guest.
func (c *Cluster) Library(name string, files ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files == nil {
		c.files = map[string][]string{}
	}
	c.files[name] = files
}

// next is the lowest number that no guest has.
func (c *Cluster) next() int {
	n := 100
	for c.guests[n] != nil {
		n++
	}
	return n
}

// size is what the list of a cluster says a guest holds. Like Proxmox it knows only
// the first disk of a machine.
func (g *Guest) size() (cpus, memory, disk int) {
	cpus, memory = g.weight()
	disk = 4 << 30
	for _, key := range []string{"scsi0", "sata0", "virtio0", "rootfs"} {
		if line, ok := g.Config[key].(string); ok && sizeOf(line) > 0 {
			disk = sizeOf(line) << 30
			break
		}
	}
	return cpus, memory, disk
}

// sizeOf reads the size of a disk in GiB, 0 when there is none.
func sizeOf(line string) int {
	for option := range strings.SplitSeq(line, ",") {
		if text, ok := strings.CutPrefix(option, "size="); ok {
			return gigabytes(text)
		}
	}
	return 0
}

// kept lists the files of a library.
func (c *Cluster) kept(store, content string) []any {
	out := []any{}
	for _, name := range c.files[store] {
		kind, _, _ := strings.Cut(name, "/")
		row := obj{"volid": store + ":" + name, "format": name[strings.LastIndexByte(name, '.')+1:], "size": imageSize << 30, "ctime": 1}
		if owner, err := strconv.Atoi(kind); err == nil {
			row["vmid"], kind = owner, "images"
		}
		if row["content"] = kind; content == "" || content == kind {
			out = append(out, row)
		}
	}
	return out
}

func (c *Cluster) hasFile(volume string) bool {
	store, name, _ := strings.Cut(volume, ":")
	return slices.Contains(c.files[store], name)
}

// fetch puts a file from the internet into a library, without asking anybody.
func (c *Cluster) fetch(node, store string, form url.Values, trouble Trouble) any {
	if _, there := c.files[store]; !there {
		return refuse(500, "storage '%s' cannot hold files", store)
	}
	if s := c.added(store); s != nil && !at(s, node) {
		return refuse(500, "storage '%s' is not available on node '%s'", store, node)
	} else if s != nil && !slices.Contains(strings.Split(s["content"].(string), ","), form.Get("content")) {
		return refuse(500, "storage '%s' is not configured for content-type '%s'", store, form.Get("content"))
	}
	return c.task(node, "download", 0, trouble, func() {
		c.files[store] = append(c.files[store], form.Get("content")+"/"+form.Get("filename"))
	}, nil)
}
