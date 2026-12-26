package lab

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// imageSize is how large every image in a library is, in GiB.
const imageSize = 2

// Pool makes a pool of guests that are there. New ones join it when they are made
// in it.
func (c *Cluster) Pool(name string, members ...int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pools = append(c.pools, name)
	for _, vmid := range members {
		c.guests[vmid].Pool = name
	}
}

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

// inPools answers calls about pools.
func (c *Cluster) inPools(method, name string) any {
	if method != "GET" {
		return refuse(501, "Method '%s /pools/%s' not implemented", method, name)
	}
	if name == "" {
		out := []any{}
		for _, p := range c.pools {
			out = append(out, obj{"poolid": p})
		}
		return out
	}
	if !slices.Contains(c.pools, name) {
		return refuse(500, "pool '%s' does not exist", name)
	}
	members := []any{}
	for _, row := range c.resources("vm") {
		if row := row.(obj); row["pool"] == name {
			members = append(members, row)
		}
	}
	return obj{"members": members}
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
	cpus, memory, disk = 1, 1<<30, 4<<30
	if n, err := strconv.Atoi(fmt.Sprint(g.Config["cores"])); err == nil {
		cpus = n
	}
	if n, err := strconv.Atoi(fmt.Sprint(g.Config["memory"])); err == nil {
		memory = n << 20
	}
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
			n, _ := strconv.Atoi(strings.TrimSuffix(text, "G"))
			return n
		}
	}
	return 0
}

// grow answers a call for a larger disk.
func (c *Cluster) grow(vmid int, g *Guest, form url.Values, trouble Trouble) any {
	disk := form.Get("disk")
	line, _ := g.Config[disk].(string)
	now, want := sizeOf(line), sizeOf("size="+form.Get("size"))
	switch {
	case line == "":
		return refuse(500, "disk '%s' does not exist", disk)
	case want < now:
		return refuse(500, "shrinking disks is not supported")
	}
	return c.task(g.Node, "resize", vmid, trouble, func() {
		g.Config[disk] = strings.Replace(line, fmt.Sprintf("size=%dG", now), fmt.Sprintf("size=%dG", want), 1)
	}, nil)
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
	return c.task(node, "download", 0, trouble, func() {
		c.files[store] = append(c.files[store], form.Get("content")+"/"+form.Get("filename"))
	}, nil)
}

// fields are the parameters of a call, which come as a form or as JSON.
func fields(kind string, body []byte) url.Values {
	if kind != "application/json" {
		form, _ := url.ParseQuery(string(body))
		return form
	}
	var sent obj
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber() // as they were written
	_ = d.Decode(&sent)
	form := url.Values{}
	for key, v := range sent {
		form.Set(key, fmt.Sprint(v))
	}
	return form
}

// rights says that the token may do everything.
func rights(path string) any {
	return obj{path: obj{"Datastore.AllocateTemplate": 1, "Sys.AccessNetwork": 1, "Sys.Audit": 1, "Sys.Modify": 1}}
}
