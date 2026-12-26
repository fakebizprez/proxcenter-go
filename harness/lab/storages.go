package lab

import (
	"cmp"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// Storage adds a storage besides “disks” and the vaults, with the fields of its
// configuration such as type, content, path and nodes.
func (c *Cluster) Storage(name string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := obj{"storage": name, "shared": 0, "active": 1, "enabled": 1, "avail": 90 << 30, "total": 100 << 30, "used": 10 << 30}
	maps.Copy(s, fields)
	c.more = append(c.more, s)
}

// at reports whether a node has a storage. Without a list all of them do.
func at(s obj, node string) bool {
	nodes, _ := s["nodes"].(string)
	return nodes == "" || slices.Contains(strings.Split(nodes, ","), node)
}

func (c *Cluster) added(name string) obj {
	if i := slices.IndexFunc(c.more, func(s obj) bool { return s["storage"] == name }); i >= 0 {
		return c.more[i]
	}
	return nil
}

// download puts an image from the internet on a storage, as query_url_metadata and
// download_url in PVE::API2::Storage::Status do. A wrong checksum lets the task fail.
func (c *Cluster) download(node, store string, form url.Values, trouble Trouble) any {
	s := c.added(store)
	switch {
	case s == nil || !at(s, node):
		return refuse(500, "storage '%s' does not exist", store)
	case !slices.Contains(strings.Split(s["content"].(string), ","), form.Get("content")):
		return refuse(500, "storage '%s' is not configured for content-type '%s'", store, form.Get("content"))
	}
	volume := store + ":" + form.Get("content") + "/" + form.Get("filename")
	if form.Get("checksum") == "" || form.Get("checksum-algorithm") != "sha256" {
		c.tb.Errorf("an image is downloaded without a checksum: %v", form)
	}
	return c.task(node, "download", 0, trouble, func() {
		if !slices.Contains(c.images, volume) {
			c.images = append(c.images, volume)
		}
	}, nil)
}

// volumes lists the images on a storage that was added.
func (c *Cluster) volumes(store string) []any {
	out := []any{}
	for _, image := range c.images {
		if strings.HasPrefix(image, store+":") {
			out = append(out, obj{"volid": image, "content": "import", "format": cmp.Or(image[strings.LastIndex(image, ".")+1:], "raw"), "size": 1 << 30})
		}
	}
	return out
}

// Denied takes rights from the account of the connection.
func (c *Cluster) Denied(rights ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.denied = rights
}

// rights are what an administrator has, as far as somebody asks for it.
var rights = []string{"Datastore.Allocate", "Datastore.AllocateSpace", "Datastore.AllocateTemplate", "Datastore.Audit", "Pool.Allocate", "Pool.Audit", "SDN.Use", "Sys.AccessNetwork", "Sys.Audit", "Sys.Modify",
	"VM.Allocate", "VM.Audit", "VM.Clone", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit", "VM.Config.Disk", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network", "VM.Config.Options",
	"VM.GuestAgent.Audit", "VM.GuestAgent.Unrestricted", "VM.PowerMgmt"}

// access answers what the account may do.
func (c *Cluster) access(method string, path []string, form url.Values) any {
	if method != "GET" || len(path) != 1 || path[0] != "permissions" {
		return refuse(501, "Method '%s /access/%s' not implemented", method, strings.Join(path, "/"))
	}
	has := obj{}
	for _, r := range rights {
		if !slices.Contains(c.denied, r) {
			has[r] = 1
		}
	}
	return obj{form.Get("path"): has}
}
