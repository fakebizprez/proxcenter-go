package lab

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// Storage adds a storage besides “disks” and the vaults, with the fields of its
// configuration such as type, content, path and nodes. Library puts files there.
func (c *Cluster) Storage(name string, fields map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := obj{"storage": name, "shared": 0, "active": 1, "enabled": 1, "avail": 90 << 30, "total": 100 << 30, "used": 10 << 30}
	maps.Copy(s, fields)
	c.more = append(c.more, s)
	if c.files == nil {
		c.files = map[string][]string{}
	}
	c.files[name] = append([]string{}, c.files[name]...)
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

// Denied takes rights from the account of the connection, such as “VM.Clone”, or
// “SDN.Use /sdn/zones/front” for what is there and below. Only the list of rights and the
// cards of guests look at this.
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
		if c.may(r, form.Get("path")) {
			has[r] = 1
		}
	}
	return obj{form.Get("path"): has}
}

func (c *Cluster) may(right, path string) bool {
	return !slices.ContainsFunc(c.denied, func(d string) bool {
		name, at, below := strings.Cut(d, " ")
		return name == right && (!below || path == at || strings.HasPrefix(path, at+"/"))
	})
}

// mayPlug refuses cards on networks that the account may not use, as check_vnet_access in
// PVE::GuestHelpers does.
func (c *Cluster) mayPlug(configs ...obj) any {
	for _, config := range configs {
		for _, key := range slices.Sorted(maps.Keys(config)) {
			line, _ := config[key].(string)
			if !isCard(key) {
				continue
			}
			bridge, tag, zone := "", "", "localnetwork"
			for part := range strings.SplitSeq(line, ",") {
				switch name, value, _ := strings.Cut(part, "="); name {
				case "bridge":
					bridge = value
				case "tag":
					tag = "/" + value
				}
			}
			if v := c.sdn().running["vnets"][bridge]; v != nil {
				zone = fmt.Sprint(v["zone"])
			}
			if path := "/sdn/zones/" + zone + "/" + bridge + tag; bridge != "" && !c.may("SDN.Use", path) {
				return refuse(403, "Permission check failed (%s, SDN.Use)", path)
			}
		}
	}
	return nil
}
