package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// NextID returns a number no guest of a cluster has.
func (c *Client) NextID(ctx context.Context, cluster string) (int, error) {
	id, err := read[number](ctx, c, "/api/v1/connections/"+url.PathEscape(cluster)+"/cluster/nextid")
	return int(id), err
}

// NextIDs returns some numbers no guest of a cluster has.
func (c *Client) NextIDs(ctx context.Context, cluster string, n int) ([]int, error) {
	id, err := c.NextID(ctx, cluster)
	if err != nil {
		return nil, err
	}
	out := []int{id}
	for tried := 0; len(out) < n; tried++ {
		if id++; tried > 1000 {
			return nil, errors.New("the cluster has no room for so many numbers in a row")
		}
		a, err := Get[struct {
			Free bool `json:"available"`
		}](ctx, c, fmt.Sprintf("/api/v1/connections/%s/cluster/nextid?vmid=%d", url.PathEscape(cluster), id))
		if err != nil {
			return nil, err
		}
		if a.Free {
			out = append(out, id)
		}
	}
	return out, nil
}

// number is one that may come as a text.
type number int

func (n *number) UnmarshalJSON(raw []byte) error {
	_, err := fmt.Sscan(strings.Trim(string(raw), `"`), (*int)(n))
	return err
}

func onNode(cluster, node string) string {
	return "/api/v1/connections/" + url.PathEscape(cluster) + "/nodes/" + url.PathEscape(node)
}

// Bridges lists the networks of a node that a guest can join.
func (c *Client) Bridges(ctx context.Context, cluster, node string) ([]string, error) {
	all, err := read[[]struct {
		Name string `json:"iface"`
		Type string `json:"type"`
	}](ctx, c, onNode(cluster, node)+"/network")
	var out []string
	for _, v := range all {
		if v.Type == "bridge" || v.Type == "OVSBridge" {
			out = append(out, v.Name)
		}
	}
	slices.Sort(out)
	return out, err
}

// What a storage can hold.
const (
	Disks     = "images"
	Roots     = "rootdir" // the disks of containers
	Discs     = "iso"
	Templates = "vztmpl"
)

// Volumes lists the discs or templates on a storage, by their names in Proxmox.
func (c *Client) Volumes(ctx context.Context, cluster, node, storage, kind string) ([]string, error) {
	all, err := read[[]struct {
		ID string `json:"volid"`
	}](ctx, c, onNode(cluster, node)+"/storage/"+url.PathEscape(storage)+"/content?content="+url.QueryEscape(kind))
	var out []string
	for _, v := range all {
		out = append(out, v.ID)
	}
	return out, err
}

// Offer is what a node has for a new guest.
type Offer struct {
	Disks   []string // the storages for its disk
	Sources []string // discs to install from, or templates
	Holds   []string // the storages that hold these, such as discs
	Bridges []string
	Called  map[string]string // what people call a network that has another name in Proxmox
	Missing []string          // what could not be read
}

// Offers finds out what a node has for a guest of a kind.
func (c *Client) Offers(ctx context.Context, cluster, node, kind string) (Offer, error) {
	var o Offer
	all, _, err := c.Storages(ctx)
	if err != nil {
		return o, err
	}
	disks, sources := Disks, Discs
	if kind == "lxc" {
		disks, sources = Roots, Templates
	}
	for _, v := range all {
		if !v.On(cluster, node) {
			continue
		}
		if slices.Contains(v.Content, disks) {
			o.Disks = append(o.Disks, v.Name)
		}
		if slices.Contains(v.Content, sources) {
			o.Holds = append(o.Holds, v.Name)
			found, err := c.Volumes(ctx, cluster, node, v.Name, sources)
			if err != nil {
				o.Missing = append(o.Missing, v.Name+": "+err.Error())
			}
			o.Sources = append(o.Sources, found...)
		}
	}
	o.Bridges, err = c.Bridges(ctx, cluster, node)
	if Forbidden(err) { // a customer has networks of its own and not those of the node
		o.Bridges, o.Called, err = c.ownNetworks(ctx, cluster)
	}
	if err != nil {
		o.Missing = append(o.Missing, "networks: "+err.Error())
	}
	return o, nil
}

// ownNetworks lists the networks of the user's datacenters on a cluster.
func (c *Client) ownNetworks(ctx context.Context, cluster string) (all []string, called map[string]string, err error) {
	a, err := read[struct {
		Options []struct {
			Name    string `json:"pveName"`
			Called  string `json:"displayName"`
			Cluster string `json:"connectionId"`
		} `json:"options"`
	}](ctx, c, "/api/v1/templates/network-options")
	called = map[string]string{}
	for _, v := range a.Options {
		if v.Cluster == cluster {
			all = append(all, v.Name)
			called[v.Name] = v.Called
		}
	}
	return all, called, err
}

// On reports whether a node reaches a storage.
func (v Storage) On(cluster, node string) bool {
	return v.Cluster == cluster && (v.Shared || v.Node == node || slices.Contains(v.Nodes, node))
}

// Plan is a guest to make.
type Plan struct {
	Cluster, Node, Kind string
	Name                string
	Cores, Memory       int    // memory in MB
	Disk                int    // in GB
	Storage             string // of the disk
	Source              string // the disc or template, or ""
	Bridge              string // or "" for no network
	Windows             bool
	Password            string // of root in a container
	Start               bool
}

// settings are the fields of Proxmox for a plan.
func (p Plan) settings() map[string]any {
	out := map[string]any{"cores": p.Cores, "memory": p.Memory}
	if p.Start {
		out["start"] = 1
	}
	if p.Kind == "lxc" {
		out["hostname"], out["ostemplate"], out["password"] = p.Name, p.Source, p.Password
		out["rootfs"], out["swap"], out["unprivileged"], out["features"] = fmt.Sprintf("%s:%d", p.Storage, p.Disk), 512, 1, "nesting=1"
		if p.Bridge != "" {
			out["net0"] = "name=eth0,bridge=" + p.Bridge + ",ip=dhcp,ip6=auto"
		}
		return out
	}
	disk, card := "scsi0", "virtio"
	out["name"], out["ostype"], out["cpu"], out["agent"] = p.Name, "l26", "x86-64-v2-AES", "1"
	out["scsihw"] = "virtio-scsi-single"
	if p.Windows {
		// Its installer has drivers for these, and Windows 11 wants the rest.
		disk, card = "sata0", "e1000e"
		out["ostype"], out["bios"], out["machine"] = "win11", "ovmf", "q35"
		out["efidisk0"], out["tpmstate0"] = p.Storage+":1,efitype=4m,pre-enrolled-keys=1", p.Storage+":1,version=v2.0"
	}
	out[disk] = fmt.Sprintf("%s:%d", p.Storage, p.Disk)
	order := disk
	if p.Source != "" {
		out["ide2"] = p.Source + ",media=cdrom"
		order += ";ide2"
	}
	out["boot"] = "order=" + order
	if p.Bridge != "" {
		out["net0"] = card + ",bridge=" + p.Bridge
	}
	return out
}

// Create starts to make a guest and returns its number.
func (c *Client) Create(ctx context.Context, o *Once, p Plan) (int, error) {
	ids, err := o.guests(ctx, c, p.Cluster, 1)
	if err != nil {
		return 0, err
	}
	id, body := ids[0], p.settings()
	body["vmid"] = id
	_, err = SendOnce[struct{}](ctx, c, o, guest(id, p.Name), fmt.Sprintf("/api/v1/connections/%s/guests/%s/%s", url.PathEscape(p.Cluster), p.Kind, url.PathEscape(p.Node)), body)
	return id, err
}

// Clone starts to copy a guest and returns the number of the copy. full copies
// its disks too. Otherwise the copy of a template keeps using those.
func (c *Client) Clone(ctx context.Context, o *Once, r Ref, name string, full bool) (int, error) {
	ids, err := o.guests(ctx, c, r.Cluster, 1)
	if err != nil {
		return 0, err
	}
	id := ids[0]
	_, err = SendOnce[struct{}](ctx, c, o, guest(id, name), r.path()+"/clone", map[string]any{"newid": id, "name": name, "full": full})
	return id, err
}

// guest names a guest that may be there, for a person who has to look for it.
func guest(id int, name string) string { return fmt.Sprintf("guest %d “%s”", id, name) }
