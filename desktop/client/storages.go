package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

func onStorages(cluster string) string {
	return "/api/v1/connections/" + url.PathEscape(cluster) + "/storage"
}

// StoragePlan is a storage to add to a cluster, or to change. Fields are the
// settings of its type, in the names of Proxmox. Limits are in MiB/s, for
// "default", "migration", "restore", "clone" and "move".
type StoragePlan struct {
	Name    string             `json:"storage"`
	Type    string             `json:"type"`
	Fields  map[string]any     `json:"fields"`
	Content []string           `json:"content"`
	Nodes   []string           `json:"nodes"` // empty for all
	Enabled bool               `json:"enabled"`
	Shared  *bool              `json:"shared,omitempty"`
	Limits  map[string]float64 `json:"bwlimit"`
}

// StorageSettings reads the settings of a storage in the names of Proxmox. The
// server leaves out its secrets.
func (c *Client) StorageSettings(ctx context.Context, cluster, name string) (map[string]Loose, error) {
	return read[map[string]Loose](ctx, c, onStorages(cluster)+"/"+url.PathEscape(name))
}

// AddStorage adds a storage to a cluster. off names the nodes on which it does
// not work yet, and unsure those that did not say.
func (c *Client) AddStorage(ctx context.Context, cluster string, v StoragePlan) (off, unsure []string, err error) {
	a, err := Send[data[struct {
		Inactive   []string `json:"inactive"`
		Unverified []string `json:"unverified"`
	}]](ctx, c, http.MethodPost, onStorages(cluster), v)
	return a.Data.Inactive, a.Data.Unverified, err
}

// ChangeStorage changes the settings of a storage. A secret left empty stays.
func (c *Client) ChangeStorage(ctx context.Context, cluster string, v StoragePlan) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, onStorages(cluster)+"/"+url.PathEscape(v.Name), v)
	return err
}

// ErrUnread says that not every node could tell whether a storage is used.
var ErrUnread = errors.New("not every node could tell whether a guest uses this storage")

// RemoveStorage takes a storage out of the settings of a cluster. What is on it
// stays there. The server refuses while something uses it. When it cannot find
// out it gives ErrUnread, unless force is set.
func (c *Client) RemoveStorage(ctx context.Context, cluster, name string, force bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, onStorages(cluster)+"/"+url.PathEscape(name)+ifSet("force", force), nil)
	var refused *Error
	if !errors.As(err, &refused) {
		return err
	}
	var by struct {
		Guests   []int    `json:"vmids"`
		Jobs     []string `json:"backupJobs"`
		Storages []string `json:"storages"`
		Unread   []string `json:"unverified"`
	}
	_ = json.Unmarshal(refused.Body, &by)
	switch refused.Code {
	case "STORAGE_USAGE_UNVERIFIED":
		return fmt.Errorf("%w: %s", ErrUnread, strings.Join(by.Unread, ", "))
	case "STORAGE_IN_USE":
		var what []string
		if len(by.Guests) > 0 {
			ids := make([]string, len(by.Guests))
			for i, id := range by.Guests {
				ids[i] = strconv.Itoa(id)
			}
			what = append(what, "guests "+strings.Join(ids, ", "))
		}
		if len(by.Jobs) > 0 {
			what = append(what, "backup jobs "+strings.Join(by.Jobs, ", "))
		}
		if len(by.Storages) > 0 {
			what = append(what, "storages "+strings.Join(by.Storages, ", "))
		}
		changed := *refused
		changed.Message = "It is still used by " + strings.Join(what, ", and by ") + "."
		return &changed
	}
	return err
}

// Offered is something a node found on a server, such as an export.
type Offered struct {
	Value  string `json:"value"`
	Detail string `json:"detail"`
}

// LookFor lets a node look what a server offers. The kind is "nfs", "cifs",
// "iscsi" or "lvm".
func (c *Client) LookFor(ctx context.Context, cluster, node, kind string, fields map[string]any) ([]Offered, error) {
	body := map[string]any{"type": kind}
	for k, v := range fields {
		body[k] = v
	}
	a, err := Send[data[[]Offered]](ctx, c, http.MethodPost, onNode(cluster, node)+"/storage-scan", body)
	return a.Data, err
}

// AttachServer lets a cluster store backups on a Backup Server. The server
// makes an account that can only do that.
func (c *Client) AttachServer(ctx context.Context, cluster, name, server, datastore, namespace string, nodes []string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, onStorages(cluster), map[string]any{"storage": name, "pbsConnectionId": server, "datastore": datastore, "namespace": namespace, "nodes": nodes})
	return err
}

// Volume is something on a storage: a disk, a disc, a template or a backup.
type Volume struct {
	ID        string  `json:"volid"`
	Kind      string  `json:"content"`
	Format    string  `json:"format"`
	Size      float64 `json:"size"`
	VMID      Loose   `json:"vmid"`
	Made      int64   `json:"ctime"`
	Notes     string  `json:"notes"`
	Protected flag    `json:"protected"`
}

// File is the name without that of the storage.
func (v Volume) File() string {
	_, file, _ := strings.Cut(v.ID, ":")
	return file[strings.LastIndex(file, "/")+1:]
}

// Contents lists what is on a storage, as a node sees it, the newest first.
func (c *Client) Contents(ctx context.Context, on Shelf) ([]Volume, error) {
	all, err := read[[]Volume](ctx, c, on.path()+"/content")
	slices.SortStableFunc(all, func(a, b Volume) int { return cmp.Or(cmp.Compare(b.Made, a.Made), cmp.Compare(a.ID, b.ID)) })
	return all, err
}

// DeleteVolume deletes something from a storage. It refuses the disk of a guest
// that is there, which goes with the hardware of the guest.
func (c *Client) DeleteVolume(ctx context.Context, on Shelf, v Volume) error {
	if v.Kind == Disks || v.Kind == Roots {
		inv, err := c.Inventory(ctx, true)
		if err != nil {
			return fmt.Errorf("it is not known whether a guest uses this disk: %w", err)
		}
		i := slices.IndexFunc(inv.Clusters, func(k Cluster) bool { return k.ID == on.Cluster })
		if i < 0 || len(inv.Clusters[i].Nodes) == 0 || slices.ContainsFunc(inv.Clusters[i].Nodes, func(n Node) bool { return n.Status != "online" }) {
			return errors.New("not every node of the cluster answers, so it is not known whether a guest uses this disk")
		}
		for _, n := range inv.Clusters[i].Nodes {
			for _, g := range n.Guests {
				if strconv.Itoa(g.VMID) == string(v.VMID) {
					return fmt.Errorf("the disk belongs to the guest %s (%d). Remove it there", g.Name, g.VMID)
				}
			}
		}
	}
	a, err := Send[struct {
		Task string `json:"upid"`
	}](ctx, c, http.MethodDelete, on.path()+"/content/"+url.PathEscape(v.ID), nil)
	if err != nil || a.Task == "" {
		return err
	}
	return c.Finish(ctx, on.Cluster, on.Node, a.Task)
}

// Appliance is a template of a container that Proxmox offers.
type Appliance struct {
	File    string `json:"template"`
	Name    string `json:"package"`
	Title   string `json:"headline"`
	Version string `json:"version"`
	Section string `json:"section"`
}

func (c *Client) Appliances(ctx context.Context, cluster, node string) ([]Appliance, error) {
	return read[[]Appliance](ctx, c, onNode(cluster, node)+"/aplinfo")
}

// FetchAppliance lets a node download a template to a storage.
func (c *Client) FetchAppliance(ctx context.Context, to Shelf, file string) (task string, err error) {
	a, err := Send[data[string]](ctx, c, http.MethodPost, onNode(to.Cluster, to.Node)+"/aplinfo", map[string]string{"storage": to.Storage, "template": file})
	return a.Data, err
}

// ImageTags lists the versions of an image in a registry, such as "nginx".
func (c *Client) ImageTags(ctx context.Context, on Shelf, image string) ([]string, error) {
	return read[[]string](ctx, c, on.path()+"/oci-tags?"+url.Values{"reference": {image}}.Encode())
}

// PullImage lets a node make a template of a container from an image of a
// registry, such as "nginx:latest".
func (c *Client) PullImage(ctx context.Context, to Shelf, image string) (task string, err error) {
	a, err := Send[data[string]](ctx, c, http.MethodPost, to.path()+"/oci-pull", map[string]string{"reference": image})
	return a.Data, err
}

// Mapping is a name for devices of the nodes that guests can use, whichever
// node they are on. Kind is "pci" or "usb".
type Mapping struct {
	Kind    string   `json:"-"`
	ID      string   `json:"id"`
	Comment string   `json:"description"`
	Devices []string `json:"map"` // such as "node=pve1,path=0000:01:00.0,id=10de:1eb8"
}

// Mappings lists the devices a cluster has names for.
func (c *Client) Mappings(ctx context.Context, cluster string) (out []Mapping, err error) {
	for _, kind := range []string{"pci", "usb"} {
		all, err := read[[]Mapping](ctx, c, "/api/v1/connections/"+url.PathEscape(cluster)+"/cluster/mapping/"+kind)
		if err != nil {
			return nil, err
		}
		for _, m := range all {
			m.Kind = kind
			out = append(out, m)
		}
	}
	return out, nil
}
