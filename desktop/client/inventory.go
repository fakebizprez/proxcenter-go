package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
)

// Inventory is every cluster, node, guest and Backup Server the user may see.
type Inventory struct {
	Clusters []Cluster `json:"clusters"`
	Backups  []Backups `json:"pbsServers"`
	Others   []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"externalHypervisors"`
	Stats Stats `json:"stats"`
}

// Stats are the totals of an inventory.
type Stats struct {
	Clusters   int `json:"totalClusters"`
	Nodes      int `json:"totalNodes"`
	Online     int `json:"onlineNodes"`
	Guests     int `json:"totalGuests"`
	Running    int `json:"runningGuests"`
	Servers    int `json:"totalPbsServers"`
	Datastores int `json:"totalDatastores"`
	Backups    int `json:"totalBackups"`
}

// Cluster is a Proxmox VE cluster, or a node on its own.
type Cluster struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Status     string  `json:"status"`
	IsCluster  bool    `json:"isCluster"`
	CephHealth *string `json:"cephHealth"`
	Nodes      []Node  `json:"nodes"`
	Pools      []struct {
		ID string `json:"poolid"`
	} `json:"pools"`
}

// Node is a host of a cluster.
type Node struct {
	Name      string  `json:"node"`
	Status    string  `json:"status"`
	CPU       float64 `json:"cpu"`
	MaxCPU    float64 `json:"maxcpu"`
	Memory    float64 `json:"mem"`
	MaxMemory float64 `json:"maxmem"`
	Disk      float64 `json:"disk"`
	MaxDisk   float64 `json:"maxdisk"`
	Uptime    float64 `json:"uptime"`
	Version   string  `json:"pveVersion"`
	Guests    []Guest `json:"guests"`
}

// Guest is a virtual machine or a container.
type Guest struct {
	Kind      string  `json:"type"` // qemu or lxc
	VMID      int     `json:"vmid"`
	Name      string  `json:"name"`
	Node      string  `json:"node"`
	Status    string  `json:"status"`
	Pool      string  `json:"pool"`
	Tags      string  `json:"tags"`
	Template  bool    `json:"template"`
	CPU       float64 `json:"cpu"`
	MaxCPU    float64 `json:"maxcpu"`
	Memory    float64 `json:"mem"`
	MaxMemory float64 `json:"maxmem"`
	MaxDisk   float64 `json:"maxdisk"`
	Uptime    float64 `json:"uptime"`
	HAState   string  `json:"hastate"`
}

// UnmarshalJSON also takes the number of a guest as a text. The server sends it so to
// everybody but a super admin, as the original did.
func (g *Guest) UnmarshalJSON(raw []byte) error {
	type plain Guest
	v := struct {
		*plain
		VMID Loose `json:"vmid"`
	}{plain: (*plain)(g)}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	n, err := strconv.Atoi(string(v.VMID))
	if err != nil {
		return fmt.Errorf("a guest has the number %q", v.VMID)
	}
	g.VMID = n
	return nil
}

// Backups is a Proxmox Backup Server.
type Backups struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Version    string `json:"version"`
	Datastores []struct {
		Name    string  `json:"name"`
		Total   float64 `json:"total"`
		Used    float64 `json:"used"`
		Percent float64 `json:"usagePercent"`
		Backups int     `json:"backupCount"`
	} `json:"datastores"`
}

// Inventory reads the inventory. With fresh, the server asks every cluster
// again.
func (c *Client) Inventory(ctx context.Context, fresh bool) (*Inventory, error) {
	path := "/api/v1/inventory"
	if fresh {
		path += "?refresh=true"
	}
	a, err := Get[struct {
		Data *Inventory `json:"data"`
	}](ctx, c, path)
	return a.Data, err
}
