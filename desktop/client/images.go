package client

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Image is a disk with a ready system, from which a guest is made.
type Image struct {
	ID      string `json:"slug"`
	Name    string `json:"name"`
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
	Format  string `json:"format"`
	Disk    string `json:"defaultDiskSize"` // such as 20G
	Memory  int    `json:"recommendedMemory"`
	Cores   int    `json:"recommendedCores"`
	OSType  string `json:"ostype"`
	Own     bool   `json:"isCustom"`
}

// Images lists the images a guest can be made from. Discs to install from are
// not among them.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	a, err := read[struct {
		Images []Image `json:"images"`
	}](ctx, c, "/api/v1/templates/catalog")
	return slices.DeleteFunc(a.Images, func(v Image) bool { return v.Format == "iso" }), err
}

// Order is a guest to make from an image.
type Order struct {
	Cluster, Node string
	Image         Image
	Name          string
	Cores, Memory int // memory in MB
	Disk          int // in GB
	Storage       string
	Bridge        string
	VLAN          int // or 0
	// What the system is told as it starts for the first time.
	User, Password, Keys string
	Address, Gateway     string // empty for DHCP. The address has the length of its network
	Start                bool
}

// Deploy starts to make a guest from an image and returns its number.
func (c *Client) Deploy(ctx context.Context, o Order) (int, error) {
	id, err := c.NextID(ctx, o.Cluster)
	if err != nil {
		return 0, err
	}
	hardware := map[string]any{"cores": o.Cores, "memory": o.Memory, "diskSize": fmt.Sprintf("%dG", o.Disk), "networkBridge": o.Bridge, "cpu": "x86-64-v2-AES"}
	if o.Image.OSType != "" {
		hardware["ostype"] = o.Image.OSType
	}
	if o.VLAN > 0 {
		hardware["vlanTag"] = o.VLAN
	}
	ip := "ip=dhcp"
	if o.Address != "" {
		ip = "ip=" + o.Address
		if o.Gateway != "" {
			ip += ",gw=" + o.Gateway
		}
	}
	setup := map[string]any{"ipconfig0": ip}
	for name, v := range map[string]string{"ciuser": o.User, "cipassword": o.Password, "sshKeys": strings.TrimSpace(o.Keys)} {
		if v != "" {
			setup[name] = v
		}
	}
	_, err = Send[struct{}](ctx, c, http.MethodPost, "/api/v1/templates/deploy", map[string]any{
		"connectionId": o.Cluster, "node": o.Node, "storage": o.Storage, "vmid": id, "vmName": o.Name, "imageSlug": o.Image.ID,
		"hardware": hardware, "cloudInit": setup, "start": o.Start,
	})
	return id, err
}

// Deployment is a guest that is made from an image, or was.
type Deployment struct {
	ID      string    `json:"id"`
	Name    string    `json:"vmName"`
	Number  int       `json:"vmid"`
	Node    string    `json:"node"`
	Image   string    `json:"imageSlug"`
	Status  string    `json:"status"`
	Step    string    `json:"currentStep"`
	Error   string    `json:"error"`
	Started time.Time `json:"createdAt"`
}

// Deployments lists them, newest first.
func (c *Client) Deployments(ctx context.Context) ([]Deployment, error) {
	return read[[]Deployment](ctx, c, "/api/v1/templates/deployments?limit=50")
}
