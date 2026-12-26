package client

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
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

// Disc reports whether an image is a disc to install a system from.
func (v Image) Disc() bool { return strings.EqualFold(v.Format, "iso") }

// Images lists the images a guest can be made from.
func (c *Client) Images(ctx context.Context) ([]Image, error) {
	a, err := c.Catalog(ctx)
	return a.Images, err
}

// Catalog is the list of images, and what is known about it.
type Catalog struct {
	Images []Image `json:"images"`
	About  *struct {
		Updated string     `json:"catalogUpdatedAt"` // a day
		Checked *time.Time `json:"lastCheckedAt"`
		Error   string     `json:"lastError"`
		Verify  bool       `json:"nodeTlsVerify"` // nodes check the certificates of the vendors
	} `json:"meta"`
}

// Catalog reads the list of images.
func (c *Client) Catalog(ctx context.Context) (Catalog, error) {
	return read[Catalog](ctx, c, "/api/v1/templates/catalog")
}

// RefreshCatalog looks for a newer list, and returns how many images are new,
// changed or gone.
func (c *Client) RefreshCatalog(ctx context.Context) (int, error) {
	a, err := Send[data[struct {
		Added, Updated, Removed []string
		Error                   string
	}]](ctx, c, http.MethodPost, "/api/v1/templates/catalog/refresh", nil)
	if err == nil && a.Data.Error != "" {
		err = errors.New(a.Data.Error)
	}
	return len(a.Data.Added) + len(a.Data.Updated) + len(a.Data.Removed), err
}

// VerifyVendors says whether nodes check the certificates of the vendors they
// download from.
func (c *Client) VerifyVendors(ctx context.Context, on bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, "/api/v1/templates/catalog/settings", map[string]bool{"nodeTlsVerify": on})
	return err
}

// Grants are the customers that may use an image or a blueprint of the provider.
type Grants struct {
	Tenants []string `json:"tenantIds"`
	VDCs    []string `json:"vdcIds"`
}

// Copy is a volume of an image on one cluster.
type Copy struct {
	Cluster string `json:"connectionId"`
	Node    string `json:"node"`
	Volume  string `json:"volumeId"`
}

// OwnImage is an image someone added: an address to download from, or a volume
// on a cluster.
type OwnImage struct {
	ID          string  `json:"id"`
	Slug        string  `json:"slug"`
	Name        string  `json:"name"`
	Vendor      string  `json:"vendor"`
	Version     string  `json:"version"`
	Arch        string  `json:"arch"`
	Format      string  `json:"format"` // qcow2, raw, vmdk, img or iso
	Source      string  `json:"sourceType"`
	Address     string  `json:"downloadUrl"`
	Sums        string  `json:"checksumUrl"`
	Insecure    bool    `json:"insecureTls"`
	Cluster     string  `json:"sourceConnectionId"`
	Node        string  `json:"sourceNode"`
	Volume      string  `json:"volumeId"`
	Copies      []Copy  `json:"extraLocations"`
	Disk        string  `json:"defaultDiskSize"` // such as 20G
	LeastMemory int     `json:"minMemory"`
	Memory      int     `json:"recommendedMemory"`
	LeastCores  int     `json:"minCores"`
	Cores       int     `json:"recommendedCores"`
	OSType      string  `json:"ostype"`
	Tags        string  `json:"tags"`
	Shared      bool    `json:"isShared"` // every customer may use it
	Grants      *Grants `json:"grants"`
}

// Where an own image comes from.
const (
	FromAddress = "url"
	FromVolume  = "volume"
)

const ownPath = "/api/v1/templates/custom-images"

// OwnImages lists the images of the user's tenant.
func (c *Client) OwnImages(ctx context.Context) ([]OwnImage, error) {
	return read[[]OwnImage](ctx, c, ownPath)
}

// SaveImage adds an image, or changes the one with its id.
func (c *Client) SaveImage(ctx context.Context, v OwnImage) error {
	optional := func(text string) any {
		if text == "" {
			return nil
		}
		return text
	}
	body := map[string]any{"name": v.Name, "vendor": v.Vendor, "version": v.Version, "arch": v.Arch, "format": v.Format, "sourceType": v.Source,
		"defaultDiskSize": v.Disk, "minMemory": v.LeastMemory, "recommendedMemory": v.Memory, "minCores": v.LeastCores, "recommendedCores": v.Cores,
		"ostype": v.OSType, "tags": optional(v.Tags), "isShared": v.Shared}
	if v.Source == FromAddress {
		body["downloadUrl"], body["checksumUrl"], body["insecureTls"] = v.Address, optional(v.Sums), v.Insecure
	} else {
		body["volumeId"], body["sourceConnectionId"], body["sourceNode"], body["extraLocations"] = v.Volume, v.Cluster, v.Node, append([]Copy{}, v.Copies...)
	}
	if v.Grants != nil {
		body["grantTenantIds"] = append([]string{}, v.Grants.Tenants...)
	}
	method, path := http.MethodPost, ownPath
	if v.ID != "" {
		method, path = http.MethodPut, path+"/"+url.PathEscape(v.ID)
	}
	_, err := Send[struct{}](ctx, c, method, path, body)
	return err
}

// DeleteImage takes an own image out of the list. Its file stays where it is.
func (c *Client) DeleteImage(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, ownPath+"/"+url.PathEscape(id), nil)
	return err
}

// Blueprint is an image with everything a guest made from it gets.
type Blueprint struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Image       string     `json:"imageSlug"`
	Hardware    Hardware   `json:"hardware"`
	First       FirstStart `json:"cloudInit"`
	Tags        string     `json:"tags"`
	Public      bool       `json:"isPublic"`
	Shared      bool       `json:"isShared"`
	Own         bool       `json:"ownedByCaller"` // of the user's tenant, which may change it
	Grants      *Grants    `json:"grants"`
}

const blueprintPath = "/api/v1/templates/blueprints"

// Blueprints lists those the user can use.
func (c *Client) Blueprints(ctx context.Context) ([]Blueprint, error) {
	return read[[]Blueprint](ctx, c, blueprintPath)
}

// SaveBlueprint makes a blueprint, or changes the one with its id.
func (c *Client) SaveBlueprint(ctx context.Context, v Blueprint) error {
	body := map[string]any{"name": v.Name, "description": v.Description, "imageSlug": v.Image, "hardware": v.Hardware, "cloudInit": v.First, "tags": v.Tags, "isPublic": v.Public, "isShared": v.Shared}
	if v.Grants != nil {
		body["grantTenantIds"] = append([]string{}, v.Grants.Tenants...)
	}
	method, path := http.MethodPost, blueprintPath
	if v.ID != "" {
		method, path = http.MethodPut, path+"/"+url.PathEscape(v.ID)
	}
	_, err := Send[struct{}](ctx, c, method, path, body)
	return err
}

// DeleteBlueprint deletes a blueprint. Guests made from it stay.
func (c *Client) DeleteBlueprint(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, blueprintPath+"/"+url.PathEscape(id), nil)
	return err
}

// Hardware is what a guest gets that is made from an image. The names of the
// fields are those of Proxmox where it has one.
type Hardware struct {
	Cores      int    `json:"cores"`
	Sockets    int    `json:"sockets"`
	Memory     int    `json:"memory"`   // in MB
	Disk       string `json:"diskSize"` // such as 20G
	Controller string `json:"scsihw,omitempty"`
	Card       string `json:"networkModel,omitempty"`
	Bridge     string `json:"networkBridge,omitempty"`
	VLAN       *int   `json:"vlanTag,omitempty"`
	OSType     string `json:"ostype,omitempty"`
	Agent      bool   `json:"agent"` // the guest agent of its system
	CPU        string `json:"cpu,omitempty"`
	Firmware   string `json:"bios,omitempty"`
	Board      string `json:"machine,omitempty"`
	TPM        bool   `json:"tpm,omitempty"`
	Bus        string `json:"diskBus,omitempty"`
	Display    string `json:"vga,omitempty"`
}

// FirstStart is what the system is told as it starts for the first time.
type FirstStart struct {
	User     string `json:"ciuser,omitempty"`
	Password string `json:"cipassword,omitempty"` // the server never stores it
	Keys     string `json:"sshKeys,omitempty"`
	IP       string `json:"ipconfig0,omitempty"` // as Proxmox writes it
	Servers  string `json:"nameserver,omitempty"`
	Domain   string `json:"searchdomain,omitempty"`
	File     string `json:"customFile,omitempty"` // more of it, such as local:snippets/base.yaml
	Slot     string `json:"customFileSlot,omitempty"`
}

// Address returns the fixed address of the first network card, with the length
// of its network, and the gateway. They are empty for DHCP.
func (f FirstStart) Address() (address, gateway string) {
	for part := range strings.SplitSeq(f.IP, ",") {
		if v, ok := strings.CutPrefix(part, "ip="); ok && v != "dhcp" {
			address = v
		} else if v, ok := strings.CutPrefix(part, "gw="); ok {
			gateway = v
		}
	}
	return address, gateway
}

// SetAddress is the other way round. What is said about IPv6 stays.
func (f *FirstStart) SetAddress(address, gateway string) {
	parts := []string{"ip=" + cmp.Or(address, "dhcp")}
	if gateway != "" {
		parts = append(parts, "gw="+gateway)
	}
	for part := range strings.SplitSeq(f.IP, ",") {
		if strings.HasPrefix(part, "ip6=") || strings.HasPrefix(part, "gw6=") {
			parts = append(parts, part)
		}
	}
	f.IP = strings.Join(parts, ",")
}

// Order is a guest to make from an image.
type Order struct {
	Cluster, Node string
	Image         string // its id
	Blueprint     string // the id of the one it follows, or ""
	Name          string
	Storage       string
	DiscStorage   string // for an image that is a disc to install from
	Hardware      Hardware
	First         FirstStart
	Start, HA     bool
}

// Deploy starts to make guests from images, all on one cluster. It returns the
// numbers of those that are being made, and stops at the first that is not.
func (c *Client) Deploy(ctx context.Context, once *Once, orders ...Order) (made []int, err error) {
	if len(orders) == 0 {
		return nil, nil
	}
	ids, err := once.guests(ctx, c, orders[0].Cluster, len(orders))
	if err != nil {
		return nil, err
	}
	for i, o := range orders {
		body := map[string]any{"connectionId": o.Cluster, "node": o.Node, "storage": o.Storage, "vmid": ids[i], "vmName": o.Name, "imageSlug": o.Image,
			"hardware": o.Hardware, "cloudInit": o.First, "start": o.Start}
		if o.HA {
			body["ha"] = true
		}
		if o.Blueprint != "" {
			body["blueprintId"] = o.Blueprint
		}
		if o.DiscStorage != "" {
			body["isoStorage"] = o.DiscStorage
		}
		if _, err := SendOnce[struct{}](ctx, c, once.part(i), guest(ids[i], o.Name), "/api/v1/templates/deploy", body); err != nil {
			return made, err
		}
		made = append(made, ids[i])
	}
	return made, nil
}

// Deployment is a guest that is made from an image, or was.
type Deployment struct {
	ID        string     `json:"id"`
	Name      string     `json:"vmName"`
	Number    int        `json:"vmid"`
	Cluster   string     `json:"connectionId"`
	Node      string     `json:"node"`
	Image     string     `json:"imageSlug"`
	Blueprint string     `json:"blueprintId"`
	Status    string     `json:"status"`
	Step      string     `json:"currentStep"`
	Error     string     `json:"error"`
	Task      string     `json:"taskUpid"` // it waits for, or failed with
	Started   time.Time  `json:"createdAt"`
	Ended     *time.Time `json:"completedAt"`
	Config    struct {
		Storage  string     `json:"storage"`
		Hardware Hardware   `json:"hardware"`
		First    FirstStart `json:"cloudInit"`
		HA       bool       `json:"ha"`
	} `json:"config"`
}

// Runs reports whether the guest is still being made.
func (d Deployment) Runs() bool { return d.Status != "completed" && d.Status != "failed" }

// Deployments lists them, newest first.
func (c *Client) Deployments(ctx context.Context) ([]Deployment, error) {
	return read[[]Deployment](ctx, c, "/api/v1/templates/deployments?limit=200")
}

// ForgetDeployment removes the record of a deployment. The guest stays.
func (c *Client) ForgetDeployment(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/templates/deployments/"+url.PathEscape(id), nil)
	return err
}
