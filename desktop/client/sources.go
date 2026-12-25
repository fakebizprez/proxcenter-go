package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// The other platforms that machines can come from.
const (
	VMware  = "vmware"
	HyperV  = "hyperv"
	Nutanix = "nutanix"
	XCPng   = "xcpng"
)

// Source reports whether machines can be brought over from a connection.
func (v Connection) Source() bool {
	return v.Kind == VMware || v.Kind == HyperV || v.Kind == Nutanix || v.Kind == XCPng
}

// Settings are all settings of a connection. Its secrets stay on the server.
type Settings struct {
	Connection
	Datacenter string `json:"vmwareDatacenter"`
	Share      string `json:"hypervShareName"` // where Hyper-V keeps its disks
	SSHPort    int    `json:"sshPort"`
	SSHUser    string `json:"sshUser"`
	SSHMethod  string `json:"sshAuthMethod"` // "key" or "password"
	HasKey     bool   `json:"sshKeyConfigured"`
	HasSecret  bool   `json:"sshPassConfigured"`

	// How migrations go. nil is what is usual.
	AtOnce        *int  `json:"migrationMaxParallel"`              // to a cluster
	AtOnceNode    *int  `json:"migrationMaxPerNode"`               // to each of its nodes
	AtOnceHost    *int  `json:"migrationMaxPerSourceHost"`         // from each host of VMware
	Interval      *int  `json:"migrationSyncIntervalSec"`          // between two copies of changes
	Rate          *int  `json:"migrationCopyRateLimitPerHostMBps"` // from each host of a source
	Compares      *bool `json:"integrityCheckEnabled"`             // samples of each copy
	CompareCount  *int  `json:"integrityRegionCount"`
	CompareSizeMB *int  `json:"integrityRegionSizeMiB"`
	ZeroRate      *int  `json:"warmZeroRateLimitMBps"` // while a new disk is emptied
}

func connection(id string) string { return "/api/v1/connections/" + url.PathEscape(id) }

// Settings reads the settings of a connection.
func (c *Client) Settings(ctx context.Context, id string) (Settings, error) {
	return read[Settings](ctx, c, connection(id))
}

// SSH is the way in to a node or host.
type SSH struct {
	On          bool
	User        string
	Port        int    // 0 for 22
	Method      string // "key" or "password"
	Key, Phrase string
	Password    string
}

// into adds the fields of the server. A secret that is not typed stays as it is.
func (v SSH) into(body map[string]any) {
	if body["sshEnabled"] = v.On; !v.On {
		return
	}
	body["sshUser"], body["sshAuthMethod"] = v.User, v.Method
	if v.Port != 0 {
		body["sshPort"] = v.Port
	}
	for name, secret := range map[string]string{"sshKey": v.Key, "sshPassphrase": v.Phrase, "sshPassword": v.Password} {
		if secret != "" {
			body[name] = secret
		}
	}
}

// NewSource is another platform to add.
type NewSource struct {
	Name, Kind, Address string
	// Way is "esxi" or "vcenter" for VMware, and for XCP-ng "xapi" for a pool or
	// "xo" for Xen Orchestra.
	Way            string
	User, Password string
	Datacenter     string // of a vCenter, or ""
	Share          string // of Hyper-V
	Insecure       bool   // its certificate is not checked
	SSH            SSH    // for VMware
}

// AddSource adds another platform, and returns its id. The server calls a
// VMware host but does not sign in, and does not call Hyper-V and Nutanix: try
// them with SourceState.
func (c *Client) AddSource(ctx context.Context, n NewSource) (string, error) {
	body := map[string]any{"name": n.Name, "type": n.Kind, "baseUrl": n.Address, "vmwareUser": n.User, "vmwarePassword": n.Password, "insecureTLS": n.Insecure}
	for name, v := range map[string]string{"subType": n.Way, "vmwareDatacenter": n.Datacenter, "hypervShareName": n.Share} {
		if v != "" {
			body[name] = v
		}
	}
	if n.Kind == VMware {
		n.SSH.into(body)
	}
	a, err := Send[data[struct {
		ID string `json:"id"`
	}]](ctx, c, http.MethodPost, "/api/v1/connections", body)
	return a.Data.ID, err
}

// Changed is what changes about a connection. nil and "" leave a part as it is.
type Changed struct {
	Name, Address string
	Way           string
	User          string // of another platform
	Secret        string // its password, or the token of a Proxmox server
	Datacenter    *string
	Insecure      *bool
	Confirmed     string // the fingerprint the user has compared
	SSH           *SSH
	// Limits are fields of Settings by the names of the server. nil in it means
	// what is usual.
	Limits map[string]any
}

// ChangeConnection changes a connection. The error is an *Unconfirmed when the
// user must compare a fingerprint first.
func (c *Client) ChangeConnection(ctx context.Context, v Connection, n Changed) error {
	body := map[string]any{}
	for name, value := range n.Limits {
		body[name] = value
	}
	secret := "apiToken"
	if v.Source() {
		secret = "vmwarePassword"
	}
	for name, value := range map[string]string{"name": n.Name, "baseUrl": n.Address, "subType": n.Way, "vmwareUser": n.User, secret: n.Secret, "tlsConfirmFingerprint": n.Confirmed} {
		if value != "" {
			body[name] = value
		}
	}
	if n.Datacenter != nil {
		body["vmwareDatacenter"] = *n.Datacenter
	}
	if n.Insecure != nil {
		body["insecureTLS"] = *n.Insecure
	}
	if n.SSH != nil {
		n.SSH.into(body)
	}
	_, err := Send[struct{}](ctx, c, http.MethodPatch, connection(v.ID), body)
	return unconfirmed(err)
}

// unconfirmed turns the question for a fingerprint into an *Unconfirmed.
func unconfirmed(err error) error {
	var e *Error
	if errors.As(err, &e) && e.Code == "tls_confirmation_required" {
		var said struct {
			TLS *Unconfirmed `json:"tls"`
		}
		if json.Unmarshal(e.Body, &said) == nil && said.TLS != nil && said.TLS.Fingerprint != "" {
			return said.TLS
		}
	}
	return err
}

// SSHTry is how the sign-in to one machine went.
type SSHTry struct {
	Node    string `json:"node"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Status  string `json:"status"` // "ok" or "error"
	Error   string `json:"error"`
	HostKey *struct {
		Endpoint    string `json:"endpoint"`
		Kind        string `json:"key_type"`
		Fingerprint string `json:"fingerprint"`
		State       string `json:"state"`
	} `json:"host_key"`
}

// TrySSH signs in to the machines of a connection over SSH. v can hold what is
// not stored yet, and nil means the stored settings.
func (c *Client) TrySSH(ctx context.Context, id string, v *SSH) ([]SSHTry, error) {
	body := map[string]any{}
	if v != nil {
		v.into(body)
	}
	a, err := Send[struct {
		Nodes []SSHTry `json:"nodes"`
	}](ctx, c, http.MethodPost, connection(id)+"/test-ssh", body)
	return a.Nodes, err
}

// SourceState says how another platform answers.
type SourceState struct {
	Status  string `json:"status"` // "online", "auth_error" or "error"
	Host    string `json:"host"`
	Warning string `json:"warning"`
	Error   string `json:"error"`
	Version string `json:"version"`
	// VMware tells these. A host with a free license refuses changes, so nothing
	// can power its machines off.
	Edition string `json:"licenseEdition"`
	Full    *bool  `json:"licenseFull"`
	VCenter bool   `json:"isVcenter"`

	Name    string `json:"hostname"`    // of a Hyper-V host
	Cluster string `json:"clusterName"` // of Nutanix
	Way     string `json:"mode"`        // of XCP-ng: "xo" or "xapi"
	Hosts   int    `json:"hostCount"`
}

func source(kind, id string) string { return "/api/v1/" + kind + "/" + url.PathEscape(id) }

// SourceState signs in to another platform.
func (c *Client) SourceState(ctx context.Context, v Connection) (SourceState, error) {
	s, err := read[SourceState](ctx, c, source(v.Kind, v.ID)+"/status")
	// Most hosts of VMware refuse a login as a failure of their own.
	if err != nil && strings.Contains(err.Error(), "InvalidLogin") {
		return SourceState{Status: "auth_error", Host: v.Address}, nil
	}
	return s, err
}

// Foreign is a machine of another platform. What a platform does not tell stays
// empty.
type Foreign struct {
	ID       string  `json:"vmid"`
	Name     string  `json:"name"`
	Status   string  `json:"status"` // "running", "stopped" or "suspended"
	CPUs     float64 `json:"cpu"`
	Memory   float64 `json:"memory_size_MiB"`
	System   string  `json:"guest_OS"`
	Used     float64 `json:"committed"` // bytes
	Tools    string  `json:"toolsStatus"`
	ToolsRun string  `json:"toolsRunningStatus"`
	EL10     bool    `json:"el10"` // its system needs a newer processor type
	// Where a vCenter keeps it. A migration needs all three.
	Datacenter string `json:"vcenterDatacenter"`
	Cluster    string `json:"vcenterCluster"`
	Host       string `json:"vcenterHost"`
	// The files of its disks on Hyper-V, there and as a node sees them.
	Files  []string `json:"diskPaths"`
	Mounts []string `json:"diskMountPaths"`
}

// Foreign lists the machines of another platform.
func (c *Client) Foreign(ctx context.Context, v Connection) ([]Foreign, error) {
	a, err := read[struct {
		All []Foreign `json:"vms"`
	}](ctx, c, source(v.Kind, v.ID)+"/vms")
	return a.All, err
}

// ForeignDisk is a disk of a machine of another platform.
type ForeignDisk struct {
	Label   string  `json:"label"`
	Size    float64 `json:"capacityBytes"` // 0 when the platform does not tell
	File    string  `json:"fileName"`
	Thin    bool    `json:"thinProvisioned"`
	Mode    string  `json:"diskMode"`
	Sharing string  `json:"sharing"`
}

// ForeignCard is a network card of a machine of another platform.
type ForeignCard struct {
	Label   string `json:"label"`
	Type    string `json:"type"`
	MAC     string `json:"macAddress"`
	Network string `json:"network"`
}

// ForeignDetail is everything known about a machine of another platform.
type ForeignDetail struct {
	Foreign
	System    string        `json:"guestOS"`
	CPUs      float64       `json:"numCPU"`
	PerSocket float64       `json:"numCoresPerSocket"`
	Sockets   float64       `json:"sockets"`
	Memory    float64       `json:"memoryMB"`
	Hardware  string        `json:"vmxVersion"`
	Firmware  string        `json:"firmware"` // "bios" or "efi"
	Notes     string        `json:"annotation"`
	Address   string        `json:"ipAddress"`
	Disks     []ForeignDisk `json:"disks"`
	Cards     []ForeignCard `json:"nics"`     // VMware
	Networks  []ForeignCard `json:"networks"` // the others
	TPM       bool          `json:"hasVtpm"`
	Snapshots int           `json:"snapshotCount"`
}

// ForeignDetail reads a machine of another platform.
func (c *Client) ForeignDetail(ctx context.Context, v Connection, machine string) (ForeignDetail, error) {
	return read[ForeignDetail](ctx, c, source(v.Kind, v.ID)+"/vms/"+url.PathEscape(machine))
}

// ForeignNetwork is a network of VMware that some machines use.
type ForeignNetwork struct {
	Name     string `json:"name"`
	Machines int    `json:"vmCount"`
}

// ForeignNetworks lists the networks that some machines of VMware use.
func (c *Client) ForeignNetworks(ctx context.Context, id string, machines []string) ([]ForeignNetwork, error) {
	a, err := Send[data[struct {
		All []ForeignNetwork `json:"networks"`
	}]](ctx, c, http.MethodPost, source(VMware, id)+"/vms/networks", map[string]any{"vmids": machines})
	return a.Data.All, err
}

// CopyAdapter is a card of an ESXi host that disks can be copied through.
type CopyAdapter struct {
	Device  string `json:"device"`
	Address string `json:"address"` // "" when it has none
	Group   string `json:"portgroup"`
}

// CopyAdapters lists the cards of the host of a machine. usual is the one that
// is taken without a choice.
func (c *Client) CopyAdapters(ctx context.Context, id, machine string) (all []CopyAdapter, usual string, err error) {
	a, err := read[struct {
		Usual string        `json:"defaultDevice"`
		All   []CopyAdapter `json:"vnics"`
	}](ctx, c, source(VMware, id)+"/vms/"+url.PathEscape(machine)+"/copy-interfaces")
	return a.All, a.Usual, err
}
