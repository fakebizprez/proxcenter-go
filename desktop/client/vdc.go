package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Limits are the most a virtual datacenter may use. Nil is no limit.
type Limits struct {
	CPUs      *int `json:"maxVcpus"`
	Memory    *int `json:"maxRamMb"`
	Storage   *int `json:"maxStorageMb"`
	Guests    *int `json:"maxVms"`
	Snapshots *int `json:"maxSnapshots"`
	Backups   *int `json:"maxBackups"`
	Networks  *int `json:"maxVnets"`
}

// Used is what a virtual datacenter uses now, in MB where it is a size.
type Used struct {
	CPUs      float64    `json:"usedVcpus"`
	Memory    float64    `json:"usedRamMb"`
	Storage   float64    `json:"usedStorageMb"`
	Guests    float64    `json:"usedVms"`
	Snapshots float64    `json:"usedSnapshots"`
	Backups   float64    `json:"usedBackups"`
	Counted   *time.Time `json:"lastSyncedAt"`
}

// SharedBridge is a network of the provider that a datacenter may use.
type SharedBridge struct {
	Bridge string `json:"bridge"`
	Label  string `json:"label"`
}

// VLANs are the tags a datacenter may choose from on a bridge.
type VLANs struct {
	Bridge string `json:"bridge"`
	First  int    `json:"rangeStart"`
	Last   int    `json:"rangeEnd"`
}

// PolicyShare is a storage policy a datacenter may use, up to Quota MB.
type PolicyShare struct {
	ID      string `json:"policyId"`
	Name    string `json:"name"`
	Storage string `json:"storageId"`
	Quota   *int   `json:"quotaMb"`
}

// Library is a storage with discs a datacenter may use.
type Library struct {
	Storage string `json:"storageId"`
	Uploads bool   `json:"allowUploads"`
}

// Processors says which processor models a tenant may choose.
type Processors struct {
	Mode     string   `json:"cpuModelMode"` // unrestricted, custom or selected
	Allowed  []string `json:"cpuAllowedModels"`
	Default  string   `json:"cpuDefaultModel"`
	Advanced bool     `json:"cpuAdvancedSettings"`
}

// VDC is a virtual datacenter: a part of a cluster for a tenant.
type VDC struct {
	ID          string         `json:"id"`
	Tenant      string         `json:"tenantId"`
	TenantName  string         `json:"tenantName"`
	Cluster     string         `json:"connectionId"`
	Name        string         `json:"name"`
	Slug        string         `json:"slug"`
	Description string         `json:"description"`
	Pool        string         `json:"pvePoolName"`
	Zone        string         `json:"sdnZoneName"` // "" when it has no zone of its own
	EVPN        string         `json:"evpnZoneId"`
	Storage     string         `json:"primaryStorage"`
	Processors  Processors     `json:"computePolicy"`
	Blank       bool           `json:"allowBlankVms"`
	Edge        string         `json:"edgeModel"` // tenant or platform
	Enabled     bool           `json:"enabled"`
	Nodes       []string       `json:"nodes"`
	Limits      *Limits        `json:"quota"`
	Used        *Used          `json:"usage"`
	Bridges     []SharedBridge `json:"sharedBridges"`
	VLANs       []VLANs        `json:"vlanPools"`
	Policies    []PolicyShare  `json:"storagePolicies"`
	Libraries   []Library      `json:"isoLibraries"`

	Shared bool `json:"-"` // to be made without a zone of its own, only in EVPN
}

const vdcs = "/api/v1/admin/vdcs"

func (v VDC) path() string { return vdcs + "/" + url.PathEscape(v.ID) }

// VDCs lists the virtual datacenters of every tenant.
func (c *Client) VDCs(ctx context.Context) ([]VDC, error) { return read[[]VDC](ctx, c, vdcs) }

// Count asks the cluster what a datacenter uses now.
func (c *Client) Count(ctx context.Context, v VDC) error {
	_, err := Get[struct{}](ctx, c, v.path()+"/usage?refresh=true")
	return err
}

// SaveVDC makes a datacenter, or changes the one with the id. Its tenant, its
// cluster and its short name stay as they were made.
func (c *Client) SaveVDC(ctx context.Context, v VDC) error {
	bridges, vlans, policies, libraries := append([]SharedBridge{}, v.Bridges...), append([]VLANs{}, v.VLANs...), []map[string]any{}, append([]Library{}, v.Libraries...)
	for _, p := range v.Policies {
		policies = append(policies, map[string]any{"policyId": p.ID, "quotaMb": p.Quota})
	}
	limits := v.Limits
	if limits == nil {
		limits = &Limits{}
	}
	body := map[string]any{
		"name": v.Name, "description": v.Description, "nodes": v.Nodes, "primaryStorage": v.Storage, "allowBlankVms": v.Blank, "edgeModel": v.Edge, "evpnZoneId": v.EVPN,
		"sharedBridges": bridges, "vlanPools": vlans, "storagePolicies": policies, "isoLibraries": libraries, "quota": limits,
		"computePolicy": map[string]any{"cpuModelMode": v.Processors.Mode, "cpuAllowedModels": append([]string{}, v.Processors.Allowed...), "cpuDefaultModel": v.Processors.Default, "cpuAdvancedSettings": v.Processors.Advanced},
	}
	if v.ID != "" {
		body["enabled"] = v.Enabled
		return c.tell(ctx, http.MethodPut, v.path(), body)
	}
	body["tenantId"], body["connectionId"], body["slug"], body["ownVxlanZone"] = v.Tenant, v.Cluster, v.Slug, !v.Shared
	return c.tell(ctx, http.MethodPost, vdcs, body)
}

// DeleteVDC deletes a datacenter with its networks. The server refuses while it
// has guests. warnings say what stays behind on a Backup Server.
func (c *Client) DeleteVDC(ctx context.Context, v VDC) (warnings []string, err error) {
	a, err := Send[struct {
		Data       struct{ Warnings []string }
		NotApplied bool
	}](ctx, c, http.MethodDelete, v.path(), nil)
	if err == nil && a.NotApplied {
		err = ErrNotApplied
	}
	return a.Data.Warnings, err
}

// Place is a cluster or a Backup Server, whoever it belongs to.
type Place struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Pool bool   `json:"inProviderPool"` // datacenters can be made on it
}

// Places lists the clusters ("pve") or Backup Servers ("pbs") there are.
func (c *Client) Places(ctx context.Context, kind string) ([]Place, error) {
	return read[[]Place](ctx, c, "/api/v1/admin/connections?type="+url.QueryEscape(kind))
}

// Ground is what a datacenter on a cluster can have.
type Ground struct {
	Nodes    []string
	Storages []string // shared, for disks
	Bridges  []string // the networks of the provider
	Trunks   []string // the bridges that can carry VLANs
	Policies []Policy
	Zones    []Named // the shared zones that run on the cluster
	Discs    []string
}

func onCluster(cluster, below string) string {
	return "/api/v1/admin/connections/" + url.PathEscape(cluster) + below
}

// resources names the nodes of a cluster and its shared storages for disks.
func (c *Client) resources(ctx context.Context, cluster, vdc string) (nodes, storages []string, err error) {
	have, err := read[struct {
		Nodes    []Named `json:"nodes"`
		Storages []Named `json:"storages"`
	}](ctx, c, onCluster(cluster, "/available-resources?vdcId="+url.QueryEscape(vdc)))
	for _, n := range have.Nodes {
		nodes = append(nodes, n.Name)
	}
	for _, s := range have.Storages {
		storages = append(storages, s.ID)
	}
	return nodes, storages, err
}

// SharedStorages names the storages for disks that all nodes of a cluster
// share.
func (c *Client) SharedStorages(ctx context.Context, cluster string) ([]string, error) {
	_, storages, err := c.resources(ctx, cluster, "")
	return storages, err
}

// providerBridges names the networks of a cluster that belong to no datacenter.
func (c *Client) providerBridges(ctx context.Context, cluster, scope string) (names []string, err error) {
	found, err := read[[]struct {
		Name string `json:"iface"`
	}](ctx, c, onCluster(cluster, "/provider-bridges"+scope))
	for _, b := range found {
		names = append(names, b.Name)
	}
	return names, err
}

// GroundOf reads what a cluster can give. vdc is the datacenter that is changed,
// whose own storage counts too.
func (c *Client) GroundOf(ctx context.Context, cluster, vdc string) (o Ground, err error) {
	if o.Nodes, o.Storages, err = c.resources(ctx, cluster, vdc); err != nil {
		return o, err
	}
	for scope, to := range map[string]*[]string{"": &o.Bridges, "?scope=vlan-pool": &o.Trunks} {
		if *to, err = c.providerBridges(ctx, cluster, scope); err != nil {
			return o, err
		}
	}
	if o.Policies, err = c.Policies(ctx, cluster); err != nil {
		return o, err
	}
	zones, err := c.Shared(ctx)
	if err != nil {
		return o, err
	}
	for _, z := range zones {
		for _, m := range z.Members {
			if m.Cluster == cluster {
				o.Zones = append(o.Zones, Named{z.ID, z.Name})
			}
		}
	}
	all, _, err := c.Storages(ctx)
	seen := map[string]bool{}
	for _, s := range all {
		for _, content := range s.Content {
			if s.Cluster == cluster && content == "iso" && !seen[s.Name] {
				seen[s.Name], o.Discs = true, append(o.Discs, s.Name)
			}
		}
	}
	return o, err
}

// VNetwork is a network of a datacenter.
type VNetwork struct {
	ID          string `json:"id"`
	Name        string `json:"displayName"`
	Description string `json:"description"`
	Tag         int    `json:"tag"`
	Type        string `json:"type"` // vxlan, vlan or evpn
	Bridge      string `json:"bridge"`
	Firewall    bool   `json:"firewall"`
	Subnet      *struct {
		CIDR    string   `json:"cidr"`
		Gateway string   `json:"gateway"`
		Servers []string `json:"dnsServers"`
	} `json:"subnet"`
	Spans *struct {
		Name   string `json:"name"`
		Shared bool   `json:"shared"`
	} `json:"tenantNetwork"`
	Use struct {
		Used   int `json:"used"`
		Usable int `json:"usable"`
	} `json:"ipamUsage"`
}

func (v VDC) networks() string { return "/api/v1/vdcs/" + url.PathEscape(v.ID) + "/vnets" }

// VNetworks lists the networks of a datacenter.
func (c *Client) VNetworks(ctx context.Context, v VDC) ([]VNetwork, error) {
	return read[[]VNetwork](ctx, c, v.networks())
}

// NewNetwork is a network to make in a datacenter. Without a CIDR it has no
// addresses of its own, and without a tag the server chooses one.
type NewNetwork struct {
	Name, Description, Type, Bridge string
	Tag                             *int
	CIDR, Gateway                   string
	Servers                         []string
	Firewall                        bool
}

// AddVNetwork makes a network in a datacenter.
func (c *Client) AddVNetwork(ctx context.Context, v VDC, n NewNetwork) error {
	body := map[string]any{"displayName": n.Name, "description": n.Description, "type": n.Type, "firewall": n.Firewall}
	switch {
	case n.Type == "vlan":
		body["bridge"], body["vlanTag"] = n.Bridge, n.Tag
	case n.Tag != nil:
		body["vni"] = *n.Tag
	}
	if n.CIDR != "" || n.Gateway != "" {
		body["subnet"] = map[string]any{"cidr": n.CIDR, "gateway": n.Gateway, "dnsServers": append([]string{}, n.Servers...)}
	}
	return c.tell(ctx, http.MethodPost, v.networks(), body)
}

// ChangeVNetwork changes what can change about a network: its description, its
// firewall and, when it has addresses, its name servers.
func (c *Client) ChangeVNetwork(ctx context.Context, v VDC, n VNetwork) error {
	body := map[string]any{"description": n.Description, "firewall": n.Firewall}
	if n.Subnet != nil {
		body["subnet"] = map[string]any{"dnsServers": append([]string{}, n.Subnet.Servers...)}
	}
	return c.tell(ctx, http.MethodPut, v.networks()+"/"+url.PathEscape(n.ID), body)
}

// DeleteVNetwork deletes a network that no guest uses.
func (c *Client) DeleteVNetwork(ctx context.Context, v VDC, n VNetwork) error {
	return c.tell(ctx, http.MethodDelete, v.networks()+"/"+url.PathEscape(n.ID), nil)
}

// Address is one that a guest got on a network.
type Address struct {
	ID    string    `json:"id"`
	IP    string    `json:"ip"`
	MAC   string    `json:"mac"`
	VMID  *int      `json:"vmid"`
	Host  string    `json:"hostname"`
	Since time.Time `json:"createdAt"`
	Guest *struct {
		Name   string `json:"name"`
		Node   string `json:"node"`
		Status string `json:"status"`
	} `json:"vm"`
}

// Addresses lists the addresses that are given out on a network with a subnet.
func (c *Client) Addresses(ctx context.Context, v VDC, n VNetwork) ([]Address, error) {
	a, err := read[struct {
		Rows []Address `json:"allocations"`
	}](ctx, c, v.networks()+"/"+url.PathEscape(n.ID)+"/ipam")
	return a.Rows, err
}

// Binding lets a datacenter keep its backups in a namespace of a Backup Server.
type Binding struct {
	ID         string `json:"id"`
	ServerName string `json:"pbsConnectionName"`
	Datastore  string `json:"datastore"`
	Namespace  string `json:"namespace"`
	Storages   []struct {
		Name string `json:"pveStorageName"`
	} `json:"pveStorages"` // in Proxmox, none when it could not be made
}

func (v VDC) bindings() string { return v.path() + "/pbs-bindings" }

// Bindings lists the bindings of a datacenter.
func (c *Client) Bindings(ctx context.Context, v VDC) ([]Binding, error) {
	a, err := read[struct {
		Bindings []Binding `json:"pbsBindings"`
	}](ctx, c, v.path())
	return a.Bindings, err
}

// Datastores names the datastores of a Backup Server.
func (c *Client) Datastores(ctx context.Context, server string) ([]string, error) {
	return read[[]string](ctx, c, "/api/v1/admin/pbs-connections/"+url.PathEscape(server)+"/datastores")
}

// Bind gives a datacenter a namespace of its own, with a token and a storage on
// its cluster. Without a namespace the server chooses its name. problem says
// why the storage was not made, which can be tried again.
func (c *Client) Bind(ctx context.Context, v VDC, server, datastore, namespace string) (problem string, err error) {
	body := map[string]any{"pbsConnectionId": server, "datastore": datastore}
	if namespace != "" {
		body["namespace"] = namespace
	}
	a, err := Send[struct {
		Steps struct {
			Storages []struct{ Status, Error string } `json:"pveStorages"`
		} `json:"steps"`
	}](ctx, c, http.MethodPost, v.bindings(), body)
	for _, s := range a.Steps.Storages {
		if s.Status != "ok" {
			problem = s.Error
		}
	}
	return problem, err
}

// BindExisting gives a datacenter a namespace that is there already, and the
// storage on its cluster that uses it, or "". The server makes nothing on the
// Backup Server and checks nothing there.
func (c *Client) BindExisting(ctx context.Context, v VDC, server, datastore, namespace, storage string) error {
	body := map[string]any{"mode": "manual", "pbsConnectionId": server, "datastore": datastore, "namespace": namespace}
	if storage != "" {
		body["pveStorageName"] = storage
	}
	return c.tell(ctx, http.MethodPost, v.bindings(), body)
}

// Rebind makes the storage of a binding again.
func (c *Client) Rebind(ctx context.Context, v VDC, b Binding) error {
	return c.tell(ctx, http.MethodPost, v.bindings()+"/"+url.PathEscape(b.ID)+"/retry-pve-storage", nil)
}

// Unbind takes the storage and the token away. The backups stay on the server.
func (c *Client) Unbind(ctx context.Context, v VDC, b Binding) (warnings []string, err error) {
	a, err := Send[struct{ Warnings []string }](ctx, c, http.MethodDelete, v.bindings()+"/"+url.PathEscape(b.ID), nil)
	return a.Warnings, err
}

// Period is what a datacenter used in an hour, a day or a month.
type Period struct {
	Start    time.Time                             `json:"periodStart"`
	End      time.Time                             `json:"periodEnd"`
	Counters map[string]struct{ Max, Avg float64 } `json:"counters"`
}

// The counters of a period.
const (
	CountCPUs    = "usedVcpus"
	CountMemory  = "usedRamMb"
	CountStorage = "usedStorageMb"
	CountGuests  = "usedVms"
)

func (v VDC) history(from time.Time, every, format string) string {
	return v.path() + "/usage/history?" + url.Values{"from": {from.UTC().Format(time.RFC3339)}, "bucket": {every}, "format": {format}}.Encode()
}

// Usage reads what a datacenter used since a time, for every hour, day or
// month.
func (c *Client) Usage(ctx context.Context, v VDC, from time.Time, every string) ([]Period, error) {
	a, err := read[struct {
		Periods []Period `json:"periods"`
	}](ctx, c, v.history(from, every, "json"))
	return a.Periods, err
}

// UsageFile is the same as a table for a spreadsheet.
func (c *Client) UsageFile(ctx context.Context, v VDC, from time.Time, every string) ([]byte, error) {
	return c.file(ctx, v.history(from, every, "csv"))
}

// file reads an answer that is no JSON, such as a PDF.
func (c *Client) file(ctx context.Context, path string) ([]byte, error) {
	return c.fileIn(ctx, path, deadline)
}

// fileIn is file for one that may take longer.
func (c *Client) fileIn(ctx context.Context, path string, long time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, long)
	defer cancel()
	res, err := c.do(ctx, request{method: http.MethodGet, path: path, accept: "*/*"})
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err == nil && len(raw) > maxAnswer {
		err = errors.New("the file is too large") // half of it would look whole
	}
	return raw, err
}

// GPUs is how many cards of a model a datacenter may use.
type GPUs struct {
	Kind    string `json:"kind"` // whole or vgpu
	Model   string `json:"modelKey"`
	Name    string `json:"modelName"`
	Profile string `json:"profileName"`
	Count   int    `json:"count"`
	Held    int    `json:"held"`
}

// GPUShare is what a datacenter may use of the cards of its cluster, and the
// models there are. Readable is false when the cluster does not answer.
type GPUShare struct {
	Entries  []GPUs `json:"entries"`
	Readable bool   `json:"readable"`
	Offers   []struct {
		GPUs
		Free int `json:"freeNow"`
	} `json:"offers"`
}

func (v VDC) gpus() string { return "/api/v1/vdcs/" + url.PathEscape(v.ID) + "/gpu/quota" }

// GPUShare reads which cards a datacenter may use.
func (c *Client) GPUShare(ctx context.Context, v VDC) (GPUShare, error) {
	return read[GPUShare](ctx, c, v.gpus())
}

// SetGPUShare says which cards a datacenter may use.
func (c *Client) SetGPUShare(ctx context.Context, v VDC, all []GPUs) error {
	return c.tell(ctx, http.MethodPut, v.gpus(), map[string]any{"entries": append([]GPUs{}, all...)})
}

// Blocker is why a guest cannot move now.
type Blocker struct {
	Code    string         `json:"code"`
	Context map[string]any `json:"context"`
	Details []string       `json:"details"`
}

// A word in braces is a value the server sends along.
var blocked = map[string]string{
	"CLOUD_INIT_DRIVE": "Remove its cloud-init drive ({key}) first.", "CDROM_INSERTED": "Eject its disc ({key}) first.",
	"PASSTHROUGH_DEVICE": "It uses a device of its node ({key}), which cannot follow it.", "UNSUPPORTED_DISK": "The disk {key} has a format that cannot be copied.",
	"STORAGE_NOT_MAPPED": "Choose a storage for {storage}.", "STORAGE_NOT_IN_TARGET_VDC": "The storage {storage} does not belong to the other datacenter.",
	"NETWORK_NOT_MAPPED": "Choose a network for {bridge}.", "NETWORK_NOT_IN_TARGET_VDC": "The network {bridge} does not belong to the other datacenter.",
	"VLAN_TAG_ON_VNET": "A network card with a VLAN cannot use the network {bridge}.", "VLAN_TAG_NOT_ALLOWED": "The VLAN {tag} is not allowed on {bridge} there.",
	"LXC_NOT_SUPPORTED": "Only virtual machines can move.", "NOT_IN_VDC": "It is in no virtual datacenter.", "NO_OTHER_VDC": "The tenant has no virtual datacenter on another cluster.",
	"TARGET_VDC_UNKNOWN": "The other datacenter is gone.", "GUEST_LOCKED": "Another task is at work on it ({lock}).", "SNAPSHOTS_PRESENT": "Delete its {count} snapshots first.",
	"HA_MANAGED": "High availability manages it. Take it out first.", "REPLICATION_CONFIGURED": "It is replicated to another node. End that first.", "SITE_RECOVERY_JOB": "Site recovery protects it. End that first.",
	"PUBLIC_ADDRESS":   "It has a public address, which stays with its cluster. Take the address off first.",
	"MOVE_IN_PROGRESS": "It is moving already.", "TOO_MANY_MOVES": "At most {max} guests of a tenant move at once. Wait for one to end.", "SELF_SERVICE_DISABLED": "Only the provider moves guests.",
	"CPU_MODEL_NOT_ALLOWED": "The processor model {model} is not allowed there.", "VMID_TAKEN_ON_TARGET": "Its id {vmid} is taken on the other cluster.",
	"NO_TARGET_NODE": "No node of the other datacenter has room for it.", "QUOTA_EXCEEDED": "It would go over the limits of the other datacenter.",
	"TARGET_QEMU_TOO_OLD": "The other cluster is too old to take it while it runs.", "TARGET_TUNNEL_TOO_OLD": "The other cluster needs Proxmox VE 9.3 to take it.",
}

func (b Blocker) String() string {
	text := blocked[b.Code]
	if text == "" {
		text = "It cannot move (" + b.Code + ")."
	}
	for name, v := range b.Context {
		text = strings.ReplaceAll(text, "{"+name+"}", fmt.Sprint(v))
	}
	return strings.Join(append([]string{text}, b.Details...), " ")
}

// Route is where a guest can move, and how its storages and networks would be
// mapped.
type Route struct {
	From     Named     `json:"sourceVdc"`
	Blockers []Blocker `json:"blockers"`
	Guest    struct {
		Running  bool `json:"running"`
		Storages []struct {
			Name string `json:"storage"`
		} `json:"storages"`
		Networks []struct {
			Bridge string `json:"bridge"`
		} `json:"bridges"`
	} `json:"guest"`
	Targets []struct {
		ID   string `json:"vdcId"`
		Name string `json:"name"`
	} `json:"targets"`
	Target *struct {
		ID       string `json:"vdcId"`
		Name     string `json:"name"`
		Storages []struct {
			Name string `json:"storage"`
		} `json:"storages"`
		Networks []struct {
			Bridge string `json:"bridge"`
			Label  string `json:"label"`
		} `json:"networks"`
		Usual struct {
			Storages map[string]string `json:"storageMap"`
			Bridges  map[string]string `json:"bridgeMap"`
		} `json:"defaults"`
	} `json:"target"`
}

func (r Ref) moves() string { return r.path() + "/move-vdc" }

// RouteOf reads where a guest of a datacenter can move. to is a datacenter, or
// empty for the first one there is.
func (c *Client) RouteOf(ctx context.Context, r Ref, to string) (Route, error) {
	path := r.moves()
	if to != "" {
		path += "?targetVdcId=" + url.QueryEscape(to)
	}
	return read[Route](ctx, c, path)
}

// MoveTo starts the move of a guest to another datacenter of its tenant. online
// keeps it running meanwhile.
func (c *Client) MoveTo(ctx context.Context, r Ref, to string, storages, bridges map[string]string, online bool) error {
	err := c.tell(ctx, http.MethodPost, r.moves(), map[string]any{"targetVdcId": to, "storageMap": storages, "bridgeMap": bridges, "online": online})
	if e, ok := err.(*Error); ok && e.Code == "MOVE_BLOCKED" { //nolint:errorlint // tell returns it as it is
		var why struct{ Blockers []Blocker }
		if json.Unmarshal(e.Body, &why) == nil && len(why.Blockers) > 0 {
			e.Message = why.Blockers[0].String()
		}
	}
	return err
}

// Relocation is a guest on its way from one datacenter to another.
type Relocation struct {
	ID       string     `json:"id"`
	Guest    string     `json:"guestName"`
	VMID     int        `json:"vmid"`
	Status   string     `json:"status"` // queued, stopping, copying, finalizing, completed or failed
	From     Named      `json:"sourceVdc"`
	To       Named      `json:"targetVdc"`
	Error    string     `json:"error"`
	Started  time.Time  `json:"createdAt"`
	Finished *time.Time `json:"finishedAt"`
}

// Relocations lists the newest moves between datacenters.
func (c *Client) Relocations(ctx context.Context) ([]Relocation, error) {
	return read[[]Relocation](ctx, c, "/api/v1/vdc/moves")
}

// MoveRules bound the moves between datacenters.
type MoveRules struct {
	Members   bool `json:"tenantSelfService"` // members move their guests themselves
	AtOnce    int  `json:"maxConcurrentPerTenant"`
	Bandwidth int  `json:"bwlimitMiBps"` // in MiB a second, 0 for the limit of the cluster
}

const moveRules = "/api/v1/settings/vdc-moves"

// MoveRules reads them.
func (c *Client) MoveRules(ctx context.Context) (MoveRules, error) {
	return read[MoveRules](ctx, c, moveRules)
}

// SetMoveRules saves them.
func (c *Client) SetMoveRules(ctx context.Context, r MoveRules) error {
	return c.tell(ctx, http.MethodPut, moveRules, r)
}

// Policy limits the speed of the disks on a storage of a cluster. Nil is no
// limit.
type Policy struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Storage     string `json:"storageId"`
	Reads       *int   `json:"iopsRd"` // a second
	Writes      *int   `json:"iopsWr"`
	ReadMB      *int   `json:"mbpsRd"`
	WriteMB     *int   `json:"mbpsWr"`
	VDCs        int    `json:"vdcCount"`
}

// Policies lists the storage policies of a cluster.
func (c *Client) Policies(ctx context.Context, cluster string) ([]Policy, error) {
	return read[[]Policy](ctx, c, onCluster(cluster, "/storage-policies"))
}

// SavePolicy makes a storage policy, or changes the one with the id. Disks that
// exist keep their speed until ApplyPolicy.
func (c *Client) SavePolicy(ctx context.Context, cluster string, p Policy) error {
	method, path := http.MethodPost, onCluster(cluster, "/storage-policies")
	if p.ID != "" {
		method, path = http.MethodPut, path+"/"+url.PathEscape(p.ID)
	}
	return c.tell(ctx, method, path, map[string]any{"name": p.Name, "description": p.Description, "storageId": p.Storage, "iopsRd": p.Reads, "iopsWr": p.Writes, "mbpsRd": p.ReadMB, "mbpsWr": p.WriteMB})
}

// DeletePolicy deletes a storage policy that no datacenter has.
func (c *Client) DeletePolicy(ctx context.Context, cluster string, p Policy) error {
	return c.tell(ctx, http.MethodDelete, onCluster(cluster, "/storage-policies/"+url.PathEscape(p.ID)), nil)
}

// Outdated counts the disks a policy covers and those with other limits.
func (c *Client) Outdated(ctx context.Context, cluster string, p Policy) (disks, other int, err error) {
	a, err := read[struct {
		VMs []struct {
			Error bool
			Disks []struct{ InSync bool }
		} `json:"vms"`
	}](ctx, c, onCluster(cluster, "/storage-policies/"+url.PathEscape(p.ID)+"/disks"))
	for _, v := range a.VMs {
		for _, d := range v.Disks {
			disks++
			if !d.InSync {
				other++
			}
		}
	}
	return disks, other, err
}

// ApplyPolicy writes the limits on every disk a policy covers. It counts the
// guests that were changed, and those that could not be.
func (c *Client) ApplyPolicy(ctx context.Context, cluster string, p Policy) (changed, failed int, err error) {
	res, err := c.do(ctx, request{method: http.MethodPost, path: onCluster(cluster, "/storage-policies/"+url.PathEscape(p.ID)+"/apply"), accept: "application/x-ndjson"})
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = res.Body.Close() }()
	lines := json.NewDecoder(res.Body)
	for {
		var line struct {
			Type            string
			Updated, Errors int
		}
		if err := lines.Decode(&line); err != nil {
			return changed, failed, err // the end must come first
		}
		if line.Type == "done" {
			return line.Updated, line.Errors, nil
		}
	}
}

// SharedZone is an EVPN zone of the provider over several clusters. Its
// networks reach guests on all of them.
type SharedZone struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Zone        string `json:"zoneName"` // in Proxmox
	VRF         int    `json:"vrfVxlan"`
	MTU         *int   `json:"mtu"`
	First       int    `json:"vniStart"`
	Last        int    `json:"vniEnd"`
	Members     []struct {
		Cluster    string `json:"connectionId"`
		Name       string `json:"connectionName"`
		Controller string `json:"controller"`
		Adopted    bool   `json:"adopted"`
	} `json:"members"`
	VDCs     int         `json:"vdcCount"`
	Networks int         `json:"networkCount"`
	Status   []ZoneState `json:"status"` // only from SharedZone
}

// ZoneState is how one cluster runs a shared zone.
type ZoneState struct {
	Cluster  string `json:"connectionId"`
	Name     string `json:"connectionName"`
	State    string `json:"state"`
	Detail   string `json:"detail"`
	Networks int    `json:"vnetCount"`
}

const sharedZones = "/api/v1/admin/evpn-zones"

func (z SharedZone) path() string { return sharedZones + "/" + url.PathEscape(z.ID) }

// Shared lists the shared zones.
func (c *Client) Shared(ctx context.Context) ([]SharedZone, error) {
	return read[[]SharedZone](ctx, c, sharedZones)
}

// SharedZone reads one with how each cluster runs it.
func (c *Client) SharedZone(ctx context.Context, z SharedZone) (SharedZone, error) {
	return read[SharedZone](ctx, c, z.path())
}

// Joining is a cluster to run a shared zone, with its controller: one it has,
// or a new one with an AS number and peers.
type Joining struct {
	Cluster, Controller string
	New                 bool
	ASN                 int
	Peers               []string
}

func (j Joining) body() map[string]any {
	controller := map[string]any{"mode": "existing", "name": j.Controller}
	if j.New {
		controller = map[string]any{"mode": "create", "name": j.Controller, "asn": j.ASN, "peers": j.Peers}
	}
	return map[string]any{"connectionId": j.Cluster, "controller": controller}
}

// RunningEVPN is what a cluster has for EVPN already.
type RunningEVPN struct {
	Cluster     string `json:"connectionId"`
	Reachable   bool   `json:"reachable"`
	Controllers []struct {
		Name string `json:"controller"`
	} `json:"controllers"`
	Addresses []string `json:"nodeIps"`
	Missing   []string `json:"nodesWithoutFrr"` // nodes that lack a package it needs
}

// FindEVPN reads what a cluster has for EVPN already.
func (c *Client) FindEVPN(ctx context.Context, cluster string) (RunningEVPN, error) {
	all, err := read[[]RunningEVPN](ctx, c, sharedZones+"/discover?connectionIds="+url.QueryEscape(cluster))
	if err != nil || len(all) == 0 {
		return RunningEVPN{}, err
	}
	return all[0], nil
}

// late are the clusters that have a change but do not use it yet.
type late struct {
	Failed []struct {
		Name  string `json:"connectionName"`
		Error string `json:"error"`
	} `json:"applyErrors"`
}

func (l late) names() (out []string) {
	for _, f := range l.Failed {
		out = append(out, f.Name+": "+f.Error)
	}
	return out
}

// AddShared makes a shared zone on a first cluster. waiting names the clusters
// that could not use it yet, and why.
func (c *Client) AddShared(ctx context.Context, z SharedZone, j Joining) (waiting []string, err error) {
	a, err := Send[late](ctx, c, http.MethodPost, sharedZones, map[string]any{"name": z.Name, "description": z.Description, "zoneName": z.Zone, "vrfVxlan": z.VRF, "mtu": z.MTU,
		"vniStart": z.First, "vniEnd": z.Last, "members": []any{j.body()}})
	return a.names(), err
}

// ChangeShared changes the name, the description and the numbers of a shared
// zone. The rest is what Proxmox runs.
func (c *Client) ChangeShared(ctx context.Context, z SharedZone) error {
	return c.tell(ctx, http.MethodPut, z.path(), map[string]any{"name": z.Name, "description": z.Description, "vniStart": z.First, "vniEnd": z.Last})
}

// DeleteShared deletes a shared zone from every cluster.
func (c *Client) DeleteShared(ctx context.Context, z SharedZone) (waiting []string, err error) {
	a, err := Send[late](ctx, c, http.MethodDelete, z.path(), nil)
	return a.names(), err
}

// JoinShared runs a shared zone on one more cluster.
func (c *Client) JoinShared(ctx context.Context, z SharedZone, j Joining) (waiting []string, err error) {
	a, err := Send[late](ctx, c, http.MethodPost, z.path()+"/members", j.body())
	return a.names(), err
}

// LeaveShared takes a shared zone away from a cluster.
func (c *Client) LeaveShared(ctx context.Context, z SharedZone, cluster string) (waiting []string, err error) {
	a, err := Send[late](ctx, c, http.MethodDelete, z.path()+"/members?connectionId="+url.QueryEscape(cluster), nil)
	return a.names(), err
}

// RepairShared makes a shared zone again that is gone from a cluster, or
// applies what waits there.
func (c *Client) RepairShared(ctx context.Context, z SharedZone, cluster string) (ZoneState, error) {
	a, err := Send[data[ZoneState]](ctx, c, http.MethodPut, z.path()+"/members", map[string]any{"connectionId": cluster})
	return a.Data, err
}

// Collision is a network number that two networks have. Once their clusters are
// joined by a shared zone, they become one.
type Collision struct {
	Number  int  `json:"vni"`
	Joined  bool `json:"exposed"`
	Holders []struct {
		Cluster string `json:"connectionName"`
		Zone    string `json:"zone"`
		VNet    string `json:"vnet"`
		Alias   string `json:"alias"`
		ID      string `json:"vdcVnetId"`
		VDC     string `json:"vdcName"`
		Tenant  string `json:"tenantName"`
		Movable bool   `json:"renumberable"`
	} `json:"holders"`
}

// Collisions lists the numbers that are used twice, and the clusters that did
// not answer.
func (c *Client) Collisions(ctx context.Context) (all []Collision, unread []string, err error) {
	a, err := read[struct {
		Collisions  []Collision `json:"collisions"`
		Unreachable []string    `json:"unreachable"`
	}](ctx, c, sharedZones+"/collisions")
	return a.Collisions, a.Unreachable, err
}

// Renumber gives a network a number that is free. Its guests lose the network
// for some seconds.
func (c *Client) Renumber(ctx context.Context, network string) (number int, err error) {
	a, err := Send[data[struct{ VNI int }]](ctx, c, http.MethodPost, sharedZones+"/collisions", map[string]any{"vdcVnetId": network})
	return a.Data.VNI, err
}

// Stretch is a network that spans datacenters of a tenant on several clusters.
type Stretch struct {
	ID          string `json:"id"`
	Tenant      string `json:"tenantId"`
	TenantName  string `json:"tenantName"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Number      int    `json:"vni"`
	MTU         *int   `json:"mtu"`
	Subnet      *struct {
		CIDR    string   `json:"cidr"`
		Gateway string   `json:"gateway"`
		Servers []string `json:"dnsServers"`
	} `json:"subnet"`
	Members []struct {
		VDC  string `json:"vdcId"`
		Name string `json:"vdcName"`
	} `json:"members"`
}

const stretches = "/api/v1/admin/tenant-networks"

func (n Stretch) path() string { return stretches + "/" + url.PathEscape(n.ID) }

// Stretches lists the networks that span datacenters.
func (c *Client) Stretches(ctx context.Context) ([]Stretch, error) {
	return read[[]Stretch](ctx, c, stretches)
}

// AddStretch makes such a network. No datacenter carries it yet.
func (c *Client) AddStretch(ctx context.Context, n Stretch, cidr, gateway string, servers []string) error {
	return c.tell(ctx, http.MethodPost, stretches, map[string]any{"tenantId": n.Tenant, "name": n.Name, "description": n.Description, "mtu": n.MTU,
		"subnet": map[string]any{"cidr": cidr, "gateway": gateway, "dnsServers": append([]string{}, servers...)}})
}

// DeleteStretch deletes one that no datacenter carries.
func (c *Client) DeleteStretch(ctx context.Context, n Stretch) error {
	return c.tell(ctx, http.MethodDelete, n.path(), nil)
}

// CarryStretch brings a network to a datacenter, or takes it away there.
func (c *Client) CarryStretch(ctx context.Context, n Stretch, vdc string, on bool) error {
	if !on {
		return c.tell(ctx, http.MethodDelete, n.path()+"/members?vdcId="+url.QueryEscape(vdc), nil)
	}
	return c.tell(ctx, http.MethodPost, n.path()+"/members", map[string]any{"vdcId": vdc})
}

// SyncStretch tells every datacenter again where the others are.
func (c *Client) SyncStretch(ctx context.Context, n Stretch) error {
	return c.tell(ctx, http.MethodPost, n.path()+"/sync", nil)
}

// Reach is whether one end of a stretched network reaches another.
type Reach struct {
	Cluster string `json:"connectionName"`
	Node    string `json:"node"`
	Peer    string `json:"peer"`
	State   string `json:"state"` // reachable, unreachable or unavailable
	Message string `json:"message"`
}

// TestStretch pings between the ends of a network.
func (c *Client) TestStretch(ctx context.Context, n Stretch) ([]Reach, error) {
	a, err := Send[data[struct{ Results []Reach }]](ctx, c, http.MethodPost, n.path()+"/reachability", nil)
	return a.Data.Results, err
}

// Measuring says how often the server measures what datacenters use.
type Measuring struct {
	On      bool `json:"enabled"`
	Minutes int  `json:"intervalMinutes"`
	Days    int  `json:"retentionDays"` // how long it keeps the numbers
}

// Samples is what the server has measured.
type Samples struct {
	Count  int        `json:"samples"`
	Last   *time.Time `json:"lastSampledAt"`
	Active bool       `json:"samplerActive"`
}

const measuring = "/api/v1/settings/vdc-usage-history"

// Measuring reads how the use of datacenters is measured.
func (c *Client) Measuring(ctx context.Context) (Measuring, Samples, error) {
	a, err := Get[struct {
		Data   Measuring `json:"data"`
		Status Samples   `json:"status"`
	}](ctx, c, measuring)
	return a.Data, a.Status, err
}

// SetMeasuring saves how it is measured.
func (c *Client) SetMeasuring(ctx context.Context, m Measuring) error {
	return c.tell(ctx, http.MethodPut, measuring, m)
}

// Past is a datacenter that is deleted, whose numbers are still kept.
type Past struct {
	ID         string    `json:"vdcId"`
	Name       string    `json:"vdcName"`
	Tenant     string    `json:"tenantId"`
	TenantName string    `json:"tenantName"`
	First      time.Time `json:"firstSampledAt"`
	Last       time.Time `json:"lastSampledAt"`
	Count      int       `json:"samples"`
}

// PastVDCs lists the deleted datacenters whose numbers are kept.
func (c *Client) PastVDCs(ctx context.Context) ([]Past, error) {
	return read[[]Past](ctx, c, "/api/v1/admin/vdc-usage-history/deleted")
}
