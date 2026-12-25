package client

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// NodeOffer is what a Proxmox node has for the machines of a cluster.
type NodeOffer struct {
	Node     string   `json:"node"`
	Online   bool     `json:"online"`
	Disks    []string `json:"disks"`
	Images   []string `json:"images"`
	Snippets []string `json:"snippets"`
	Bridges  []string `json:"bridges"`
}

// KubePlaces reads what the nodes of a connection offer. ssh is whether the server
// may sign in on them.
func (c *Client) KubePlaces(ctx context.Context, connection string) (nodes []NodeOffer, ssh bool, err error) {
	a, err := kubeGet[struct {
		Data struct {
			Nodes []NodeOffer
			SSH   bool
		}
	}](ctx, c, asking(kubernetes+"/places", "connection", connection))
	return a.Data.Nodes, a.Data.SSH, err
}

// KubeVersions lists the versions of k3s, the newest first, and names the stable one.
func (c *Client) KubeVersions(ctx context.Context) (all []string, stable string, err error) {
	a, err := kubeGet[struct {
		Data struct {
			Stable string   `json:"stable"`
			All    []string `json:"versions"`
		}
	}](ctx, c, kubernetes+"/versions")
	return a.Data.All, a.Data.Stable, err
}

// MachineSize is how large a machine is: memory in MB and disk in GB.
type MachineSize struct {
	Cores  int `json:"cores"`
	Memory int `json:"memory"`
	Disk   int `json:"disk"`
}

// MachinePlace is where a machine runs and its address.
type MachinePlace struct {
	Role    string `json:"role,omitempty"` // server or worker
	Node    string `json:"node"`
	Address string `json:"address"`
}

// KubeLayout is a cluster to build.
type KubeLayout struct {
	Name       string         `json:"name"`
	Connection string         `json:"connectionId"`
	Version    string         `json:"version"`
	Storage    string         `json:"storage"`
	Images     string         `json:"imageStorage"`
	Snippets   string         `json:"snippetStorage,omitempty"`
	TrustFirst bool           `json:"acceptFirstKey,omitempty"`
	Bridge     string         `json:"bridge"`
	VLAN       int            `json:"vlan,omitempty"`
	CIDR       string         `json:"cidr"`
	Gateway    string         `json:"gateway"`
	DNS        []string       `json:"dns,omitempty"`
	VIP        string         `json:"vip,omitempty"`
	Servers    MachineSize    `json:"servers"`
	Workers    MachineSize    `json:"workers"`
	Machines   []MachinePlace `json:"machines"`
	Keys       string         `json:"sshKeys,omitempty"`
	AddOns     []WantedAddOn  `json:"addOns,omitempty"`
}

// WantedAddOn is one to install when the cluster runs.
type WantedAddOn struct {
	Brick   string         `json:"brick"`
	Options map[string]any `json:"options"`
}

// BuildKube starts to build a cluster.
func (c *Client) BuildKube(ctx context.Context, l KubeLayout) (run string, err error) {
	return begin(ctx, c, http.MethodPost, kubernetes+"/clusters/provision", l)
}

// KubeMachine is a machine of a cluster that ProxCenter built.
type KubeMachine struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Node    string `json:"node"`
	VMID    int    `json:"vmid"`
	Address string `json:"address"`
	State   string `json:"state"` // planned, made, started or joined
}

// KubeMachines are the machines of a cluster.
type KubeMachines struct {
	Built      bool          `json:"built"` // by ProxCenter
	Connection string        `json:"connectionId"`
	All        []KubeMachine `json:"machines"`
	Size       MachineSize   `json:"size"` // of a worker
	CIDR       string        `json:"cidr"`
	Range      string        `json:"balancerRange"`
	Run        string        `json:"runId"` // that works on them now
	AtOnce     int           `json:"mostAtOnce"`
	CanChange  bool          `json:"canChange"`
}

// KubeMachines lists the machines of a cluster.
func (c *Client) KubeMachines(ctx context.Context, cluster string) (KubeMachines, error) {
	a, err := kubeGet[struct{ Data KubeMachines }](ctx, c, under(cluster, "/workers"))
	return a.Data, err
}

// AddWorkers starts to add machines to a cluster.
func (c *Client) AddWorkers(ctx context.Context, cluster string, size MachineSize, places []MachinePlace) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/workers"), map[string]any{"size": size, "machines": places})
}

// RemoveWorker starts to take a worker out of its cluster and to destroy its machine.
func (c *Client) RemoveWorker(ctx context.Context, cluster, name string) (run string, err error) {
	return begin(ctx, c, http.MethodDelete, asking(under(cluster, "/workers"), "name", name, "confirm", name), nil)
}

// KubeUpgrade is what the nodes of a cluster run, and what they could run.
type KubeUpgrade struct {
	Built   bool   `json:"built"`
	Current string `json:"current"` // the oldest of its nodes
	Stable  string `json:"stable"`
	Nodes   []struct {
		Name    string `json:"name"`
		Role    string `json:"role"`
		Version string `json:"version"`
		Ready   bool   `json:"ready"`
		Kept    bool   `json:"cordoned"`
	} `json:"nodes"`
	Versions   []string `json:"versions"`
	Problem    string   `json:"versionsError"`
	Run        string   `json:"runId"`
	CanUpgrade bool     `json:"canUpgrade"`
}

// KubeUpgrade reads to which versions a cluster can go.
func (c *Client) KubeUpgrade(ctx context.Context, cluster string) (KubeUpgrade, error) {
	a, err := kubeGet[struct{ Data KubeUpgrade }](ctx, c, under(cluster, "/upgrade"))
	if a.Data.Problem != "" {
		a.Data.Problem = said(a.Data.Problem)
	}
	return a.Data, err
}

// UpgradeKube starts to bring the nodes of a cluster to a version, one by one.
func (c *Client) UpgradeKube(ctx context.Context, cluster, version string) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/upgrade"), map[string]any{"version": version})
}

// AddOn is an add-on that ProxCenter installs in a cluster.
type AddOn struct {
	Brick   string          `json:"brick"`  // csi, metallb or kyverno
	Status  string          `json:"status"` // installing, installed, failed or uninstalling
	Version string          `json:"version"`
	Options json.RawMessage `json:"options"`
	Problem string          `json:"error"`
}

// AddOns is what a cluster has of them.
type AddOns struct {
	Bricks   []AddOn           `json:"bricks"`
	Versions map[string]string `json:"versions"`
	Found    *struct {
		CSI     string `json:"csi"` // absent, proxcenter or foreign
		MetalLB string `json:"metallb"`
		Kyverno string `json:"kyverno"`
		Volumes []struct {
			Name string `json:"pv"`
		} `json:"csiVolumes"`
	} `json:"detection"`
	Subnet      string `json:"subnetHint"`
	Eligibility struct {
		Unlinked   []string `json:"unlinked"`
		Connection string   `json:"connectionId"`
	} `json:"eligibility"`
}

// AddOns reads which add-ons a cluster has.
func (c *Client) AddOns(ctx context.Context, cluster string) (AddOns, error) {
	return kubeGet[AddOns](ctx, c, under(cluster, "/infra"))
}

// BehindNode is a machine behind a node that someone must confirm.
type BehindNode struct {
	Node string `json:"node"`
	Host string `json:"pveNode"`
	VMID int    `json:"vmid"`
}

// ToConfirm returns the machines that a refusal asks to confirm.
func ToConfirm(err error) (guests []BehindNode) {
	var e *Error
	if !errors.As(err, &e) {
		return nil
	}
	var body struct {
		Error  string
		Guests []BehindNode
	}
	_ = json.Unmarshal(e.Body, &body)
	if body.Error == "guests_unconfirmed" {
		return body.Guests
	}
	return nil
}

// InstallAddOn starts to install an add-on, or to change its options. guests are the
// numbers of the machines that someone confirmed.
func (c *Client) InstallAddOn(ctx context.Context, cluster, brick string, options any, guests []int) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/infra"), map[string]any{"brick": brick, "options": options, "guests": guests})
}

// RemoveAddOn starts to remove an add-on.
func (c *Client) RemoveAddOn(ctx context.Context, cluster, brick string) (run string, err error) {
	return begin(ctx, c, http.MethodDelete, asking(under(cluster, "/infra"), "brick", brick), nil)
}

// InstallVelero starts to install Velero, or gives it another storage.
func (c *Client) InstallVelero(ctx context.Context, cluster, target string) (run string, err error) {
	return begin(ctx, c, http.MethodPut, under(cluster, "/velero"), map[string]any{"targetId": target})
}

// RemoveVelero starts to remove Velero. The backups stay in the storage.
func (c *Client) RemoveVelero(ctx context.Context, cluster string) (run string, err error) {
	return begin(ctx, c, http.MethodDelete, under(cluster, "/velero"), nil)
}

// SaveEtcd starts to change when copies of the database are made. target is "" for
// copies on the servers only.
func (c *Client) SaveEtcd(ctx context.Context, cluster, cron string, kept, keptS3 int, target string) (run string, err error) {
	body := map[string]any{"scheduleCron": cron, "retention": kept, "s3Retention": keptS3}
	if target != "" {
		body["targetId"] = target
	}
	return begin(ctx, c, http.MethodPut, under(cluster, "/etcd"), body)
}

// CopyEtcd starts a copy of the database now.
func (c *Client) CopyEtcd(ctx context.Context, cluster string) (run string, err error) {
	return begin(ctx, c, http.MethodPost, under(cluster, "/etcd/snapshot"), nil)
}

// DeleteEtcdCopy starts to delete a copy.
func (c *Client) DeleteEtcdCopy(ctx context.Context, cluster string, s EtcdSnapshot) (run string, err error) {
	return begin(ctx, c, http.MethodDelete, asking(under(cluster, "/etcd/snapshot"), "snapshot", s.ID, "confirm", s.Name), nil)
}

// RestoreEtcd puts the database back on a copy. With rebuild it destroys the machines
// first and makes them again. name is that of the cluster.
func (c *Client) RestoreEtcd(ctx context.Context, cluster, snapshot, name, password, code string, rebuild bool) (run string, err error) {
	path := "/etcd/restore"
	if rebuild {
		path = "/etcd/rebuild"
	}
	return begin(ctx, c, http.MethodPost, under(cluster, path), map[string]any{"snapshot": snapshot, "confirm": name, "password": password, "totpCode": code})
}

// FleetProblem is something that is broken in a cluster.
type FleetProblem struct {
	Cluster     string `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	Severity    string `json:"severity"` // critical or warning
	Reason      string `json:"reason"`
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	Detail      string `json:"detail"`
	Pods        int    `json:"pods"`
	Pod         string `json:"samplePod"`
}

// FleetCluster sums up a cluster.
type FleetCluster struct {
	ID       string         `json:"clusterId"`
	Name     string         `json:"clusterName"`
	Critical int            `json:"critical"`
	Warning  int            `json:"warning"`
	Counts   map[string]int `json:"counts"`
	Problem  string         `json:"error"`
	Missing  []string       `json:"missing"`
}

// Fleet is all clusters at once.
type Fleet struct {
	Clusters []FleetCluster `json:"clusters"`
	Problems []FleetProblem `json:"problems"`
	More     bool           `json:"more"`
}

// Fleet reads what is broken in all clusters.
func (c *Client) Fleet(ctx context.Context) (Fleet, error) {
	a, err := kubeGet[struct{ Data Fleet }](ctx, c, kubernetes+"/fleet")
	for i := range a.Data.Clusters {
		if p := &a.Data.Clusters[i].Problem; *p != "" {
			*p = said(*p)
		}
	}
	return a.Data, err
}

// FleetObject is an object that a search found.
type FleetObject struct {
	Cluster     string `json:"clusterId"`
	ClusterName string `json:"clusterName"`
	Kind        string `json:"kind"`
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	Status      string `json:"status"`
}

// FleetSearch finds objects by a part of their name in all clusters. unread are the
// clusters that could not be searched whole.
func (c *Client) FleetSearch(ctx context.Context, text string) (found []FleetObject, more bool, unread []string, err error) {
	a, err := kubeGet[struct {
		Data struct {
			Objects    []FleetObject
			More       bool
			Incomplete []string
		}
	}](ctx, c, kubernetes+"/fleet/search?"+url.Values{"q": {text}, "limit": {"200"}}.Encode())
	return a.Data.Objects, a.Data.More, a.Data.Incomplete, err
}

// buildWords are the codes of what builds and changes clusters.
var buildWords = map[string]string{
	"run_busy":      "Something else works on this already. Wait until it is done.",
	"run_not_found": "This work is not there any more.",
	"run_changed":   "The server does not know this kind of work any more.",

	"cluster_name_taken":         "A cluster with this name is there already.",
	"first_key_unconfirmed":      "Without a storage for snippets, allow the first key of each machine to be taken as it is.",
	"node_offline":               "A node is not online.",
	"storage_unusable":           "A storage does not take what is needed there.",
	"vmid_taken":                 "The number of a machine is in use.",
	"unknown_version":            "This version of k3s was not found.",
	"releases_unreachable":       "The server does not reach the releases of k3s. It may need a proxy.",
	"connection_manage_required": "The storage driver needs the right to manage the Proxmox connection.",
	"connection_not_found":       "This Proxmox connection is not there.",
	"tenant_vdc_unsupported":     "Tenants with a virtual datacenter cannot do this yet.",
	"vdc_tenant":                 "Tenants with a virtual datacenter cannot do this yet.",
	"not_built_here":             "ProxCenter did not build this cluster, so it cannot change its machines.",
	"address_of_balancer":        "MetalLB gives this address to Services.",
	"worker_not_found":           "This worker is not there any more.",
	"confirm_mismatch":           "The name is not the right one.",
	"node_not_ready":             "Every node must be ready first.",

	"snapshot_not_found":           "This copy is not there any more.",
	"snapshot_not_on_first_server": "This copy is on another server than the first. Copy it there, or take one from the bucket.",
	"snapshot_not_in_s3":           "Only a copy in a bucket outlives the machines.",
	"target_not_found":             "This backup target is not there any more.",

	"present_foreign":      "It is in the cluster already, and ProxCenter did not install it. It stays as it is.",
	"gatekeeper":           "Gatekeeper checks the rules in this cluster. Two of them would get in each other's way.",
	"guests_unconfirmed":   "Confirm which machines the nodes run on.",
	"nodes_unlinked":       "It is not known on which guests the nodes run. Look at the nodes of the cluster.",
	"several_connections":  "The nodes run on more than one Proxmox connection. The driver works with one.",
	"no_nodes":             "The cluster has no node.",
	"no_storages":          "Choose a storage.",
	"invalid_storage":      "Not every node has these storages.",
	"storage_in_use":       "Volumes are still on a storage that you left out.",
	"servicelb":            "k3s runs a balancer of its own in this cluster. Turn that off first.",
	"other_lb":             "Something else gives addresses to Services in this cluster already.",
	"outside_vdc":          "These addresses are not in a network of the virtual datacenter.",
	"invalid_range":        "The addresses are not possible. Write them as 10.0.0.50-10.0.0.60, inside the network.",
	"range_conflict":       "Something has one of these addresses already.",
	"volumes_exist":        "The cluster still has volumes of this driver. Delete them first.",
	"namespace_in_project": "Its namespace belongs to a project.",
	"velero_busy":          "Velero is backing up or restoring. Wait until it is done.",

	"managed_by_infra":    "ProxCenter manages what is in this namespace as an add-on.",
	"release_exists":      "A release with this name is there already.",
	"digest_mismatch":     "The package of the chart is another one than you looked at. Look at it again.",
	"chart_not_found":     "The chart is not there any more.",
	"invalid_chart":       "This chart cannot be read.",
	"catalog_unavailable": "The server does not reach the catalogue of charts. It may need a proxy.",
	"invalid_values":      "The values are not valid YAML, or not a list of names with values.",
	"mask_misplaced":      "A hidden secret is at a place where the release has none. Write the real value there.",
	"invalid_query":       "Type at least two letters.",
}

// layoutWords say what is wrong with a field of a cluster to build.
var layoutWords = map[string]string{
	"name":           "The name takes small letters, digits and hyphens, and begins with a letter.",
	"storage":        "Choose a storage for the disks.",
	"imageStorage":   "Choose a storage for the image.",
	"snippetStorage": "Choose a storage for snippets.",
	"bridge":         "Choose a network.",
	"vlan":           "A VLAN has a number from 1 to 4094.",
	"version":        "Choose a version of k3s.",
	"cidr":           "Write the network as 10.0.0.0/24.",
	"gateway":        "The gateway must be an address of the network that no machine has.",
	"dns":            "Give up to three addresses of name servers.",
	"vip":            "Several servers need a shared address that nothing else has.",
	"servers":        "A machine needs 1 processor, 2048 MB and 10 GB at least.",
	"workers":        "A machine needs 1 processor, 2048 MB and 10 GB at least.",
	"size":           "A machine needs 1 processor, 2048 MB and 10 GB at least.",
	"machines":       "There must be 1, 3 or 5 servers, and each machine needs a node and an address of the network that nothing else has.",
	"podCidr":        "The networks of pods, Services and machines must not overlap.",
	"serviceCidr":    "The networks of pods, Services and machines must not overlap.",
	"sshKeys":        "Give one public SSH key on each line, without options.",
}

// inDetail says what a refusal is about, such as the node or the address.
func inDetail(code string, raw []byte) string {
	var b struct {
		Field, Node, Address, Storage, Reason, Current, LB string
		VMID                                               int
		Storages, Nodes                                    []string
	}
	_ = json.Unmarshal(raw, &b)
	switch code {
	case "invalid_layout":
		words := cmp.Or(layoutWords[b.Field], "The server does not take these values.")
		if b.Address != "" && b.Field == "machines" {
			words = "Take another address than " + b.Address + ". It must be in the network, and nothing else may have it."
		}
		return words
	case "version_refused":
		switch b.Reason {
		case "not_newer":
			return "The cluster has " + b.Current + " already."
		case "skips_minor":
			return "Go one minor version at a time. The cluster has " + b.Current + "."
		}
		return "The cluster cannot go to this version."
	}
	words := buildWords[code]
	if b.Reason == "outside_subnet" {
		words = "The addresses are not in this network."
	}
	if words == "" {
		return ""
	}
	for _, about := range []string{b.Node, b.Address, b.Storage, strings.Join(b.Storages, ", "), strings.Join(b.Nodes, ", "), b.LB} {
		if about != "" {
			words = strings.TrimSuffix(words, ".") + ": " + about + "."
			break
		}
	}
	if b.VMID != 0 {
		words = strings.TrimSuffix(words, ".") + ": " + strconv.Itoa(b.VMID) + "."
	}
	return words
}
