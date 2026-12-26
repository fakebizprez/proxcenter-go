package k8sinfra

import (
	"context"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

const (
	// Driver keeps volumes on the storage of Proxmox.
	Driver = "csi.proxmox.sinextra.dev"
	// The labels by which it places them: the Proxmox cluster and the node.
	RegionLabel = "topology.kubernetes.io/region"
	ZoneLabel   = "topology.kubernetes.io/zone"
)

// Volume is a volume of a cluster on a storage of Proxmox.
type Volume struct {
	Name      string `json:"pv"`
	Namespace string `json:"namespace"`
	Claim     string `json:"claim"`
	Size      string `json:"size"`
	Region    string `json:"region"`
	Zone      string `json:"zone"` // the Proxmox node
	Storage   string `json:"storage"`
	Volume    string `json:"volume"`
}

// Node is a node of a cluster.
type Node struct {
	Name    string  `json:"name"`
	Address *string `json:"internalIP"`
	Zone    string  `json:"zone,omitempty"`
}

// Presence says whether something runs in a cluster, and whether ProxCenter
// installed it: "absent", "proxcenter" or "foreign".
type Presence string

// Detection is what a cluster already has.
type Detection struct {
	CSI                Presence `json:"csi"`
	MetalLB            Presence `json:"metallb"`
	Kyverno            Presence `json:"kyverno"`
	Databases          Presence `json:"databases,omitempty"` // CloudNativePG, left out while it is absent
	Gatekeeper         bool     `json:"gatekeeper"`
	OtherBalancer      *string  `json:"otherLb"` // cilium or kube-vip
	ServiceLB          bool     `json:"serviceLb"`
	DefaultClass       *string  `json:"defaultClass"`
	DefaultProvisioner *string  `json:"defaultProvisioner"`
	Volumes            []Volume `json:"csiVolumes"`
	Balancers          int      `json:"lbServices"` // Services that ask for a load balancer
	Nodes              []Node   `json:"nodes"`
}

// Detect finds out what a cluster has that storage, load balancers and policies
// need.
func Detect(ctx context.Context, client *k8s.Client, bricks []Brick) (*Detection, error) {
	limit := url.Values{"limit": {"500"}}
	paths := []struct {
		path  string
		query url.Values
	}{
		{"/api/v1/nodes", limit}, {"/api/v1/persistentvolumes", limit}, {"/api/v1/services", limit}, {"/apis/storage.k8s.io/v1/csidrivers", nil}, {"/apis/storage.k8s.io/v1/storageclasses", nil},
		{"/apis/apiextensions.k8s.io/v1/customresourcedefinitions", limit}, {"/apis/apps/v1/namespaces/kube-system/daemonsets", limit},
	}
	lists, failed := make([][]any, len(paths)), make([]error, len(paths))
	k8sfind.Each(len(paths), len(paths), func(i int) {
		var l k8s.List
		l, failed[i] = client.List(ctx, paths[i].path, paths[i].query)
		lists[i] = l.Items
	})
	for _, err := range failed {
		if err != nil {
			return nil, err
		}
	}
	nodes, volumes, services, drivers, classes, definitions, sets := lists[0], lists[1], lists[2], lists[3], lists[4], lists[5], lists[6]
	named := func(all []any, name string) any {
		if i := slices.IndexFunc(all, func(o any) bool { return k8s.Name(o) == name }); i >= 0 {
			return all[i]
		}
		return nil
	}
	presence := func(found any, brick string) Presence {
		switch {
		case found == nil:
			return "absent"
		case slices.ContainsFunc(bricks, func(b Brick) bool { return b.Brick == brick && b.Status != "pending" }):
			return "proxcenter"
		}
		return "foreign"
	}
	d := &Detection{
		CSI: presence(named(drivers, Driver), "csi"), MetalLB: presence(named(definitions, k8sfind.MetalLBPools), "metallb"),
		Kyverno:    presence(named(definitions, "validatingpolicies.policies.kyverno.io"), "kyverno"),
		Gatekeeper: named(definitions, "constrainttemplates.templates.gatekeeper.sh") != nil,
		ServiceLB:  slices.ContainsFunc(nodes, k8sfind.K3sBalancer),
		Volumes:    []Volume{}, Nodes: []Node{},
	}
	cilium, err := k8sfind.Cilium(ctx, client, named(definitions, k8sfind.CiliumPools))
	if err != nil {
		return nil, err
	}
	if named(definitions, "clusters.postgresql.cnpg.io") != nil {
		if d.Databases = presence(true, "databases"); d.Databases == "foreign" {
			there, err := operated(ctx, client)
			if err != nil {
				return nil, err
			}
			if !there { // an uninstall leaves the kinds, because all databases would go with them
				d.Databases = ""
			}
		}
	}
	if cilium {
		d.OtherBalancer = new("cilium")
	} else if slices.ContainsFunc(sets, k8sfind.KubeVIP) {
		d.OtherBalancer = new("kube-vip")
	}
	if i := slices.IndexFunc(classes, func(o any) bool {
		return k8s.Text(o, "metadata", "annotations", "storageclass.kubernetes.io/is-default-class") == "true"
	}); i >= 0 {
		d.DefaultClass = textOrNil(k8s.Name(classes[i]))
		d.DefaultProvisioner = textOrNil(k8s.Text(classes[i], "provisioner"))
	}
	for _, pv := range volumes {
		if v, ok := VolumeOf(pv); ok {
			d.Volumes = append(d.Volumes, v)
		}
	}
	for _, s := range services {
		if k8s.Text(s, "spec", "type") == "LoadBalancer" {
			d.Balancers++
		}
	}
	for _, n := range nodes {
		node := Node{Name: k8s.Name(n), Zone: k8s.Text(n, "metadata", "labels", ZoneLabel)}
		for _, a := range k8s.Items(n, "status", "addresses") {
			if k8s.Text(a, "type") == "InternalIP" {
				node.Address = textOrNil(k8s.Text(a, "address"))
				break
			}
		}
		d.Nodes = append(d.Nodes, node)
	}
	return d, nil
}

// operated reports whether a cluster has the operator CloudNativePG, or databases of
// it.
func operated(ctx context.Context, client *k8s.Client) (bool, error) {
	operators, err := client.List(ctx, "/apis/apps/v1/deployments", url.Values{"labelSelector": {"app.kubernetes.io/name=cloudnative-pg"}, "limit": {"1"}})
	if err != nil || len(operators.Items) > 0 {
		return err == nil, err
	}
	databases, err := client.List(ctx, "/apis/postgresql.cnpg.io/v1/clusters", url.Values{"limit": {"1"}})
	if k8s.IsNotFound(err) {
		return false, nil
	}
	return len(databases.Items) > 0, err
}

func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// These words go into commands that an administrator runs as root on a node and
// into paths of Proxmox, while whoever may write to the cluster chooses them.
var (
	pveUser    = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$`)
	pveTokenID = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+![A-Za-z0-9_-]+$`)
	pveStorage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,99}$`)
	pveNode    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	pveVolume  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$`)
)

// VolumeOf reads the volume behind a PersistentVolume. ok is false when it is not
// one of the driver, or names no node, storage and volume of Proxmox.
func VolumeOf(pv any) (v Volume, ok bool) {
	if k8s.Text(pv, "spec", "csi", "driver") != Driver {
		return v, false
	}
	parts := append(strings.Split(k8s.Text(pv, "spec", "csi", "volumeHandle"), "/"), "", "", "")
	v = Volume{k8s.Name(pv), k8s.Text(pv, "spec", "claimRef", "namespace"), k8s.Text(pv, "spec", "claimRef", "name"), k8s.String(pv, "spec", "capacity", "storage"), parts[0], parts[1], parts[2], parts[3]}
	return v, pveNode.MatchString(v.Zone) && pveStorage.MatchString(v.Storage) && pveVolume.MatchString(v.Volume)
}
