package databases

import (
	"math"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
)

var errNoRoom = &told{"There is no room for this size at the moment", nil}

// place is a node of the cluster with what is free on it: thousandths of a processor,
// and bytes.
type place struct {
	zone        string
	cpu, memory int64
	unknown     bool // nobody says how much it has
}

// room looks for nodes that can take the instances, before anything is made. It also
// settles whether they stand on different Proxmox nodes: once there is a database, a
// change of that would restart it.
func (j *job) room() error {
	ctx := j.Context()
	if j.d.UID != "" {
		o, err := j.object()
		if err != nil {
			return err
		}
		if !j.d.grows(o) {
			return j.found()
		}
	}
	nodes, err := j.client.All(ctx, "/api/v1/nodes", nil)
	if err != nil {
		return err
	}
	pods, err := j.client.All(ctx, "/api/v1/pods", nil)
	if err != nil {
		return err
	}
	if j.d.UID == "" {
		var r report
		r.hosts(nodes.Items)
		if _, err := j.DB.Exec(ctx, `UPDATE databases SET spread = $2 WHERE id = $1`, j.d.ID, r.Spread); err != nil {
			return err
		}
		j.d.Spread = r.Spread
	}
	if !fit(places(nodes.Items, pods.Items, j.d), j.d) {
		j.Warn("%d nodes of %d each need %d processors and %d MiB free, and %d thousandths of a processor and %d MiB for the backups beside each.", j.d.Instances, len(nodes.Items), j.d.Size.VCPUs, j.d.Size.MemoryMB, sidecarCPU, sidecarMemory)
		return errNoRoom
	}
	return j.found()
}

// found notes that there is room for the size and the number of instances.
func (j *job) found() error {
	_, err := j.DB.Exec(j.Through(), `UPDATE databases SET has_room = true, fits_size = size, fits_vcpus = vcpus, fits_memory_mb = memory_mb, fits_instances = instances WHERE id = $1 AND (vcpus, memory_mb, instances) = ($2, $3, $4)`, j.d.ID, j.d.Size.VCPUs, j.d.Size.MemoryMB, j.d.Instances)
	return err
}

// grows reports whether the row asks for more than the Cluster has already.
func (d *database) grows(o k8s.Object) bool {
	cpu, _ := k8s.Quantity(k8s.String(o, "spec", "resources", "requests", "cpu"))
	memory, _ := k8s.Quantity(k8s.String(o, "spec", "resources", "requests", "memory"))
	return int64(d.Instances) > k8s.Int(o, "spec", "instances") || float64(d.Size.VCPUs) > cpu || float64(d.Size.MemoryMB)*(1<<20) > memory
}

// places are the nodes that take pods, with what is free on them. The instances of d
// count as free: a change replaces them.
func places(nodes, pods []any, d *database) map[string]*place {
	cpu := func(o any, path ...string) int64 {
		n, _ := k8s.Quantity(k8s.String(k8s.At(o, path...), "cpu"))
		return int64(math.Round(n * 1000))
	}
	memory := func(o any, path ...string) int64 {
		n, _ := k8s.Quantity(k8s.String(k8s.At(o, path...), "memory"))
		return int64(n)
	}
	out := map[string]*place{}
	for _, n := range nodes {
		if takesPods(n) {
			out[k8s.Name(n)] = &place{k8s.Text(n, "metadata", "labels", k8sinfra.ZoneLabel), cpu(n, "status", "allocatable"), memory(n, "status", "allocatable"), k8s.At(n, "status", "allocatable") == nil}
		}
	}
	for _, p := range pods {
		on := out[k8s.Text(p, "spec", "nodeName")]
		if phase := k8s.Text(p, "status", "phase"); on == nil || phase == "Succeeded" || phase == "Failed" || k8s.Text(p, "metadata", "labels", label) == d.ID {
			continue
		}
		for _, c := range append(k8s.Items(p, "spec", "containers"), sidecars(p)...) {
			on.cpu -= cpu(c, "resources", "requests")
			on.memory -= memory(c, "resources", "requests")
		}
	}
	return out
}

// sidecars are the containers that start first and go on beside the others.
func sidecars(pod any) []any {
	return slices.DeleteFunc(slices.Clone(k8s.Items(pod, "spec", "initContainers")), func(c any) bool { return k8s.Text(c, "restartPolicy") != "Always" })
}

// fit reports whether each instance finds a node of its own. When they stand on
// different Proxmox nodes, one of those takes at most its even share.
func fit(nodes map[string]*place, d *database) bool {
	zones := map[string]int{}
	for _, n := range nodes {
		zones[n.zone] += 0 // also one without room counts for the share
		if n.unknown || n.cpu >= int64(d.Size.VCPUs*1000+sidecarCPU) && n.memory >= int64(d.Size.MemoryMB+sidecarMemory)<<20 {
			zones[n.zone]++
		}
	}
	found := 0
	for _, n := range zones {
		if share := (d.Instances + len(zones) - 1) / len(zones); d.Spread {
			n = min(n, share)
		}
		found += n
	}
	return found >= d.Instances
}
