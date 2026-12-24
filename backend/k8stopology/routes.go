// Package k8stopology draws a Kubernetes cluster as a graph: its workloads and
// what they use, and the guests of Proxmox its nodes run on.
//
// Intended differences from Node:
//
//   - The warnings of the last hour are kept by the closed orchestrator, so no
//     card has a number of them. Node leaves them out too without one.
//   - Nodes are compared with the guests of the caller's tenant only. Node
//     compares them with those of everyone on a shared Proxmox cluster, and says
//     when it finds one, so a made-up node tells which guests others have.
package k8stopology

import (
	"net/http"
	"net/url"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8snodes"
)

// Register adds the route.
func Register(k *api.Kit) {
	k.Path("/api/v1/k8s/clusters/{id}/topology", map[string]api.Route{"GET": {Do: show}})
}

// lists says where each kind is. The graph goes without an optional one.
var lists = []struct {
	name, group, plural string
	global, optional    bool
}{
	{name: "pods", group: "/api/v1", plural: "pods"},
	{name: "services", group: "/api/v1", plural: "services"},
	{name: "ingresses", group: "/apis/networking.k8s.io/v1", plural: "ingresses"},
	{name: "deployments", group: "/apis/apps/v1", plural: "deployments"},
	{name: "statefulsets", group: "/apis/apps/v1", plural: "statefulsets"},
	{name: "daemonsets", group: "/apis/apps/v1", plural: "daemonsets"},
	{name: "jobs", group: "/apis/batch/v1", plural: "jobs"},
	{name: "cronjobs", group: "/apis/batch/v1", plural: "cronjobs"},
	{name: "replicasets", group: "/apis/apps/v1", plural: "replicasets"},
	{name: "configmaps", group: "/api/v1", plural: "configmaps"},
	{name: "nodes", group: "/api/v1", plural: "nodes", global: true},
	{name: "pvcs", group: "/api/v1", plural: "persistentvolumeclaims", optional: true},
	{name: "pvs", group: "/api/v1", plural: "persistentvolumes", global: true, optional: true},
	{name: "hpas", group: "/apis/autoscaling/v2", plural: "horizontalpodautoscalers", optional: true},
}

type counted struct {
	Listed     int  `json:"listed"`
	Capped     bool `json:"capped"`
	Unreadable bool `json:"unreadable,omitempty"`
}

func show(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	namespace := c.R.URL.Query().Get("namespace")
	if namespace == "all" {
		namespace = ""
	}
	if !k8s.ValidRef(namespace, "") {
		return api.Refuse(http.StatusNotFound, "not_found")
	}
	unreachable := api.Refuse(http.StatusBadGateway, "cluster unreachable")
	client, err := cl.Client()
	if err != nil {
		return unreachable
	}
	all, failed := kinds{}, make([]error, len(lists))
	for _, l := range lists {
		all[l.name] = &listing{}
	}
	k8sfind.Each(len(lists), len(lists), func(i int) {
		l := lists[i]
		path := k8s.Path(l.group, l.plural)
		if namespace != "" && !l.global {
			path = k8s.Path(l.group, "namespaces", namespace, l.plural)
		}
		list, err := client.List(c.Context(), path, url.Values{"limit": {"500"}})
		if err != nil && !l.optional {
			failed[i] = err
		}
		*all[l.name] = listing{list.Items, list.More, err != nil}
	})
	truncated, perKind := false, map[string]counted{}
	for i, l := range lists {
		if failed[i] != nil {
			return unreachable
		}
		one := all[l.name]
		truncated = truncated || one.more
		perKind[l.name] = counted{len(one.items), one.more, one.unreadable}
	}
	view, err := k8snodes.ViewOf(c)
	if err != nil {
		return err
	}
	g := graphOf(all, namespace)
	if len(view.Connections) == 0 {
		// Where a volume is on Proxmox is not for who does not see Proxmox.
		for _, r := range g.resources {
			if r.Storage != nil {
				r.Storage.Proxmox = nil
			}
		}
	}
	infra, correlation, err := machinesOf(c, view, cl, all["nodes"].items)
	if err != nil {
		return err
	}
	mode, shown := "all", any(nil)
	if namespace != "" {
		mode, shown = "single", namespace
	}
	return c.JSON(http.StatusOK, map[string]any{
		"namespaceMode": mode, "namespace": shown, "groups": g.groups(), "resources": g.resources, "edges": g.edges, "infra": infra,
		"meta": map[string]any{"truncated": truncated, "perKind": perKind, "correlation": correlation},
	})
}
