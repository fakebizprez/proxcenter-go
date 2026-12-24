package k8sobjects

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// member is what the YAML of a member of projects is held to. The cluster checks
// the member's own rights again. These limits stand whatever a cluster allows.
type member struct {
	as                 string // the user in the cluster
	scope              k8s.Scope
	writes             map[string]bool // the namespaces of the scope it may write in
	nodePort, balancer bool
}

// memberKinds are the kinds Kubernetes' own role "edit" writes. Others are run by
// controllers that may do anything, such as a HelmChart.
var memberKinds = map[string]bool{
	"/Pod": true, "/Service": true, "/ConfigMap": true, "/Secret": true, "/PersistentVolumeClaim": true, "/ServiceAccount": true,
	"apps/Deployment": true, "apps/StatefulSet": true, "apps/DaemonSet": true, "apps/ReplicaSet": true, "batch/Job": true, "batch/CronJob": true,
	"autoscaling/HorizontalPodAutoscaler": true, "policy/PodDisruptionBudget": true, "networking.k8s.io/Ingress": true, "networking.k8s.io/NetworkPolicy": true,
}

func (m *member) check(ctx context.Context, find *k8s.Kinds, objects []k8s.Object, given string) error {
	no := func(code, message string) error { return &refusal{http.StatusForbidden, code, message} }
	place := func(o k8s.Object) (name, namespace string) {
		namespace = k8s.Namespace(o)
		if k8s.At(o, "metadata", "namespace") == nil {
			namespace = given
		}
		return k8s.Text(o, "kind") + "/" + k8s.String(o, "metadata", "name"), namespace
	}
	for _, o := range objects {
		name, ns := place(o)
		version := k8s.Text(o, "apiVersion")
		group := ""
		if g, _, ok := strings.Cut(version, "/"); ok {
			group = g
		}
		if !memberKinds[group+"/"+k8s.Text(o, "kind")] {
			return no("out_of_project", name)
		}
		if at, err := find.Find(ctx, version, k8s.Text(o, "kind")); err != nil || !at.Namespaced || !m.scope.Has(ns) {
			return no("out_of_project", name)
		}
	}
	for _, o := range objects {
		name, ns := place(o)
		if !m.writes[ns] {
			return no("read_only_namespace", name)
		}
		if breach := baselineBreach(o); breach != "" {
			return no("pod_security", name+": "+breach)
		}
		if k8s.Text(o, "kind") != "Service" || k8s.Text(o, "apiVersion") != "v1" {
			continue
		}
		kind := k8s.Text(o, "spec", "type")
		switch {
		case kind == "NodePort" && !m.nodePort, kind == "LoadBalancer" && !m.balancer:
			return no("service_type", name+": "+kind)
		case !m.nodePort && !empty(k8s.At(o, "spec", "externalIPs")):
			return no("service_type", name+": externalIPs")
		case !m.nodePort && kind == "LoadBalancer" && opensNodePorts(o):
			return no("service_type", name+": LoadBalancer with node ports (allocateLoadBalancerNodePorts: false closes them)")
		}
	}
	return nil
}

// empty reports whether a list is missing or has nothing. What cannot be read is
// not empty, because the cluster might read it.
func empty(v any) bool {
	l, ok := v.([]any)
	return v == nil || ok && len(l) == 0
}

// opensNodePorts reports whether a load balancer also opens a port on every
// node, which it does unless told not to.
func opensNodePorts(o k8s.Object) bool {
	spec := k8s.Map(o, "spec")
	if spec["allocateLoadBalancerNodePorts"] != false || spec["externalTrafficPolicy"] == "Local" {
		return true
	}
	if health := spec["healthCheckNodePort"]; health != nil && k8s.String(health) != "0" {
		return true
	}
	ports, ok := spec["ports"].([]any)
	for _, p := range ports {
		if k8s.At(p, "nodePort") != nil {
			return true
		}
	}
	return !ok && spec["ports"] != nil
}

// allowedCapabilities are those the level "baseline" lets a container add.
var allowedCapabilities = map[string]bool{
	"AUDIT_WRITE": true, "CHOWN": true, "DAC_OVERRIDE": true, "FOWNER": true, "FSETID": true, "KILL": true, "MKNOD": true,
	"NET_BIND_SERVICE": true, "SETFCAP": true, "SETGID": true, "SETPCAP": true, "SETUID": true, "SYS_CHROOT": true,
}

// baselineBreach says what in an object breaks the level "baseline" of Pod
// Security, or nothing. A pod that shares the host leaves its project. The
// cluster checks the level of the namespace itself. This is the second guard.
func baselineBreach(o k8s.Object) string {
	spec := k8s.Map(o, "spec")
	switch k8s.Text(o, "kind") {
	case "Pod":
	case "CronJob":
		spec = k8s.Map(spec, "jobTemplate", "spec", "template", "spec")
	default:
		spec = k8s.Map(spec, "template", "spec")
	}
	if spec == nil {
		return ""
	}
	for _, host := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if k8s.True(spec, host) {
			return host
		}
	}
	list := func(v any) bool { _, ok := v.([]any); return ok || v == nil }
	lists := []string{"containers", "initContainers", "ephemeralContainers"}
	for _, key := range append(lists, "volumes") {
		if !list(spec[key]) {
			return "unreadable " + key
		}
	}
	if breach := unguarded(spec["securityContext"], ""); breach != "" {
		return breach
	}
	for _, key := range lists {
		for _, c := range k8s.Items(spec, key) {
			name := k8s.String(c, "name")
			if name == "" {
				name = "?"
			}
			on := " on container " + name
			sc := k8s.Map(c, "securityContext")
			added := k8s.At(sc, "capabilities", "add")
			switch {
			case k8s.True(sc, "privileged"):
				return "privileged container " + name
			case k8s.True(sc, "windowsOptions", "hostProcess"):
				return "Windows host process"
			case !list(added):
				return "unreadable capabilities" + on
			case !list(k8s.At(c, "ports")):
				return "unreadable ports" + on
			}
			for _, one := range k8s.Strings(sc, "capabilities", "add") {
				if !allowedCapabilities[strings.TrimPrefix(one, "CAP_")] {
					return "capability " + one + on
				}
			}
			if k8s.Text(sc, "procMount") == "Unmasked" {
				return "unmasked /proc" + on
			}
			if breach := unguarded(sc, on); breach != "" {
				return breach
			}
			for _, p := range k8s.Items(c, "ports") {
				if n, err := strconv.ParseFloat(k8s.String(p, "hostPort"), 64); err == nil && n > 0 {
					return "hostPort" + on
				}
			}
		}
	}
	for _, v := range k8s.Items(spec, "volumes") {
		if k8s.At(v, "hostPath") != nil {
			name := k8s.String(v, "name")
			if name == "" {
				name = "?"
			}
			return "hostPath volume " + name
		}
	}
	return ""
}

// unguarded says which protection the security context of a pod or container drops.
func unguarded(sc any, on string) string {
	switch {
	case k8s.True(sc, "windowsOptions", "hostProcess"):
		return "Windows host process"
	case k8s.Text(sc, "seccompProfile", "type") == "Unconfined":
		return "unconfined seccomp" + on
	case k8s.Text(sc, "appArmorProfile", "type") == "Unconfined":
		return "unconfined AppArmor" + on
	}
	return ""
}
