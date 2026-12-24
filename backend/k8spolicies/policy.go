package k8spolicies

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	managedLabel = "app.kubernetes.io/managed-by"
	managed      = "proxcenter"
	ruleLabel    = "proxcenter.io/policy-rule"
	projectLabel = "proxcenter.io/project"
	prefix       = "pxc-"
)

// system are the namespaces no rule touches: those of Kubernetes, of Kyverno, and
// of what ProxCenter installs.
var system = []string{"kube-system", "kyverno", "kube-public", "kube-node-lease", "proxcenter-users", "velero", "csi-proxmox", "metallb-system"}

// exempt reports whether ProxCenter's own writes are not held to a rule.
func exempt(rule string) bool { return rule == exposureRule || rule == protectRule }

type (
	object = k8s.Object
	items  = []any
)

func resources(group string, names ...string) object {
	return object{"apiGroups": []string{group}, "apiVersions": []string{"v1"}, "operations": []string{"CREATE", "UPDATE"}, "resources": names}
}

// pods matches everything that has or makes pods.
func pods() items {
	debug := resources("", "pods/ephemeralcontainers") // where kubectl debug adds a container
	debug["operations"] = []string{"UPDATE"}
	return items{resources("", "pods", "replicationcontrollers"), resources("apps", "deployments", "daemonsets", "statefulsets", "replicasets"), resources("batch", "jobs", "cronjobs"), debug}
}

const (
	podSpec    = "object.spec.?jobTemplate.?spec.?template.?spec.orValue(object.spec.?template.?spec.orValue(object.spec))"
	podMeta    = "object.spec.?jobTemplate.?spec.?template.?metadata.orValue(object.spec.?template.?metadata.orValue(object.metadata))"
	containers = "variables.podSpec.?containers.orValue([]) + variables.podSpec.?initContainers.orValue([]) + variables.podSpec.?ephemeralContainers.orValue([])"
)

func variable(name, expression string) object {
	return object{"name": name, "expression": expression}
}

func podVariables(more ...any) items {
	return append(items{variable("podSpec", podSpec), variable("ctrs", containers)}, more...)
}

// check is one condition, with the text for who breaks it.
func check(expression, message string) object {
	return object{"expression": expression, "message": message}
}

// said is check with a text that is itself an expression.
func said(expression, message string) items {
	return items{object{"expression": expression, "messageExpression": message}}
}

// quoted writes a text for an expression. The user of ProxCenter's credential
// comes from the cluster, so it can be anything.
func quoted(s string) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	return strings.TrimSpace(b.String())
}

func quotedList(l []string) string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = quoted(s)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// Policy returns the policy of a rule. who is the user of ProxCenter's
// credential in the cluster.
func Policy(id string, s Settings, who string, e Exposure) k8s.Object {
	r := s.Rules[id]
	action, failure := Audit, "Ignore"
	if r.Mode == Enforce {
		action = "Deny"
	}
	if s.FailClosed {
		failure = "Fail"
	}
	const name = "kubernetes.io/metadata.name"
	excluded := slices.Concat(system, r.Excluded)
	slices.SortFunc(excluded, loose.Compare)
	where := items{object{"key": name, "operator": "NotIn", "values": slices.Compact(excluded)}}
	match := pods()
	var conditions, variables, checks items
	switch id {
	case "allowed-registries":
		allowed := r.list("registries")
		// An image without a registry comes from Docker Hub.
		const full = "variables.images.map(i, i.split('/').size() > 1 && (i.split('/')[0].contains('.') || i.split('/')[0].contains(':') || i.split('/')[0] == 'localhost') ? i : (i.split('/').size() > 1 ? 'docker.io/' + i : 'docker.io/library/' + i))"
		variables = podVariables(variable("images", "variables.ctrs.map(c, c.image)"), variable("refs", full),
			variable("refused", "variables.refs.filter(i, !"+quotedList(allowed)+".exists(r, i.startsWith(r + '/')))"))
		checks = said("size(variables.refused) == 0", "'image ' + variables.refused[0] + ' does not come from an allowed registry ("+strings.Join(allowed, ", ")+")'")
	case "disallow-latest":
		variables = podVariables(variable("unpinned", "variables.ctrs.map(c, c.image).filter(i, !i.contains('@') && (!i.split('/')[i.split('/').size() - 1].contains(':') || i.endsWith(':latest')))"))
		checks = said("size(variables.unpinned) == 0", "'image ' + variables.unpinned[0] + ' has no tag or uses latest: pin a version or a digest'")
	case "require-resources":
		has, what := "c.?resources.?requests.?cpu.hasValue() && c.?resources.?requests.?memory.hasValue() && c.?resources.?limits.?memory.hasValue()", "CPU and memory requests and a memory limit"
		if r.Params["cpuLimit"] == true {
			has, what = has+" && c.?resources.?limits.?cpu.hasValue()", "CPU and memory requests and limits"
		}
		variables = items{variable("podSpec", podSpec), variable("missing", "(variables.podSpec.?containers.orValue([]) + variables.podSpec.?initContainers.orValue([])).filter(c, !("+has+"))")}
		checks = said("size(variables.missing) == 0", "'container ' + variables.missing[0].name + ' must set "+what+"'")
	case exposureRule:
		match = items{resources("", "services")}
		variables = items{variable("type", "object.spec.?type.orValue('ClusterIP')")}
		checks = exposed(e)
		where = append(where, object{"key": projectLabel, "operator": "Exists"})
	case "disallow-default-namespace":
		checks = items{check("false", "workloads are not allowed in the default namespace: use a namespace of their own")}
		where = items{object{"key": name, "operator": "In", "values": []string{"default"}}}
	case "required-labels":
		labels := r.list("labels")
		variables = items{variable("podLabels", podMeta+".?labels.orValue({})"),
			variable("missing", quotedList(labels)+".filter(l, !(l in variables.podLabels) || variables.podLabels[l] == '')")}
		checks = said("size(variables.missing) == 0", "'pods must carry the label ' + variables.missing[0] + ' (required: "+strings.Join(labels, ", ")+")'")
	case "pod-security":
		variables = podVariables()
		checks = standards(r.Params["level"] == "restricted")
	case protectRule:
		policies, limits := resources("networking.k8s.io", "networkpolicies"), resources("", "resourcequotas", "limitranges")
		policies["operations"], limits["operations"] = []string{"UPDATE", "DELETE"}, []string{"UPDATE", "DELETE"}
		match = items{limits, policies}
		// A namespace that is deleted takes its objects with it.
		checks = said("namespaceObject.?metadata.?deletionTimestamp.hasValue() || !(oldObject.metadata.name in "+quotedList([]string{"proxcenter-quota", "proxcenter-defaults", "proxcenter-project-isolation"})+
			" || oldObject.metadata.?labels[?"+quoted(managedLabel)+"].orValue('') == "+quoted(managed)+")",
			"oldObject.kind + ' ' + oldObject.metadata.name + ' is set by ProxCenter: change it from ProxCenter'")
	}
	if exempt(id) {
		conditions = items{variable("not-proxcenter", "request.?userInfo.?username.orValue('') != "+quoted(who))}
	}
	if id == protectRule {
		conditions = append(conditions, variable("not-namespace-removal", "!(request.?userInfo.?username.orValue('') in "+quotedList([]string{
			"system:serviceaccount:kube-system:namespace-controller", "system:serviceaccount:kube-system:generic-garbage-collector", "system:kube-controller-manager"})+")"))
	}
	spec := object{
		"validationActions": []string{action}, "failurePolicy": failure,
		"evaluation": object{"background": object{"enabled": id != protectRule}}, // which is about who writes, and a scan cannot tell
		// Kyverno makes no variants of its own, so that its webhook alone decides.
		"autogen":              object{"podControllers": object{"controllers": []string{}}, "validatingAdmissionPolicy": object{"enabled": false}},
		"webhookConfiguration": object{"timeoutSeconds": 10},
		"matchConstraints":     object{"namespaceSelector": object{"matchExpressions": where}, "resourceRules": match},
		"validations":          checks,
	}
	if conditions != nil {
		spec["matchConditions"] = conditions
	}
	if variables != nil {
		spec["variables"] = variables
	}
	return object{"apiVersion": "policies.kyverno.io/v1", "kind": "ValidatingPolicy",
		"metadata": object{"name": prefix + id, "labels": object{managedLabel: managed, ruleLabel: id}}, "spec": spec}
}

// exposed holds Services to what the members of projects may ask for.
func exposed(e Exposure) items {
	var out items
	if !e.NodePort {
		out = append(out, check("variables.type != 'NodePort'", "NodePort Services are not allowed to project members on this cluster"),
			check("size(object.spec.?externalIPs.orValue([])) == 0", "externalIPs are not allowed to project members on this cluster (they go with the NodePort permission)"))
	}
	if !e.LoadBalancer {
		out = append(out, check("variables.type != 'LoadBalancer'", "LoadBalancer Services are not allowed to project members on this cluster"))
	}
	if e.LoadBalancer && !e.NodePort {
		out = append(out, check("variables.type != 'LoadBalancer' || (object.spec.?allocateLoadBalancerNodePorts.orValue(true) == false && object.spec.?ports.orValue([]).all(p, p.?nodePort.orValue(0) == 0) && object.spec.?externalTrafficPolicy.orValue('Cluster') != 'Local' && object.spec.?healthCheckNodePort.orValue(0) == 0)",
			"A LoadBalancer Service of a project member must open no node port (allocateLoadBalancerNodePorts: false, no nodePort, no externalTrafficPolicy: Local and its health check port)"))
	}
	if out == nil {
		out = items{check("true", "every exposure is allowed")}
	}
	return out
}

// standards are the Pod Security Standards, one check for each control.
func standards(restricted bool) items {
	const sc = "variables.podSpec.?securityContext"
	capabilities := quotedList([]string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"})
	sysctls := quotedList([]string{"kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start", "net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range",
		"net.ipv4.ip_local_reserved_ports", "net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl", "net.ipv4.tcp_keepalive_probes"})
	types := quotedList([]string{"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"})
	out := items{
		check("!("+sc+".?windowsOptions.?hostProcess.orValue(false)) && variables.ctrs.all(c, !c.?securityContext.?windowsOptions.?hostProcess.orValue(false))", "baseline: Windows HostProcess pods are not allowed"),
		check("!variables.podSpec.?hostNetwork.orValue(false) && !variables.podSpec.?hostPID.orValue(false) && !variables.podSpec.?hostIPC.orValue(false)", "baseline: host namespaces (hostNetwork, hostPID, hostIPC) are not allowed"),
		check("variables.ctrs.all(c, !c.?securityContext.?privileged.orValue(false))", "baseline: privileged containers are not allowed"),
		check("variables.ctrs.all(c, c.?securityContext.?capabilities.?add.orValue([]).all(x, x in "+capabilities+"))", "baseline: adding capabilities beyond the default set is not allowed"),
		check("variables.podSpec.?volumes.orValue([]).all(v, !has(v.hostPath))", "baseline: hostPath volumes are not allowed"),
		check("variables.ctrs.all(c, c.?ports.orValue([]).all(p, p.?hostPort.orValue(0) == 0))", "baseline: host ports are not allowed"),
		check(sc+".?appArmorProfile.?type.orValue('RuntimeDefault') in ['RuntimeDefault', 'Localhost'] && variables.ctrs.all(c, c.?securityContext.?appArmorProfile.?type.orValue('RuntimeDefault') in ['RuntimeDefault', 'Localhost'])", "baseline: the AppArmor profile must be RuntimeDefault or Localhost"),
		check("(["+sc+".?seLinuxOptions.orValue({})] + variables.ctrs.map(c, c.?securityContext.?seLinuxOptions.orValue({}))).all(o, o.?type.orValue('') in "+types+" && o.?user.orValue('') == '' && o.?role.orValue('') == '')", "baseline: custom SELinux options are not allowed"),
		check("variables.ctrs.all(c, c.?securityContext.?procMount.orValue('Default') == 'Default')", "baseline: an unmasked /proc mount is not allowed"),
		check(sc+".?seccompProfile.?type.orValue('') != 'Unconfined' && variables.ctrs.all(c, c.?securityContext.?seccompProfile.?type.orValue('') != 'Unconfined')", "baseline: the Unconfined seccomp profile is not allowed"),
		check(sc+".?sysctls.orValue([]).all(x, x.name in "+sysctls+")", "baseline: unsafe sysctls are not allowed"),
	}
	if !restricted {
		return out
	}
	volumes := quotedList([]string{"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret", "image", "name"})
	return append(out,
		check("variables.podSpec.?volumes.orValue([]).all(v, v.all(k, k in "+volumes+"))", "restricted: only configMap, csi, downwardAPI, emptyDir, ephemeral, persistentVolumeClaim, projected, secret and image volumes are allowed"),
		check("variables.ctrs.all(c, c.?securityContext.?allowPrivilegeEscalation.orValue(true) == false)", "restricted: every container must set allowPrivilegeEscalation: false"),
		check("variables.podSpec.?hostUsers.orValue(true) == false || ("+sc+".?runAsNonRoot.orValue(true) == true && variables.ctrs.all(c, c.?securityContext.?runAsNonRoot.orValue("+sc+".?runAsNonRoot.orValue(false)) == true))", "restricted: containers must run as non-root (runAsNonRoot: true)"),
		check(sc+".?runAsUser.orValue(1) != 0 && variables.ctrs.all(c, c.?securityContext.?runAsUser.orValue(1) != 0)", "restricted: runAsUser 0 (root) is not allowed"),
		check("variables.ctrs.all(c, c.?securityContext.?seccompProfile.?type.orValue("+sc+".?seccompProfile.?type.orValue('')) in ['RuntimeDefault', 'Localhost'])", "restricted: the seccomp profile must be RuntimeDefault or Localhost"),
		check("variables.ctrs.all(c, 'ALL' in c.?securityContext.?capabilities.?drop.orValue([]) && c.?securityContext.?capabilities.?add.orValue([]).all(x, x == 'NET_BIND_SERVICE'))", "restricted: containers must drop ALL capabilities and may add NET_BIND_SERVICE only"),
	)
}
