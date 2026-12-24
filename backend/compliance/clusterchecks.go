package compliance

import (
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// finding is one thing that fails a check of a cluster.
type finding struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Container string `json:"container,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

const mostFindings = 50

// clusterCheck is the result of one check of a cluster. Its name is its id: the
// page translates it.
type clusterCheck struct {
	check
	Total      int       `json:"total"`
	Affected   int       `json:"affected"`
	Findings   []finding `json:"findings"`
	Incomplete bool      `json:"incomplete,omitempty"`
	Reason     string    `json:"reason,omitempty"` // why a check was skipped
}

// verdict is what a rule finds: how many objects it judged, how many of them
// fail, and why.
type verdict struct {
	total, affected int
	findings        []finding
}

func (v *verdict) fails(found ...finding) {
	if len(found) > 0 {
		v.affected++
		v.findings = append(v.findings, found...)
	}
}

type clusterRule struct {
	id, category, severity string
	points                 int
	inPart                 bool // points for the part that complies, or all or nothing
	lists                  []string
	run                    func(*inventory) verdict

	name string // in a report
}

var ofWorkloads = []string{"deployments", "statefulsets", "daemonsets", "cronjobs", "jobs", "pods"}

// Kubernetes and its distributions bring what is in these. It is not judged.
func isSystem(namespace string) bool {
	return namespace == "kube-system" || namespace == "kube-public" || namespace == "kube-node-lease"
}

func (inv *inventory) judged() []workload {
	return where(inv.workloads, func(w workload) bool { return !isSystem(w.namespace) })
}

// eachContainer makes a rule of a question about a container. The answer says
// what is wrong, which may be nothing more than that.
func eachContainer(wrong func(container, spec object) (string, bool)) func(*inventory) verdict {
	return func(inv *inventory) verdict {
		return overContainers(inv.judged(), []string{"initContainers", "containers"}, wrong)
	}
}

func overContainers(workloads []workload, kinds []string, wrong func(container, spec object) (string, bool)) verdict {
	v := verdict{total: len(workloads)}
	for _, w := range workloads {
		var found []finding
		for _, kind := range kinds {
			for _, c := range objects(w.spec[kind]) {
				if detail, bad := wrong(c, w.spec); bad {
					found = append(found, finding{w.kind, w.namespace, w.name, text(c, "name"), detail})
				}
			}
		}
		v.fails(found...)
	}
	return v
}

func eachWorkload(wrong func(*inventory, workload) (string, bool)) func(*inventory) verdict {
	return func(inv *inventory) verdict {
		workloads := inv.judged()
		v := verdict{total: len(workloads)}
		for _, w := range workloads {
			if detail, bad := wrong(inv, w); bad {
				v.fails(finding{Kind: w.kind, Namespace: w.namespace, Name: w.name, Detail: detail})
			}
		}
		return v
	}
}

func eachNamespace(wrong func(*inventory, object) (string, bool)) func(*inventory) verdict {
	return func(inv *inventory) verdict {
		var v verdict
		for _, n := range inv.namespaces {
			if name := metaText(n, "name"); !isSystem(name) {
				v.total++
				if detail, bad := wrong(inv, n); bad {
					v.fails(finding{Kind: "Namespace", Name: name, Detail: detail})
				}
			}
		}
		return v
	}
}

// notSet makes a question of a setting that a container must have.
func notSet(key string, want bool) func(container, spec object) (string, bool) {
	return func(c, _ object) (string, bool) { return "", dig(c, "securityContext", key) != want }
}

// effective is a setting of a container, or that of its pod.
func effective(container, spec object, keys ...string) any {
	o := digObject(container, "securityContext")
	for i, k := range keys {
		v, has := o[k]
		if !has {
			break
		}
		if i == len(keys)-1 {
			return v
		}
		o = nestedObject(v)
	}
	return dig(digObject(spec, "securityContext"), keys...)
}

func few(names []string) (string, bool) {
	return strings.Join(names[:min(5, len(names))], ", "), len(names) > 0
}

// These open the host or the network to a container.
var dangerous = []string{"ALL", "SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH", "BPF", "PERFMON", "SYS_BOOT", "SYS_TIME"}

var clusterRules = []clusterRule{
	{"k8s_privileged_containers", "workloads", "critical", 15, true, ofWorkloads, eachContainer(func(c, _ object) (string, bool) { return "", dig(c, "securityContext", "privileged") == true }), "Privileged containers"},
	{"k8s_host_namespaces", "workloads", "high", 10, true, ofWorkloads, eachWorkload(func(_ *inventory, w workload) (string, bool) {
		return few(where([]string{"hostNetwork", "hostPID", "hostIPC"}, func(k string) bool { return w.spec[k] == true }))
	}), "Host namespaces"},
	{"k8s_host_path_volumes", "workloads", "high", 10, true, ofWorkloads, eachWorkload(func(_ *inventory, w workload) (string, bool) {
		var paths []string
		for _, v := range objects(w.spec["volumes"]) {
			if loose.Truthy(v["hostPath"]) {
				paths = append(paths, loose.Text(dig(v, "hostPath", "path")))
			}
		}
		return few(paths)
	}), "hostPath volumes"},
	{"k8s_dangerous_capabilities", "workloads", "high", 10, true, ofWorkloads, eachContainer(func(c, _ object) (string, bool) {
		var bad []string
		for _, name := range texts(dig(c, "securityContext", "capabilities", "add")) {
			if name = strings.TrimPrefix(strings.ToUpper(name), "CAP_"); slices.Contains(dangerous, name) {
				bad = append(bad, name)
			}
		}
		return strings.Join(bad, ", "), len(bad) > 0
	}), "Dangerous capabilities"},
	{"k8s_privilege_escalation", "workloads", "medium", 5, true, ofWorkloads, eachContainer(notSet("allowPrivilegeEscalation", false)), "Privilege escalation allowed"},
	{"k8s_run_as_root", "workloads", "medium", 5, true, ofWorkloads, eachContainer(func(c, spec object) (string, bool) {
		user, isNumber := effective(c, spec, "runAsUser").(float64)
		switch {
		case isNumber && user == 0:
			return "runAsUser: 0", true
		case isNumber && user > 0, effective(c, spec, "runAsNonRoot") == true:
			return "", false
		}
		return "runAsNonRoot not set", true
	}), "Containers running as root"},
	{"k8s_writable_root_filesystem", "workloads", "low", 3, true, ofWorkloads, eachContainer(notSet("readOnlyRootFilesystem", true)), "Writable root filesystem"},
	{"k8s_resource_limits", "workloads", "medium", 5, true, ofWorkloads, eachContainer(func(c, _ object) (string, bool) {
		limits := digObject(c, "resources", "limits")
		return few(where([]string{"cpu", "memory"}, func(k string) bool { return limits[k] == nil || limits[k] == "" }))
	}), "Missing CPU or memory limits"},
	{"k8s_image_tags", "workloads", "medium", 5, true, ofWorkloads, eachContainer(func(c, _ object) (string, bool) { return movingImage(text(c, "image")) }), "Image without a fixed tag"},
	{"k8s_seccomp_profile", "workloads", "medium", 5, true, ofWorkloads, eachContainer(func(c, spec object) (string, bool) {
		kind := effective(c, spec, "seccompProfile", "type")
		if kind == nil {
			return "not set", true
		}
		return loose.Text(kind), kind != "RuntimeDefault" && kind != "Localhost"
	}), "No seccomp profile"},
	{"k8s_service_account_token", "workloads", "low", 3, true, append(slices.Clone(ofWorkloads), "serviceaccounts"), eachWorkload(tokenMounted), "Service account token mounted"},
	{"k8s_default_namespace", "workloads", "low", 3, true, ofWorkloads, eachWorkload(func(_ *inventory, w workload) (string, bool) { return "", w.namespace == "default" }), "Workloads in the default namespace"},
	{"k8s_health_probes", "workloads", "low", 3, true, ofWorkloads, func(inv *inventory) verdict {
		lasting := where(inv.judged(), func(w workload) bool { return w.kind != "Job" && w.kind != "CronJob" })
		return overContainers(lasting, []string{"containers"}, func(c, _ object) (string, bool) {
			return "", !loose.Truthy(c["livenessProbe"]) && !loose.Truthy(c["readinessProbe"])
		})
	}, "No health probes"},
	{"k8s_secrets_in_env", "workloads", "low", 3, true, ofWorkloads, eachContainer(func(c, _ object) (string, bool) {
		var names []string
		for _, e := range objects(c["env"]) {
			if loose.Truthy(dig(e, "valueFrom", "secretKeyRef")) {
				names = append(names, loose.Text(e["name"]))
			}
		}
		for _, e := range objects(c["envFrom"]) {
			if loose.Truthy(e["secretRef"]) {
				names = append(names, loose.Text(dig(e, "secretRef", "name"))+" (envFrom)")
			}
		}
		return few(names)
	}), "Secrets in environment variables"},
	{"k8s_cluster_admin_bindings", "rbac", "high", 10, false, []string{"clusterrolebindings", "rolebindings"}, administrators, "cluster-admin bindings"},
	{"k8s_rbac_wildcards", "rbac", "high", 10, false, []string{"clusterroles", "roles"}, wildcards, "Wildcards in roles"},
	{"k8s_network_policies", "network", "high", 10, true, []string{"namespaces", "networkpolicies"}, eachNamespace(func(inv *inventory, n object) (string, bool) {
		return "", !slices.Contains(inv.policed, metaText(n, "name"))
	}), "Namespaces without NetworkPolicy"},
	{"k8s_node_restriction", "cluster", "high", 10, false, nil, func(inv *inventory) (v verdict) {
		if inv.restriction == "enabled" || inv.restriction == "disabled" {
			v.total = 1
		}
		if inv.restriction == "disabled" {
			v.fails(finding{Kind: "APIServer", Name: "kube-apiserver", Detail: inv.reason})
		}
		return v
	}, "NodeRestriction admission plugin"},
	{"k8s_pod_security_admission", "cluster", "high", 10, true, []string{"namespaces"}, eachNamespace(func(_ *inventory, n object) (string, bool) {
		level := dig(n, "metadata", "labels", "pod-security.kubernetes.io/enforce")
		if level == nil {
			return "not set", true
		}
		return loose.Text(level), level != "baseline" && level != "restricted"
	}), "Pod Security Admission not enforced"},
}

var clusterCheckNames = func() (names []string) {
	for _, r := range clusterRules {
		names = append(names, r.id)
	}
	return names
}()

// movingImage tells whether an image can change under the same name.
func movingImage(image string) (string, bool) {
	if image == "" {
		return "no image", true
	}
	name := strings.TrimSpace(image)
	if name == "" || strings.ContainsFunc(name, unicode.IsSpace) {
		return image, true
	}
	name, digest, _ := strings.Cut(name, "@")
	tag := ""
	if colon := strings.LastIndexByte(name, ':'); colon > strings.LastIndexByte(name, '/') {
		name, tag = name[:colon], name[colon+1:]
	}
	parts := strings.Split(name, "/")
	if len(parts) > 1 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		parts = parts[1:]
	}
	switch {
	case slices.Contains(parts, ""):
		return image, true
	case digest != "":
		return "", false
	case tag == "":
		return image + " (no tag)", true
	}
	return image, tag == "latest"
}

func tokenMounted(inv *inventory, w workload) (string, bool) {
	account := w.spec["serviceAccountName"]
	if !loose.Truthy(account) {
		account = w.spec["serviceAccount"]
	}
	if loose.Truthy(account) && account != "default" {
		return "", false
	}
	mounts := w.spec["automountServiceAccountToken"]
	if mounts == nil {
		if i := slices.IndexFunc(inv.accounts, func(a object) bool {
			return metaText(a, "namespace") == w.namespace && metaText(a, "name") == "default"
		}); i >= 0 {
			mounts = inv.accounts[i]["automountServiceAccountToken"]
		}
	}
	return "default service account token mounted", mounts == nil || loose.Truthy(mounts)
}

// administrators finds who is bound to cluster-admin, apart from the group that
// Kubernetes itself uses.
func administrators(inv *inventory) verdict {
	v := verdict{total: 1}
	for _, b := range inv.bindings {
		name := metaText(b, "name")
		if loose.Text(dig(b, "roleRef", "name")) != "cluster-admin" || strings.HasPrefix(name, "system:") {
			continue
		}
		// Only a binding inside a namespace has one.
		kind, namespace := "ClusterRoleBinding", metaText(b, "namespace")
		if namespace != "" {
			kind = "RoleBinding"
		}
		var found []finding
		for _, s := range objects(b["subjects"]) {
			who := loose.Text(s["name"])
			if s["kind"] == "Group" && who == "system:masters" {
				continue
			}
			if ns := loose.Text(s["namespace"]); ns != "" {
				who = ns + "/" + who
			}
			found = append(found, finding{Kind: kind, Namespace: namespace, Name: name, Detail: loose.Text(s["kind"]) + " " + who})
		}
		v.fails(found...)
	}
	return v
}

// wildcards finds roles that allow everything, apart from those that Kubernetes
// brings.
func wildcards(inv *inventory) verdict {
	v := verdict{total: 1}
	for _, r := range inv.roles {
		name := metaText(r.object, "name")
		if strings.HasPrefix(name, "system:") || r.kind == "ClusterRole" && slices.Contains([]string{"cluster-admin", "admin", "edit", "view"}, name) {
			continue
		}
		wide := where(objects(r.object["rules"]), func(o object) bool {
			return slices.Contains(texts(o["verbs"]), "*") || slices.Contains(texts(o["resources"]), "*")
		})
		if len(wide) == 0 {
			continue
		}
		var details []string
		for _, o := range wide[:min(3, len(wide))] {
			on := o["resources"]
			if on == nil {
				on = o["nonResourceURLs"]
			}
			details = append(details, strings.Join(texts(o["verbs"]), ",")+" on "+strings.Join(texts(on), ","))
		}
		v.fails(finding{Kind: r.kind, Namespace: metaText(r.object, "namespace"), Name: name, Detail: strings.Join(details, "; ")})
	}
	return v
}

// judge runs every rule over a cluster.
func judge(inv *inventory) []clusterCheck {
	found := make([]clusterCheck, len(clusterRules))
	for i, r := range clusterRules {
		v := r.run(inv)
		c := clusterCheck{check: check{ID: r.id, Name: r.id, Category: r.category, Severity: r.severity, Max: r.points, Status: pass, Earned: r.points},
			Total: v.total, Affected: v.affected, Findings: append([]finding{}, v.findings[:min(mostFindings, len(v.findings))]...)}
		c.Incomplete = slices.ContainsFunc(r.lists, func(l string) bool { return slices.Contains(inv.cut, l) })
		switch {
		case v.total == 0:
			c.Status, c.Earned = skip, 0
			if r.id == "k8s_node_restriction" {
				c.Reason = inv.reason
			}
		case v.affected > 0:
			c.Status, c.Earned = fail, 0
			if r.severity == "low" {
				c.Status = warning
			}
			if r.inPart {
				c.Earned = int(float64(r.points) * (1 - float64(v.affected)/float64(v.total)))
			}
		}
		found[i] = c
	}
	return found
}

// Why a check was skipped, as a report says it.
var skipReasons = map[string]string{
	"no_apiserver_pod":     "The API server does not run in a pod ProxCenter can read (k3s, managed cluster). Enable the active test in Settings > Kubernetes to evaluate it.",
	"impersonation_denied": "The stored credential may not impersonate a node, so the active test could not run.",
	"not_authorized":       "The cluster refused the impersonated node outright (no Node authorization): NodeRestriction could not be observed.",
	"no_node":              "The cluster has no node to impersonate.",
	"error":                "The API server options could not be read and the active test did not answer.",
}

// printed is a check as a report shows it.
func (c clusterCheck) printed() check {
	out := c.check
	out.Name = clusterRules[slices.Index(clusterCheckNames, c.ID)].name
	switch {
	case c.Status == skip:
		out.Details = skipReasons[c.Reason]
	case c.Status == pass || c.Affected == 0:
	default:
		out.Details = fmt.Sprintf("%d of %d resources fail", c.Affected, c.Total)
		if c.Category == "rbac" {
			out.Details = fmt.Sprintf("%d found", c.Affected)
		}
		if c.Incomplete {
			out.Details += " (lists cut at their cap)"
		}
	}
	return out
}
