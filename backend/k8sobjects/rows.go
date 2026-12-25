package k8sobjects

import (
	"cmp"
	"context"
	"encoding/base64"
	"maps"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// mostRows is how many objects of a kind are shown.
const mostRows = 500

// Row is an object in a list. Summary has what the columns of its kind show.
type Row struct {
	Kind      string            `json:"kind"`
	Namespace string            `json:"namespace,omitempty"`
	Name      string            `json:"name"`
	UID       string            `json:"uid"`
	Created   string            `json:"createdAt"`
	Summary   map[string]string `json:"summary"`
}

// rows is the answer to a list.
type rows struct {
	Items     []Row `json:"items"`
	Truncated bool  `json:"truncated"`
}

func rowOf(kind string, o any, summary map[string]string) Row {
	return Row{kind, k8s.Namespace(o), k8s.Name(o), k8s.Text(o, "metadata", "uid"), k8s.Time(k8s.At(o, "metadata", "creationTimestamp")), summary}
}

func byName(a, b Row) int {
	return cmp.Or(loose.Compare(a.Namespace, b.Namespace), loose.Compare(a.Name, b.Name))
}

type summary = map[string]string

// kind is a kind people can look at.
type kind struct {
	path     string // of its API group, and its plural
	cluster  bool   // not in a namespace
	summary  func(o any) summary
	sections func(o any) []section
	query    url.Values // of its list
}

func (k *kind) at(namespace, name string) string {
	i := strings.LastIndex(k.path, "/")
	group, plural := k.path[:i], k.path[i+1:]
	parts := []string{group, plural}
	if namespace != "" && !k.cluster {
		parts = []string{group, "namespaces", namespace, plural}
	}
	if name != "" {
		parts = append(parts, name)
	}
	return k8s.Path(parts...)
}

var kinds map[string]*kind

func init() { // not a literal, because sections read the summary of a kind
	const core, apps, batch, net, rbac = "/api/v1/", "/apis/apps/v1/", "/apis/batch/v1/", "/apis/networking.k8s.io/v1/", "/apis/rbac.authorization.k8s.io/v1/"
	kinds = map[string]*kind{
		"node":               {path: core + "nodes", cluster: true, summary: nodeRow, sections: nodeDetail},
		"namespace":          {path: core + "namespaces", cluster: true, summary: namespaceRow, sections: namespaceDetail},
		"pod":                {path: core + "pods", summary: podRow, sections: podDetail},
		"deployment":         {path: apps + "deployments", summary: deploymentRow, sections: deploymentDetail},
		"statefulset":        {path: apps + "statefulsets", summary: statefulSetRow, sections: statefulSetDetail},
		"daemonset":          {path: apps + "daemonsets", summary: daemonSetRow, sections: daemonSetDetail},
		"replicaset":         {path: apps + "replicasets", summary: replicaSetRow, sections: replicaSetDetail},
		"job":                {path: batch + "jobs", summary: jobRow, sections: jobDetail},
		"cronjob":            {path: batch + "cronjobs", summary: cronJobRow, sections: cronJobDetail},
		"service":            {path: core + "services", summary: serviceRow, sections: serviceDetail},
		"ingress":            {path: net + "ingresses", summary: ingressRow, sections: ingressDetail},
		"networkpolicy":      {path: net + "networkpolicies", summary: networkPolicyRow, sections: networkPolicyDetail},
		"configmap":          {path: core + "configmaps", summary: configMapRow, sections: configMapDetail},
		"secret":             {path: core + "secrets", summary: secretRow, sections: secretDetail, query: url.Values{"fieldSelector": {"type!=helm.sh/release.v1"}}}, // one for each revision of a release, up to 1 MB
		"pvc":                {path: core + "persistentvolumeclaims", summary: claimRow, sections: claimDetail},
		"pv":                 {path: core + "persistentvolumes", cluster: true, summary: volumeRow, sections: volumeDetail},
		"storageclass":       {path: "/apis/storage.k8s.io/v1/storageclasses", cluster: true, summary: storageClassRow, sections: storageClassDetail},
		"hpa":                {path: "/apis/autoscaling/v2/horizontalpodautoscalers", summary: scalerRow, sections: scalerDetail},
		"pdb":                {path: "/apis/policy/v1/poddisruptionbudgets", summary: budgetRow, sections: budgetDetail},
		"resourcequota":      {path: core + "resourcequotas", summary: quotaRow, sections: quotaDetail},
		"limitrange":         {path: core + "limitranges", summary: limitsRow, sections: limitsDetail},
		"serviceaccount":     {path: core + "serviceaccounts", summary: accountRow, sections: accountDetail},
		"role":               {path: rbac + "roles", summary: roleRow, sections: roleDetail},
		"clusterrole":        {path: rbac + "clusterroles", cluster: true, summary: roleRow, sections: roleDetail},
		"rolebinding":        {path: rbac + "rolebindings", summary: bindingRow},
		"clusterrolebinding": {path: rbac + "clusterrolebindings", cluster: true, summary: bindingRow},
		"event":              {path: core + "events", summary: eventRow},
	}
}

// list reads the objects of a kind, in one namespace or in all.
func list(ctx context.Context, cl *k8s.Client, name, namespace string) (rows, error) {
	k := kinds[name]
	var quotas k8s.List
	var unread error
	var other sync.WaitGroup
	if name == "namespace" {
		other.Go(func() { quotas, unread = cl.List(ctx, kinds["resourcequota"].at("", ""), nil) })
	}
	l, err := cl.List(ctx, k.at(namespace, ""), k.query)
	other.Wait()
	if err != nil {
		return rows{}, err
	}
	if name == "event" { // what happens now comes first
		slices.SortStableFunc(l.Items, func(a, b any) int { return strings.Compare(eventTime(b), eventTime(a)) })
	}
	out := rows{Items: make([]Row, 0, len(l.Items))}
	for _, o := range l.Items {
		out.Items = append(out.Items, rowOf(name, o, k.summary(o)))
	}
	if name == "namespace" && unread == nil {
		addQuotas(out.Items, quotas.Items)
	}
	if name != "event" {
		slices.SortStableFunc(out.Items, byName)
	}
	if len(out.Items) > mostRows {
		out.Items, out.Truncated = out.Items[:mostRows], true
	}
	return out, nil
}

// or0 is a number of an object as text, "0" when it has none.
func or0(o any, path ...string) string { return orElse("0", o, path...) }

func orElse(otherwise string, o any, path ...string) string {
	if k8s.At(o, path...) == nil {
		return otherwise
	}
	return k8s.String(o, path...)
}

func yes(b bool) string { return map[bool]string{true: "yes", false: "no"}[b] }

// texts returns one field of each item of a list, without the empty ones.
func texts(items []any, path ...string) []string {
	var out []string
	for _, item := range items {
		if s := k8s.String(item, path...); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func podRow(p any) summary {
	ready, restarts := 0, int64(0)
	for _, c := range k8s.Items(p, "status", "containerStatuses") {
		if k8s.True(c, "ready") {
			ready++
		}
		restarts += k8s.Int(c, "restartCount")
	}
	containers := k8s.Items(p, "spec", "containers")
	s := summary{
		"phase": k8s.String(p, "status", "phase"), "ready": strconv.Itoa(ready) + "/" + strconv.Itoa(len(containers)), "restarts": strconv.FormatInt(restarts, 10),
		"node": k8s.String(p, "spec", "nodeName"), "podIP": k8s.String(p, "status", "podIP"), "containers": strings.Join(texts(containers, "name"), ","),
	}
	if why := Trouble(p); why != "" {
		s["reason"] = why
	}
	return s
}

// Trouble returns why a pod does not run well, in the words of kubectl, and ""
// for one that does.
func Trouble(p any) string {
	for _, field := range []string{"initContainerStatuses", "containerStatuses"} {
		for _, c := range k8s.Items(p, "status", field) {
			if k8s.True(c, "ready") {
				continue
			}
			if why := k8s.String(c, "state", "waiting", "reason"); why != "" && why != "ContainerCreating" && why != "PodInitializing" {
				if k8s.String(c, "lastState", "terminated", "reason") == "OOMKilled" {
					return "OOMKilled"
				}
				return why
			}
			if why := k8s.String(c, "state", "terminated", "reason"); why != "" && why != "Completed" {
				return why
			}
		}
	}
	if why := k8s.String(p, "status", "reason"); why != "" {
		return why
	}
	for _, c := range k8s.Items(p, "status", "conditions") {
		if k8s.Text(c, "type") == "PodScheduled" {
			if k8s.Text(c, "status") == "False" {
				return k8s.String(c, "reason")
			}
			break
		}
	}
	return ""
}

const rolePrefix = "node-role.kubernetes.io/"

func nodeRow(n any) summary {
	s := summary{"ready": "False", "version": k8s.String(n, "status", "nodeInfo", "kubeletVersion"), "roles": "worker", "unschedulable": strconv.FormatBool(k8s.True(n, "spec", "unschedulable"))}
	var pressure, roles []string
	for _, c := range k8s.Items(n, "status", "conditions") {
		if k8s.Text(c, "status") != "True" {
			continue
		}
		switch what := k8s.Text(c, "type"); what {
		case "Ready":
			s["ready"] = "True"
		case "MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable":
			pressure = append(pressure, what)
		}
	}
	for _, a := range k8s.Items(n, "status", "addresses") {
		switch k8s.Text(a, "type") {
		case "InternalIP":
			s["internalIP"] = k8s.String(a, "address")
		case "Hostname":
			s["hostname"] = k8s.String(a, "address")
		}
	}
	for label := range k8s.Map(n, "metadata", "labels") {
		if role, ok := strings.CutPrefix(label, rolePrefix); ok {
			roles = append(roles, role)
		}
	}
	if len(roles) > 0 {
		slices.SortFunc(roles, loose.Compare)
		s["roles"] = strings.Join(roles, ",")
	}
	if len(pressure) > 0 {
		s["pressure"] = strings.Join(pressure, ",")
	}
	if id := k8s.String(n, "status", "nodeInfo", "systemUUID"); id != "" {
		s["systemUUID"] = strings.ToLower(id) // which guest it is
	}
	if id := k8s.String(n, "spec", "providerID"); id != "" {
		s["providerID"] = id
	}
	number := func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
	if cpu, _ := k8s.Quantity(k8s.String(n, "status", "capacity", "cpu")); math.Floor(cpu*1000) > 0 {
		s["cpuSize"] = number(math.Floor(cpu*1000) / 1000)
	}
	if memory, _ := k8s.Quantity(k8s.String(n, "status", "capacity", "memory")); math.Floor(memory) > 0 {
		s["memSize"] = number(math.Floor(memory))
	}
	return s
}

// quotaColumns are the limits of a namespace that its row shows, each with what
// it can be called in a quota.
var quotaColumns = map[string][]string{
	"quotaCpu":    {"requests.cpu", "cpu", "limits.cpu"},
	"quotaMemory": {"requests.memory", "memory", "limits.memory"},
	"quotaPods":   {"pods"},
}

func namespaceRow(n any) summary {
	return summary{"phase": k8s.String(n, "status", "phase"), "quotaCpu": "", "quotaMemory": "", "quotaPods": ""}
}

// percent writes a part of 1 as Math.round does.
func percent(ratio float64) string {
	return strconv.FormatFloat(math.Floor(ratio*100+0.5), 'f', -1, 64)
}

// addQuotas shows how much of its quotas each namespace uses. Of two limits on
// the same thing, the one closer to its end counts.
func addQuotas(namespaces []Row, quotas []any) {
	most := map[[2]string]float64{}
	text := map[[2]string]string{}
	for _, q := range quotas {
		hard, used := k8s.Map(q, "status", "hard"), k8s.Map(q, "status", "used")
		if hard == nil {
			hard = k8s.Map(q, "spec", "hard")
		}
		for column, names := range quotaColumns {
			for _, name := range names {
				if hard[name] == nil {
					continue
				}
				u, h := or0(used, name), k8s.String(hard, name)
				ratio, _ := k8s.Used(u, h)
				at := [2]string{k8s.Namespace(q), column}
				if _, has := text[at]; !has || ratio > most[at] {
					most[at], text[at] = ratio, u+"/"+h
				}
				break
			}
		}
	}
	for _, n := range namespaces {
		for column := range quotaColumns {
			at := [2]string{n.Name, column}
			if text[at] == "" {
				n.Summary[column] = "none"
				continue
			}
			n.Summary[column], n.Summary[column+"Text"] = percent(most[at]), text[at]
		}
	}
}

func deploymentRow(d any) summary {
	return summary{"ready": or0(d, "status", "readyReplicas") + "/" + or0(d, "spec", "replicas"), "upToDate": or0(d, "status", "updatedReplicas"), "available": or0(d, "status", "availableReplicas")}
}

func statefulSetRow(s any) summary {
	return summary{"ready": or0(s, "status", "readyReplicas") + "/" + or0(s, "spec", "replicas")}
}

func daemonSetRow(d any) summary {
	return summary{"ready": or0(d, "status", "numberReady") + "/" + or0(d, "status", "desiredNumberScheduled")}
}

func replicaSetRow(r any) summary {
	s := summary{"ready": or0(r, "status", "readyReplicas") + "/" + or0(r, "spec", "replicas"), "owner": "", "images": strings.Join(texts(k8s.Items(r, "spec", "template", "spec", "containers"), "image"), ", ")}
	owners := k8s.Items(r, "metadata", "ownerReferences")
	if i := slices.IndexFunc(owners, func(o any) bool { return k8s.True(o, "controller") }); i > 0 {
		owners = owners[i:]
	}
	if len(owners) > 0 {
		s["owner"] = k8s.String(owners[0], "kind") + "/" + k8s.String(owners[0], "name")
	}
	return s
}

func jobRow(j any) summary {
	s := summary{"completions": or0(j, "status", "succeeded") + "/" + or0(j, "spec", "completions"), "status": "Running"}
	if k8s.At(j, "status", "completionTime") != nil {
		s["status"] = "Complete"
	} else if k8s.Int(j, "status", "failed") > 0 {
		s["status"] = "Failed"
	}
	return s
}

func cronJobRow(c any) summary {
	s := summary{"schedule": k8s.String(c, "spec", "schedule"), "suspend": orElse("false", c, "spec", "suspend")}
	if last := k8s.At(c, "status", "lastScheduleTime"); last != nil {
		s["lastSchedule"] = k8s.Time(last)
	}
	return s
}

func serviceRow(s any) summary {
	var ports []string
	for _, p := range k8s.Items(s, "spec", "ports") {
		ports = append(ports, k8s.String(p, "port")+"/"+k8s.String(p, "protocol"))
	}
	return summary{"type": k8s.String(s, "spec", "type"), "clusterIP": k8s.String(s, "spec", "clusterIP"), "ports": strings.Join(ports, ",")}
}

func ingressRow(i any) summary {
	return summary{"hosts": strings.Join(texts(k8s.Items(i, "spec", "rules"), "host"), ",")}
}

func configMapRow(c any) summary {
	return summary{"keys": strconv.Itoa(len(k8s.Map(c, "data")) + len(k8s.Map(c, "binaryData")))}
}

func secretRow(s any) summary {
	return summary{"type": k8s.String(s, "type"), "keys": strconv.Itoa(len(k8s.Map(s, "data")))}
}

// size is how long a value of a Secret is.
func size(v any) int {
	s := strings.TrimRight(k8s.String(v), "=")
	return base64.RawStdEncoding.DecodedLen(len(s))
}

// eventTime is when an event was last seen, in a form that sorts.
func eventTime(e any) string {
	for _, path := range [][]string{{"lastTimestamp"}, {"eventTime"}, {"metadata", "creationTimestamp"}} {
		if v := k8s.At(e, path...); v != nil {
			return k8s.Time(v)
		}
	}
	return ""
}

func eventRow(e any) summary {
	return summary{
		"type": k8s.String(e, "type"), "reason": k8s.String(e, "reason"), "object": k8s.String(e, "involvedObject", "kind") + "/" + k8s.String(e, "involvedObject", "name"),
		"message": k8s.Cut(k8s.String(e, "message"), longest), "count": or0(e, "count"), "lastSeen": eventTime(e),
	}
}

func claimRow(p any) summary {
	return summary{"status": k8s.String(p, "status", "phase"), "storageClass": k8s.String(p, "spec", "storageClassName"), "capacity": k8s.String(p, "status", "capacity", "storage")}
}

func volumeRow(p any) summary {
	s := summary{"status": k8s.String(p, "status", "phase"), "storageClass": k8s.String(p, "spec", "storageClassName"), "capacity": k8s.String(p, "spec", "capacity", "storage")}
	if driver := k8s.String(p, "spec", "csi", "driver"); driver != "" {
		s["driver"] = driver
	}
	return s
}

func isDefaultClass(c any) bool {
	return k8s.Text(c, "metadata", "annotations", "storageclass.kubernetes.io/is-default-class") == "true"
}

func storageClassRow(c any) summary {
	return summary{
		"provisioner": k8s.String(c, "provisioner"), "reclaimPolicy": orElse("Delete", c, "reclaimPolicy"), "volumeBindingMode": orElse("Immediate", c, "volumeBindingMode"),
		"allowVolumeExpansion": yes(k8s.True(c, "allowVolumeExpansion")), "default": yes(isDefaultClass(c)),
	}
}

// metrics writes what a scaler looks at: "cpu 45%/80%", now and wanted.
func metrics(h any) string {
	current := k8s.Items(h, "status", "currentMetrics")
	var out []string
	for i, m := range k8s.Items(h, "spec", "metrics") {
		if k8s.Text(m, "type") != "Resource" || k8s.Map(m, "resource") == nil {
			out = append(out, k8s.String(m, "type"))
			continue
		}
		var now any
		if i < len(current) {
			now = k8s.At(current[i], "resource", "current")
		}
		target := k8s.At(m, "resource", "target")
		have, want := "?", ""
		if k8s.At(target, "averageUtilization") != nil {
			want = k8s.String(target, "averageUtilization") + "%"
			if k8s.At(now, "averageUtilization") != nil {
				have = k8s.String(now, "averageUtilization") + "%"
			}
		} else {
			want = orElse(k8s.String(target, "value"), target, "averageValue")
			have = orElse(orElse("?", now, "value"), now, "averageValue")
		}
		out = append(out, k8s.String(m, "resource", "name")+" "+have+"/"+want)
	}
	return strings.Join(out, ", ")
}

func scaled(h any) string {
	if k8s.Map(h, "spec", "scaleTargetRef") == nil {
		return ""
	}
	return k8s.String(h, "spec", "scaleTargetRef", "kind") + "/" + k8s.String(h, "spec", "scaleTargetRef", "name")
}

func scalerRow(h any) summary {
	return summary{"target": scaled(h), "minReplicas": orElse("1", h, "spec", "minReplicas"), "maxReplicas": k8s.String(h, "spec", "maxReplicas"), "replicas": or0(h, "status", "currentReplicas"), "metrics": metrics(h)}
}

func healthy(p any) string {
	return or0(p, "status", "currentHealthy") + "/" + or0(p, "status", "desiredHealthy")
}

func budgetRow(p any) summary {
	return summary{"minAvailable": k8s.String(p, "spec", "minAvailable"), "maxUnavailable": k8s.String(p, "spec", "maxUnavailable"), "healthy": healthy(p), "disruptionsAllowed": or0(p, "status", "disruptionsAllowed")}
}

// selected writes a label selector: "app=web, tier in (a,b)".
func selected(sel any) string {
	labels := k8s.Map(sel, "matchLabels")
	var out []string
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		out = append(out, key+"="+k8s.String(labels, key))
	}
	for _, e := range k8s.Items(sel, "matchExpressions") {
		s := k8s.String(e, "key") + " " + strings.ToLower(k8s.String(e, "operator"))
		if values := k8s.Strings(e, "values"); len(values) > 0 {
			s += " (" + strings.Join(values, ",") + ")"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func selectedOrAll(sel any) string { return cmp.Or(selected(sel), "*") }

func networkPolicyRow(n any) summary {
	return summary{
		"podSelector": selectedOrAll(k8s.At(n, "spec", "podSelector")), "policyTypes": strings.Join(k8s.Strings(n, "spec", "policyTypes"), ", "),
		"ingressRules": strconv.Itoa(len(k8s.Items(n, "spec", "ingress"))), "egressRules": strconv.Itoa(len(k8s.Items(n, "spec", "egress"))),
	}
}

func quotaRow(q any) summary {
	s := summary{"top": "", "topRatio": ""}
	hard, used, top := k8s.Map(q, "status", "hard"), k8s.Map(q, "status", "used"), -1.0
	for _, name := range slices.SortedFunc(maps.Keys(hard), loose.Compare) {
		if ratio, ok := k8s.Used(or0(used, name), k8s.String(hard, name)); ok && ratio > top {
			top = ratio
			s["top"], s["topRatio"] = name+" "+or0(used, name)+"/"+k8s.String(hard, name), percent(ratio)
		}
	}
	return s
}

func limitsRow(l any) summary {
	limits := k8s.Items(l, "spec", "limits")
	s := summary{"types": strings.Join(texts(limits, "type"), ", "), "defaultCpu": "", "defaultMemory": ""}
	if i := slices.IndexFunc(limits, func(x any) bool { return k8s.Text(x, "type") == "Container" }); i >= 0 {
		s["defaultCpu"], s["defaultMemory"] = k8s.String(limits[i], "default", "cpu"), k8s.String(limits[i], "default", "memory")
	}
	return s
}

func accountRow(a any) summary {
	return summary{"automount": yes(k8s.At(a, "automountServiceAccountToken") != false)}
}

func roleRow(r any) summary {
	rules := k8s.Items(r, "rules")
	s := summary{"rules": strconv.Itoa(len(rules)), "wildcard": "", "aggregated": ""}
	if slices.ContainsFunc(rules, func(r any) bool {
		return slices.Contains(k8s.Strings(r, "verbs"), "*") || slices.Contains(k8s.Strings(r, "resources"), "*")
	}) {
		s["wildcard"] = "yes"
	}
	if k8s.At(r, "aggregationRule") != nil {
		s["aggregated"] = "yes"
	}
	return s
}

func bindingRow(b any) summary {
	s := summary{"role": "", "subjects": ""}
	if k8s.Map(b, "roleRef") != nil {
		s["role"] = k8s.String(b, "roleRef", "kind") + "/" + k8s.String(b, "roleRef", "name")
	}
	subjects := k8s.Items(b, "subjects")
	var shown []string
	for _, raw := range subjects[:min(2, len(subjects))] {
		who := subjectOf(raw, k8s.Namespace(b))
		switch {
		case who == nil:
			shown = append(shown, k8s.String(raw, "name"))
		case who.Kind == "ServiceAccount":
			shown = append(shown, who.Namespace+"/"+who.Name)
		default:
			shown = append(shown, who.Name)
		}
	}
	s["subjects"] = strings.Join(shown, ", ")
	if more := len(subjects) - 2; more > 0 {
		s["subjects"] += " +" + strconv.Itoa(more)
	}
	return s
}

// At returns the path of the list of a kind in the whole cluster.
func At(kind string) string { return kinds[kind].at("", "") }

// Summary returns what the columns of a kind show of an object.
func Summary(kind string, o any) map[string]string { return kinds[kind].summary(o) }
