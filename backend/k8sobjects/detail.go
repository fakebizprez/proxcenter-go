package k8sobjects

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	mostInTable = 100
	mostPods    = 50   // of a workload
	longest     = 2000 // characters of a message
)

// detail is one object as its page shows it.
type detail struct {
	Ref         ref               `json:"ref"`
	Created     string            `json:"createdAt"`
	Labels      k8s.Object        `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	Summary     map[string]string `json:"summary"`
	YAML        string            `json:"yaml"`
	Owners      []owner           `json:"owners,omitempty"`
	Containers  *[]container      `json:"containers,omitempty"`
	Sections    []section         `json:"sections,omitempty"`
	RoleRef     *roleRef          `json:"roleRef,omitempty"`
	Subjects    *[]subject        `json:"subjects,omitempty"`
	Pods        *[]pod            `json:"pods,omitempty"`
	MorePods    bool              `json:"podsTruncated,omitempty"`
}

type ref struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
}

type owner struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	UID  string `json:"uid,omitempty"`
}

type roleRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// section is a part of the page: lines, a table or bars.
type section struct {
	Title string `json:"title"`
	Lines []line `json:"rows,omitempty"`
	Table *table `json:"table,omitempty"`
	Bars  []bar  `json:"bars,omitempty"`
}

type line struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

type table struct {
	Columns   []string   `json:"columns"`
	Rows      [][]string `json:"rows"`
	Truncated bool       `json:"truncated"`
}

type bar struct {
	Resource string   `json:"resource"`
	Quota    string   `json:"quota,omitempty"`
	Label    string   `json:"label"`
	Used     string   `json:"used"`
	Hard     string   `json:"hard"`
	Ratio    *float64 `json:"ratio"`
}

// info makes a section of labels and values, in turns.
func info(pairs ...string) section {
	s := section{Title: "info"}
	for i := 0; i < len(pairs); i += 2 {
		s.Lines = append(s.Lines, line{pairs[i], pairs[i+1]})
	}
	return s
}

// tabled adds a table, unless it is empty.
func tabled(to []section, title string, rows [][]string, columns ...string) []section {
	if len(rows) == 0 {
		return to
	}
	t := &table{Columns: columns, Rows: rows}
	if len(rows) > mostInTable {
		t.Rows, t.Truncated = rows[:mostInTable], true
	}
	return append(to, section{Title: title, Table: t})
}

// columns makes a table of the same fields of each item.
func columns(items []any, fields ...string) [][]string {
	var out [][]string
	for _, item := range items {
		row := make([]string, len(fields))
		for i, f := range fields {
			row[i] = k8s.String(item, f)
		}
		out = append(out, row)
	}
	return out
}

func conditions(to []section, o any) []section {
	return tabled(to, "conditions", columns(k8s.Items(o, "status", "conditions"), "type", "status", "reason"), "type", "status", "reason")
}

func selector(to []section, sel any) []section {
	var rows [][]string
	labels := k8s.Map(sel, "matchLabels")
	for _, key := range slices.SortedFunc(maps.Keys(labels), loose.Compare) {
		rows = append(rows, []string{key, "=", k8s.String(labels, key)})
	}
	for _, e := range k8s.Items(sel, "matchExpressions") {
		rows = append(rows, []string{k8s.String(e, "key"), k8s.String(e, "operator"), strings.Join(k8s.Strings(e, "values"), ",")})
	}
	return tabled(to, "selector", rows, "key", "operator", "values")
}

// exact writes a time with its milliseconds.
func exact(v any) string {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func nodeDetail(n any) []section {
	at := func(field string) string { return k8s.String(n, "status", "nodeInfo", field) }
	scheduling := "Schedulable"
	if k8s.True(n, "spec", "unschedulable") {
		scheduling = "SchedulingDisabled"
	}
	about := []string{"Kubelet Version", at("kubeletVersion"), "OS Image", at("osImage"), "Kernel Version", at("kernelVersion"),
		"Container Runtime", at("containerRuntimeVersion"), "Architecture", at("architecture"), "Scheduling", scheduling}
	for _, a := range k8s.Items(n, "status", "addresses") {
		if label := map[string]string{"InternalIP": "Internal IP", "Hostname": "Hostname"}[k8s.Text(a, "type")]; label != "" {
			about = append(about, label, k8s.String(a, "address"))
		}
	}
	if id := at("systemUUID"); id != "" {
		about = append(about, "System UUID", strings.ToLower(id))
	}
	if id := k8s.String(n, "spec", "providerID"); id != "" {
		about = append(about, "Provider ID", id)
	}
	var sizes [][]string
	for _, what := range []string{"cpu", "memory", "pods", "ephemeral-storage"} {
		if has, gives := k8s.String(n, "status", "capacity", what), k8s.String(n, "status", "allocatable", what); has != "" || gives != "" {
			sizes = append(sizes, []string{what, has, gives})
		}
	}
	out := tabled([]section{info(about...)}, "capacity", sizes, "resource", "capacity", "allocatable")
	return tabled(conditions(out, n), "taints", columns(k8s.Items(n, "spec", "taints"), "key", "value", "effect"), "key", "value", "effect")
}

func namespaceDetail(n any) []section {
	return []section{info("Phase", k8s.String(n, "status", "phase"))}
}

// volumeTypes are the sources of a volume that are named. What they hold is not
// shown.
var volumeTypes = []string{"secret", "Secret", "configMap", "ConfigMap", "persistentVolumeClaim", "PersistentVolumeClaim", "emptyDir", "EmptyDir", "projected", "Projected", "hostPath", "HostPath", "downwardAPI", "DownwardAPI"}

func podDetail(p any) []section {
	out := []section{info("QoS Class", k8s.String(p, "status", "qosClass"), "Node", k8s.String(p, "spec", "nodeName"), "Pod IP", k8s.String(p, "status", "podIP"),
		"Host IP", k8s.String(p, "status", "hostIP"), "Service Account", k8s.String(p, "spec", "serviceAccountName"), "Priority Class", k8s.String(p, "spec", "priorityClassName"))}
	var volumes [][]string
	for _, v := range k8s.Items(p, "spec", "volumes") {
		volumes = append(volumes, []string{k8s.String(v, "name"), firstOf(v, volumeTypes...)})
	}
	return conditions(tabled(out, "volumes", volumes, "name", "type"), p)
}

// firstOf returns the name of the first field an object has. names are fields
// and names, in turns.
func firstOf(o any, names ...string) string {
	for i := 0; i < len(names); i += 2 {
		if k8s.At(o, names[i]) != nil {
			return names[i+1]
		}
	}
	return "Other"
}

func deploymentDetail(d any) []section {
	status := func(field string) string { return k8s.String(d, "status", field) }
	return conditions(selector([]section{info("Desired", k8s.String(d, "spec", "replicas"), "Updated", status("updatedReplicas"), "Available", status("availableReplicas"), "Ready", status("readyReplicas"),
		"Strategy", k8s.String(d, "spec", "strategy", "type"), "Max Surge", k8s.String(d, "spec", "strategy", "rollingUpdate", "maxSurge"), "Max Unavailable", k8s.String(d, "spec", "strategy", "rollingUpdate", "maxUnavailable"),
		"Min Ready Seconds", or0(d, "spec", "minReadySeconds"), "Revision History Limit", k8s.String(d, "spec", "revisionHistoryLimit"))}, k8s.At(d, "spec", "selector")), d)
}

func statefulSetDetail(s any) []section {
	status := func(field string) string { return k8s.String(s, "status", field) }
	return conditions(selector([]section{info("Ready", status("readyReplicas"), "Current", status("currentReplicas"), "Updated", status("updatedReplicas"),
		"Service Name", k8s.String(s, "spec", "serviceName"), "Pod Management Policy", k8s.String(s, "spec", "podManagementPolicy"), "Update Strategy", k8s.String(s, "spec", "updateStrategy", "type"),
		"Partition", k8s.String(s, "spec", "updateStrategy", "rollingUpdate", "partition"), "Revision History Limit", k8s.String(s, "spec", "revisionHistoryLimit"))}, k8s.At(s, "spec", "selector")), s)
}

func daemonSetDetail(d any) []section {
	status := func(field string) string { return k8s.String(d, "status", field) }
	return selector([]section{info("Desired", status("desiredNumberScheduled"), "Current", status("currentNumberScheduled"), "Ready", status("numberReady"), "Updated", status("updatedNumberScheduled"),
		"Available", status("numberAvailable"), "Misscheduled", status("numberMisscheduled"), "Update Strategy", k8s.String(d, "spec", "updateStrategy", "type"))}, k8s.At(d, "spec", "selector"))
}

func replicaSetDetail(r any) []section {
	s := replicaSetRow(r)
	return []section{info("Ready", s["ready"], "Selector", selected(k8s.At(r, "spec", "selector")), "Images", s["images"])}
}

func jobDetail(j any) []section {
	return conditions([]section{info("Completions", k8s.String(j, "spec", "completions"), "Parallelism", k8s.String(j, "spec", "parallelism"),
		"Active", or0(j, "status", "active"), "Succeeded", or0(j, "status", "succeeded"), "Failed", or0(j, "status", "failed"),
		"Start Time", exact(k8s.At(j, "status", "startTime")), "Completion Time", exact(k8s.At(j, "status", "completionTime")), "Backoff Limit", k8s.String(j, "spec", "backoffLimit"))}, j)
}

func cronJobDetail(c any) []section {
	return []section{info("Schedule", k8s.String(c, "spec", "schedule"), "Suspend", k8s.String(c, "spec", "suspend"), "Concurrency Policy", k8s.String(c, "spec", "concurrencyPolicy"),
		"Last Schedule Time", exact(k8s.At(c, "status", "lastScheduleTime")), "Last Successful Time", exact(k8s.At(c, "status", "lastSuccessfulTime")), "Active", strconv.Itoa(len(k8s.Items(c, "status", "active"))),
		"Successful History Limit", k8s.String(c, "spec", "successfulJobsHistoryLimit"), "Failed History Limit", k8s.String(c, "spec", "failedJobsHistoryLimit"))}
}

// balancer is the first address of a load balancer.
func balancer(o any) string {
	for _, i := range k8s.Items(o, "status", "loadBalancer", "ingress") {
		if ip := k8s.String(i, "ip"); ip != "" {
			return ip
		}
		return k8s.String(i, "hostname")
	}
	return ""
}

func serviceDetail(s any) []section {
	out := []section{info("Type", k8s.String(s, "spec", "type"), "Cluster IP", k8s.String(s, "spec", "clusterIP"), "Session Affinity", k8s.String(s, "spec", "sessionAffinity"),
		"External Traffic Policy", k8s.String(s, "spec", "externalTrafficPolicy"), "External IPs", strings.Join(k8s.Strings(s, "spec", "externalIPs"), ","), "Load Balancer", balancer(s))}
	ports := columns(k8s.Items(s, "spec", "ports"), "name", "port", "targetPort", "protocol", "nodePort")
	for _, p := range ports {
		if p[4] == "" {
			p[4] = "0"
		}
	}
	out = tabled(out, "ports", ports, "name", "port", "targetPort", "protocol", "nodePort")
	return selector(out, k8s.Object{"matchLabels": k8s.At(s, "spec", "selector")})
}

func backend(b any) string {
	name, port := k8s.String(b, "service", "name"), k8s.String(b, "service", "port", "name")
	if port == "" {
		port = k8s.String(b, "service", "port", "number")
	}
	if port == "" || port == "0" {
		return name
	}
	return name + ":" + port
}

func ingressDetail(i any) []section {
	var rules, tls [][]string
	if b := k8s.Map(i, "spec", "defaultBackend"); b != nil {
		rules = append(rules, []string{"*", "", "", backend(b)})
	}
	for _, r := range k8s.Items(i, "spec", "rules") {
		for _, p := range k8s.Items(r, "http", "paths") {
			rules = append(rules, []string{k8s.String(r, "host"), k8s.String(p, "path"), k8s.String(p, "pathType"), backend(k8s.At(p, "backend"))})
		}
	}
	for _, t := range k8s.Items(i, "spec", "tls") {
		tls = append(tls, []string{strings.Join(k8s.Strings(t, "hosts"), ","), "[hidden]"})
	}
	out := tabled(nil, "rules", rules, "host", "path", "pathType", "backend")
	out = tabled(out, "tls", tls, "hosts", "secret")
	return append(out, info("Ingress Class", k8s.String(i, "spec", "ingressClassName"), "Load Balancer", balancer(i)))
}

func configMapDetail(c any) []section {
	keys := slices.Collect(maps.Keys(k8s.Map(c, "data")))
	keys = slices.AppendSeq(keys, maps.Keys(k8s.Map(c, "binaryData")))
	slices.SortFunc(keys, loose.Compare)
	var rows [][]string
	for _, k := range keys {
		rows = append(rows, []string{k})
	}
	return tabled(nil, "dataKeys", rows, "key")
}

// secretDetail shows the keys of a Secret and how long the values are, never a
// value.
func secretDetail(s any) []section {
	immutable := ""
	if k8s.True(s, "immutable") {
		immutable = "true"
	}
	data := k8s.Map(s, "data")
	var rows [][]string
	for _, k := range slices.SortedFunc(maps.Keys(data), loose.Compare) {
		n := size(data[k])
		text := strconv.Itoa(n) + " B"
		if n >= 1024 {
			text = strconv.FormatFloat(math.Floor(float64(n)/102.4+0.5)/10, 'f', -1, 64) + " KB"
		}
		rows = append(rows, []string{k, text})
	}
	return tabled([]section{info("Type", k8s.String(s, "type"), "Immutable", immutable)}, "dataKeys", rows, "key", "size")
}

func claimDetail(p any) []section {
	return []section{info("Phase", k8s.String(p, "status", "phase"), "Volume Name", k8s.String(p, "spec", "volumeName"), "Storage Class", k8s.String(p, "spec", "storageClassName"), "Volume Mode", k8s.String(p, "spec", "volumeMode"),
		"Access Modes", strings.Join(k8s.Strings(p, "spec", "accessModes"), ", "), "Requested", k8s.String(p, "spec", "resources", "requests", "storage"))}
}

func volumeDetail(p any) []section {
	spec := k8s.At(p, "spec")
	claim := ""
	if k8s.Map(spec, "claimRef") != nil {
		claim = k8s.String(spec, "claimRef", "namespace") + "/" + k8s.String(spec, "claimRef", "name")
	}
	return []section{info("Phase", k8s.String(p, "status", "phase"), "Capacity", k8s.String(spec, "capacity", "storage"), "Storage Class", k8s.String(spec, "storageClassName"),
		"Reclaim Policy", k8s.String(spec, "persistentVolumeReclaimPolicy"), "Access Modes", strings.Join(k8s.Strings(spec, "accessModes"), ", "), "Volume Mode", k8s.String(spec, "volumeMode"), "Claim", claim,
		"Source Type", firstOf(spec, "nfs", "NFS", "csi", "CSI", "iscsi", "iSCSI", "rbd", "RBD", "cephfs", "CephFS", "local", "Local", "hostPath", "HostPath"))}
}

func storageClassDetail(c any) []section {
	parameters := k8s.Map(c, "parameters")
	var set []string
	for _, k := range slices.Sorted(maps.Keys(parameters)) {
		set = append(set, k+"="+k8s.String(parameters, k))
	}
	return []section{info("Provisioner", k8s.String(c, "provisioner"), "Default", strconv.FormatBool(isDefaultClass(c)), "Reclaim policy", orElse("Delete", c, "reclaimPolicy"),
		"Volume binding mode", orElse("Immediate", c, "volumeBindingMode"), "Allow volume expansion", strconv.FormatBool(k8s.True(c, "allowVolumeExpansion")), "Parameters", strings.Join(set, ", "))}
}

func scalerDetail(h any) []section {
	return []section{info("Target", scaled(h), "Min replicas", orElse("1", h, "spec", "minReplicas"), "Max replicas", k8s.String(h, "spec", "maxReplicas"),
		"Current replicas", or0(h, "status", "currentReplicas"), "Desired replicas", or0(h, "status", "desiredReplicas"), "Metrics", metrics(h))}
}

func budgetDetail(p any) []section {
	return []section{info("Min available", k8s.String(p, "spec", "minAvailable"), "Max unavailable", k8s.String(p, "spec", "maxUnavailable"), "Selector", selected(k8s.At(p, "spec", "selector")),
		"Healthy", healthy(p), "Disruptions allowed", or0(p, "status", "disruptionsAllowed"))}
}

// flow writes a rule of a network policy in one line.
func flow(rule any, side string) string {
	var peers, ports []string
	for _, p := range k8s.Items(rule, side) {
		var parts []string
		if block := k8s.Map(p, "ipBlock"); block != nil {
			parts = []string{"ip " + k8s.String(block, "cidr")}
			if except := k8s.Strings(block, "except"); len(except) > 0 {
				parts = append(parts, "except "+strings.Join(except, ","))
			}
		} else {
			if s := k8s.Map(p, "namespaceSelector"); s != nil {
				parts = append(parts, "ns("+selectedOrAll(s)+")")
			}
			if s := k8s.Map(p, "podSelector"); s != nil {
				parts = append(parts, "pods("+selectedOrAll(s)+")")
			}
		}
		peers = append(peers, strings.Join(parts, " "))
	}
	for _, p := range k8s.Items(rule, "ports") {
		s := orElse("TCP", p, "protocol") + "/" + orElse("*", p, "port")
		if end := k8s.Int(p, "endPort"); end != 0 {
			s += "-" + strconv.FormatInt(end, 10)
		}
		ports = append(ports, s)
	}
	from, to := "*", "all ports"
	if len(peers) > 0 {
		from = strings.Join(peers, " | ")
	}
	if len(ports) > 0 {
		to = strings.Join(ports, ", ")
	}
	return from + " → " + to
}

func networkPolicyDetail(n any) []section {
	var rules [][]string
	for _, way := range [][2]string{{"ingress", "from"}, {"egress", "to"}} {
		for _, r := range k8s.Items(n, "spec", way[0]) {
			rules = append(rules, []string{way[0], flow(r, way[1])})
		}
	}
	s := networkPolicyRow(n)
	return tabled([]section{info("Pod selector", s["podSelector"], "Policy types", s["policyTypes"])}, "rules", rules, "direction", "rule")
}

func roleDetail(r any) []section {
	var rules, from [][]string
	for _, rule := range k8s.Items(r, "rules") {
		row := make([]string, 0, 5)
		for _, field := range []string{"apiGroups", "resources", "resourceNames", "verbs", "nonResourceURLs"} {
			values := k8s.Strings(rule, field)
			for i := range values {
				if values[i] == "" && field == "apiGroups" {
					values[i] = "core"
				}
			}
			row = append(row, strings.Join(values, ", "))
		}
		rules = append(rules, row)
	}
	for _, s := range k8s.Items(r, "aggregationRule", "clusterRoleSelectors") {
		from = append(from, []string{labelSelector(s)})
	}
	return tabled(tabled(nil, "rules", rules, "apiGroups", "resources", "resourceNames", "verbs", "nonResourceURLs"), "selectors", from, "selector")
}

func accountDetail(a any) []section {
	return tabled(nil, "pullSecrets", columns(k8s.Items(a, "imagePullSecrets"), "name"), "name")
}

// bars returns how much is used of each limit of a quota. named puts the name of
// the quota before each.
func bars(q any, named bool) []bar {
	hard, used, quota := k8s.Map(q, "status", "hard"), k8s.Map(q, "status", "used"), k8s.Name(q)
	var out []bar
	for name := range hard {
		b := bar{Resource: name, Quota: quota, Label: name, Used: or0(used, name), Hard: k8s.String(hard, name)}
		if named && quota != "" {
			b.Label = quota + ": " + name
		}
		if ratio, ok := k8s.Used(b.Used, b.Hard); ok {
			b.Ratio = &ratio
		}
		out = append(out, b)
	}
	of := func(b bar) float64 {
		if b.Ratio == nil {
			return -1
		}
		return *b.Ratio
	}
	slices.SortFunc(out, func(a, b bar) int {
		if x, y := of(a), of(b); x != y {
			return map[bool]int{true: -1, false: 1}[x > y]
		}
		return loose.Compare(a.Label, b.Label)
	})
	return out
}

func quotaDetail(q any) []section {
	if b := bars(q, false); len(b) > 0 {
		return []section{{Title: "quota", Bars: b}}
	}
	return nil
}

var limitFields = []string{"default", "defaultRequest", "min", "max", "maxLimitRequestRatio"}

// limits returns a line for each type and resource of a LimitRange.
func limits(l any) [][]string {
	var out [][]string
	for _, item := range k8s.Items(l, "spec", "limits") {
		var seen []string
		for _, f := range limitFields {
			for _, what := range slices.Sorted(maps.Keys(k8s.Map(item, f))) {
				if !slices.Contains(seen, what) {
					seen = append(seen, what)
				}
			}
		}
		for _, what := range seen {
			row := []string{k8s.String(item, "type"), what}
			for _, f := range limitFields {
				row = append(row, k8s.String(item, f, what))
			}
			out = append(out, row)
		}
	}
	return out
}

func limitTable(to []section, rows [][]string) []section {
	return tabled(to, "limits", rows, append([]string{"type", "resource"}, limitFields...)...)
}

func limitsDetail(l any) []section { return limitTable(nil, limits(l)) }

// container is a container of a pod.
type container struct {
	Name     string            `json:"name"`
	Image    string            `json:"image"`
	Ready    bool              `json:"ready"`
	Restarts int64             `json:"restartCount"`
	State    string            `json:"state"`
	Init     bool              `json:"init,omitempty"`
	Waiting  *waiting          `json:"waiting,omitempty"`
	Last     *exit             `json:"lastExit,omitempty"`
	Ports    []string          `json:"ports"`
	Requests map[string]string `json:"requests,omitempty"`
	Limits   map[string]string `json:"limits,omitempty"`
}

type waiting struct {
	Reason  string `json:"reason"`
	Message string `json:"message,omitempty"`
}

type exit struct {
	Reason string `json:"reason"`
	Code   int64  `json:"exitCode"`
	Ended  string `json:"finishedAt,omitempty"`
}

func containers(p any, field, statuses string) []container {
	state := map[string]any{}
	for _, s := range k8s.Items(p, "status", statuses) {
		state[k8s.String(s, "name")] = s
	}
	amounts := func(c any, field string) map[string]string {
		out := map[string]string{}
		for k := range k8s.Map(c, "resources", field) {
			out[k] = k8s.String(c, "resources", field, k)
		}
		return out
	}
	var out []container
	for _, c := range k8s.Items(p, "spec", field) {
		s := state[k8s.String(c, "name")]
		one := container{Name: k8s.String(c, "name"), Image: k8s.String(c, "image"), Ready: k8s.True(s, "ready"), Restarts: k8s.Int(s, "restartCount"), State: "unknown", Init: field == "initContainers",
			Ports: []string{}, Requests: amounts(c, "requests"), Limits: amounts(c, "limits")}
		now := k8s.At(s, "state")
		switch {
		case k8s.At(now, "running") != nil:
			one.State = "running"
		case k8s.At(now, "waiting") != nil:
			one.State = "waiting:" + k8s.String(now, "waiting", "reason")
		case k8s.At(now, "terminated") != nil:
			one.State = "terminated:" + k8s.String(now, "terminated", "reason")
		}
		if w := k8s.At(now, "waiting"); w != nil {
			one.Waiting = &waiting{k8s.String(w, "reason"), k8s.String(w, "message")}
		}
		// How it ended before, or just now for one that is not started again.
		last := k8s.At(s, "lastState", "terminated")
		if last == nil {
			last = k8s.At(now, "terminated")
		}
		if last != nil {
			one.Last = &exit{k8s.String(last, "reason"), k8s.Int(last, "exitCode"), k8s.Time(k8s.At(last, "finishedAt"))}
		}
		for _, port := range k8s.Items(c, "ports") {
			text := k8s.String(port, "containerPort") + "/" + orElse("TCP", port, "protocol")
			if name := k8s.String(port, "name"); name != "" {
				text = name + " " + text
			}
			one.Ports = append(one.Ports, text)
		}
		out = append(out, one)
	}
	return out
}

// deploymentOf returns the Deployment behind a pod. Its ReplicaSet is called
// after it and the hash of the pod template.
func deploymentOf(p any) string {
	hash := k8s.Text(p, "metadata", "labels", "pod-template-hash")
	for _, o := range k8s.Items(p, "metadata", "ownerReferences") {
		if k8s.Text(o, "kind") == "ReplicaSet" {
			if name, ok := strings.CutSuffix(k8s.Text(o, "name"), "-"+hash); ok && hash != "" {
				return name
			}
			break
		}
	}
	return ""
}

// labelSelector writes a selector as the API takes it, "" for one that selects
// nothing in particular.
func labelSelector(sel any) string {
	var parts []string
	labels := k8s.Map(sel, "matchLabels")
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		parts = append(parts, k+"="+k8s.String(labels, k))
	}
	for _, e := range k8s.Items(sel, "matchExpressions") {
		key, values := k8s.String(e, "key"), strings.Join(k8s.Strings(e, "values"), ",")
		switch k8s.Text(e, "operator") {
		case "In":
			parts = append(parts, key+" in ("+values+")")
		case "NotIn":
			parts = append(parts, key+" notin ("+values+")")
		case "Exists":
			parts = append(parts, key)
		case "DoesNotExist":
			parts = append(parts, "!"+key)
		}
	}
	return strings.Join(parts, ",")
}

// describe makes the page of an object, without what other calls add.
func describe(name string, o k8s.Object, summary map[string]string, sections []section) detail {
	labels := k8s.Map(o, "metadata", "labels")
	if labels == nil {
		labels = k8s.Object{}
	}
	r := rowOf(name, o, nil)
	d := detail{Ref: ref{name, r.Namespace, r.Name, r.UID}, Created: r.Created, Labels: labels, Annotations: k8s.Notes(k8s.Texts(o, "metadata", "annotations")), Summary: summary, Sections: sections}
	for _, by := range k8s.Items(o, "metadata", "ownerReferences") {
		d.Owners = append(d.Owners, owner{k8s.String(by, "kind"), k8s.String(by, "name"), k8s.String(by, "uid")})
	}
	switch name {
	case "pod":
		all := append(append([]container{}, containers(o, "initContainers", "initContainerStatuses")...), containers(o, "containers", "containerStatuses")...)
		d.Containers = &all
		if of := deploymentOf(o); of != "" {
			d.Owners = append(d.Owners, owner{Kind: "Deployment", Name: of})
		}
	case "rolebinding", "clusterrolebinding":
		if to := k8s.String(o, "roleRef", "name"); to != "" {
			d.RoleRef = &roleRef{Kind: "ClusterRole", Name: to}
			if k8s.Text(o, "roleRef", "kind") == "Role" {
				d.RoleRef.Kind, d.RoleRef.Namespace = "Role", r.Namespace
			}
		}
		who := []subject{}
		for _, raw := range k8s.Items(o, "subjects") {
			if s := subjectOf(raw, r.Namespace); s != nil {
				who = append(who, *s)
			}
		}
		d.Subjects = &who
	case "serviceaccount":
		d.Subjects = &[]subject{*subjectOf(k8s.Object{"kind": "ServiceAccount", "name": r.Name}, r.Namespace)}
	}
	return d
}

// read reads one object of a kind.
func read(ctx context.Context, cl *k8s.Client, name, namespace, object string) (*detail, error) {
	k := kinds[name]
	o, err := cl.Get(ctx, k.at(namespace, object))
	if err != nil {
		return nil, err
	}
	var sections []section
	if k.sections != nil {
		sections = k.sections(o)
	}
	d := describe(name, o, k.summary(o), sections)
	shown := k8s.Object(o)
	if name == "secret" && shown["kind"] == nil {
		shown = maps.Clone(shown)
		shown["kind"] = "Secret" // or its values would be shown
	}
	shown = k8s.Sanitize(shown)
	exactTimes(shown)
	d.YAML = k8s.YAML(shown, 80)
	switch name {
	case "namespace":
		addPolicies(ctx, cl, object, &d)
	case "deployment", "statefulset", "daemonset", "job":
		addPods(ctx, cl, name, namespace, object, k8s.At(o, "spec", "selector"), &d)
	}
	return &d, nil
}

// exactTimes writes the times of an object with milliseconds, as Node's client
// does for the kinds it knows.
func exactTimes(v any) {
	switch v := v.(type) {
	case k8s.Object:
		for key, inner := range v {
			if key == "labels" || key == "annotations" {
				continue
			}
			if s, ok := inner.(string); ok && (strings.HasSuffix(key, "Time") || strings.HasSuffix(key, "Timestamp") || strings.HasSuffix(key, "At") || key == "timeAdded") {
				if t := exact(s); t != "" {
					v[key] = t
				}
				continue
			}
			exactTimes(inner)
		}
	case []any:
		for _, inner := range v {
			exactTimes(inner)
		}
	}
}

// addPolicies shows the quotas and limits of a namespace. What cannot be read is
// left out.
func addPolicies(ctx context.Context, cl *k8s.Client, namespace string, d *detail) {
	var quotas, ranges k8s.List
	var both sync.WaitGroup
	both.Go(func() { quotas, _ = cl.List(ctx, kinds["resourcequota"].at(namespace, ""), nil) })
	both.Go(func() { ranges, _ = cl.List(ctx, kinds["limitrange"].at(namespace, ""), nil) })
	both.Wait()
	var all []bar
	for _, q := range quotas.Items {
		all = append(all, bars(q, true)...)
	}
	if len(all) > 0 {
		d.Sections = append(d.Sections, section{Title: "quota", Bars: all})
	}
	var rows [][]string
	for _, l := range ranges.Items {
		rows = append(rows, limits(l)...)
	}
	d.Sections = limitTable(d.Sections, rows)
}

// pod is a pod of a workload.
type pod struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	UID       string `json:"uid"`
	Phase     string `json:"phase"`
	Ready     string `json:"ready"`
	Restarts  int64  `json:"restarts"`
	Reason    string `json:"reason,omitempty"`
}

// addPods shows the pods of a workload, those in trouble first. Its selector may
// also fit pods of others, so each must name the workload as its owner.
func addPods(ctx context.Context, cl *k8s.Client, kind, namespace, name string, sel any, d *detail) {
	query := labelSelector(sel)
	if query == "" {
		return
	}
	l, err := cl.List(ctx, kinds["pod"].at(namespace, ""), url.Values{"labelSelector": {query}, "limit": {strconv.Itoa(mostPods)}})
	if err != nil {
		return
	}
	found := []pod{}
	for _, p := range l.Items {
		owns := func(o any) bool {
			by, called := map[string]string{"statefulset": "StatefulSet", "daemonset": "DaemonSet", "job": "Job"}[kind], name
			if kind == "deployment" {
				by, called = "ReplicaSet", name+"-"+k8s.Text(p, "metadata", "labels", "pod-template-hash")
			}
			return k8s.Text(o, "kind") == by && k8s.Text(o, "name") == called
		}
		if !slices.ContainsFunc(k8s.Items(p, "metadata", "ownerReferences"), owns) {
			continue
		}
		of := len(k8s.Items(p, "spec", "containers"))
		sidecars := map[string]bool{} // init containers that go on count like the others
		for _, c := range k8s.Items(p, "spec", "initContainers") {
			if k8s.Text(c, "restartPolicy") == "Always" {
				sidecars[k8s.String(c, "name")] = true
			}
		}
		ready, restarts := 0, int64(0)
		for _, s := range k8s.Items(p, "status", "containerStatuses") {
			restarts += k8s.Int(s, "restartCount")
			if k8s.True(s, "ready") {
				ready++
			}
		}
		for _, s := range k8s.Items(p, "status", "initContainerStatuses") {
			restarts += k8s.Int(s, "restartCount")
			if k8s.True(s, "ready") && sidecars[k8s.String(s, "name")] {
				ready++
			}
		}
		found = append(found, pod{k8s.Name(p), k8s.Namespace(p), k8s.Text(p, "metadata", "uid"), k8s.String(p, "status", "phase"), fmt.Sprintf("%d/%d", ready, of+len(sidecars)), restarts, Trouble(p)})
	}
	slices.SortStableFunc(found, func(a, b pod) int {
		switch {
		case (a.Reason == "") == (b.Reason == ""):
			return 0
		case a.Reason != "":
			return -1
		}
		return 1
	})
	d.Pods, d.MorePods = &found, l.More
}

// js writes a value as JSON.stringify does.
func js(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}
