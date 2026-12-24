package k8smetrics

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

const (
	cpuUsage       = "container_cpu_usage_seconds_total"
	memoryUsage    = "container_memory_working_set_bytes"
	everyContainer = `container!="",container!="POD"` // without the pause container
)

// span is a period in seconds: about 240 points, and a window for rates that
// covers a whole step, so that short peaks show in a long period too.
type span struct{ start, end, step, window int64 }

var periods = map[string]int64{"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400}

// spanOf ends on a whole step, so that requests a few seconds apart ask for the
// same.
func spanOf(period string, now time.Time) span {
	long := periods[period]
	step := max(15, (long+239)/240)
	end := now.Unix() / step * step
	return span{end - long, end, step, max(step, 300)}
}

func (s span) has(at int64) bool { return at >= s.start && at <= s.end }

func with(selector, matchers string) string {
	if matchers == "" {
		return selector
	}
	return selector + "," + matchers
}

// five are the characters Kubernetes ends the name of a pod with.
const five = "[bcdfghjklmnpqrstvwxz2456789]{5}"

// literal is a name inside a pattern. PromQL reads no backslash before a dot.
func literal(name string) string { return strings.ReplaceAll(name, ".", "[.]") }

// begins is what the names of the pods of an owner begin with. Kubernetes cuts it
// before the random end.
func begins(owner string) string { return literal(k8s.Cut(owner+"-", 58)) }

// podPattern matches the pods of a workload, those of the past too: through the
// ReplicaSets of a Deployment and the Jobs of a CronJob, or through its name. It
// is empty for one that owns nothing.
func podPattern(kind, name string, owned []string, indexed bool) string {
	switch kind {
	case "deployment", "cronjob":
		if len(owned) == 0 {
			return ""
		}
		all := make([]string, len(owned))
		for i, o := range owned {
			all[i] = begins(o)
		}
		return "(" + strings.Join(all, "|") + ")" + five
	case "statefulset":
		return literal(name) + "-[0-9]+"
	case "job":
		if indexed {
			return begins(name) + "[0-9-]*" + five
		}
	}
	return begins(name) + five
}

// point is a value at a time. One that is no number is null.
type point struct{ at, value float64 }

func (p point) MarshalJSON() ([]byte, error) {
	if math.IsNaN(p.value) {
		return json.Marshal([]any{p.at, nil})
	}
	return json.Marshal([]float64{p.at, p.value})
}

type line struct {
	Name   string  `json:"name"`
	Points []point `json:"points"`
}

// linesOf reads the series of an answer, named after a label.
func linesOf(result []any, label string) []line {
	out := []line{}
	for _, r := range result {
		l := line{k8s.Text(r, "metric", label), []point{}}
		for _, v := range k8s.Items(r, "values") {
			at, value := sample(v)
			l.Points = append(l.Points, point{at, value})
		}
		out = append(out, l)
	}
	return out
}

func total(result []any) []line {
	out := linesOf(result, "")
	for i := range out {
		out[i].Name = "total"
	}
	return out
}

const shownPods = 20

// largest keeps the pods with the highest peaks and adds up the others.
func largest(all []line) []line {
	peak := func(l line) (top float64) {
		for _, p := range l.Points {
			if p.value > top {
				top = p.value
			}
		}
		return top
	}
	slices.SortStableFunc(all, func(a, b line) int { return cmp.Compare(peak(b), peak(a)) })
	if len(all) <= shownPods {
		return all
	}
	sum := map[float64]float64{}
	for _, l := range all[shownPods:] {
		for _, p := range l.Points {
			sum[p.at] += p.value
		}
	}
	others := line{Name: "others"}
	for _, at := range slices.Sorted(maps.Keys(sum)) {
		others.Points = append(others.Points, point{at, sum[at]})
	}
	return append(all[:shownPods:shownPods], others)
}

// mark is a restart, or a container killed because it had no memory left.
type mark struct {
	At        int64  `json:"at"`
	Pod       string `json:"pod"`
	Container string `json:"container"`
}

func byTime(a, b mark) int { return cmp.Compare(a.At, b.At) }

// restartsOf reads the starts of containers. The first one seen is no restart.
func restartsOf(result []any, s span) []mark {
	type key struct{ pod, container string }
	starts := map[key][]int64{}
	var order []key
	for _, r := range result {
		_, value := sample(k8s.At(r, "value"))
		if math.IsNaN(value) {
			continue
		}
		k := key{k8s.Text(r, "metric", "pod"), k8s.Text(r, "metric", "container")}
		if starts[k] == nil {
			order = append(order, k)
		}
		starts[k] = append(starts[k], int64(math.Floor(value)))
	}
	out := []mark{}
	for _, k := range order {
		at := starts[k]
		slices.Sort(at)
		for _, t := range slices.Compact(at)[1:] {
			if s.has(t) {
				out = append(out, mark{t, k.pod, k.container})
			}
		}
	}
	slices.SortStableFunc(out, byTime)
	return out
}

// killsOf reads how often containers were killed. A kill counts at every step its
// window covers, so steps in a row are one kill.
func killsOf(result []any, step int64) []mark {
	out := []mark{}
	for _, r := range result {
		var times []int64
		for _, v := range k8s.Items(r, "values") {
			at, _ := sample(v)
			times = append(times, int64(at))
		}
		slices.Sort(times)
		for i, at := range times {
			if i == 0 || at-times[i-1] > step {
				out = append(out, mark{at, k8s.Text(r, "metric", "pod"), k8s.Text(r, "metric", "container")})
			}
		}
	}
	return out
}

// lastKills reads the kills a pod remembers itself. Prometheus often misses one,
// because the container is gone before it is asked.
func lastKills(pod any, s span) []mark {
	var out []mark
	for _, status := range k8s.Items(pod, "status", "containerStatuses") {
		end := k8s.At(status, "lastState", "terminated")
		at, err := time.Parse(time.RFC3339, k8s.Text(end, "finishedAt"))
		if k8s.Text(end, "reason") == "OOMKilled" && err == nil && s.has(at.Unix()) {
			out = append(out, mark{at.Unix(), k8s.Name(pod), k8s.Text(status, "name")})
		}
	}
	return out
}

// kills puts both together. One that Prometheus counted near one the pod
// remembers is the same.
func kills(counted, read []mark, window int64) []mark {
	out := append([]mark{}, read...)
	for _, c := range counted {
		if !slices.ContainsFunc(read, func(r mark) bool {
			return r.Pod == c.Pod && r.Container == c.Container && max(r.At-c.At, c.At-r.At) <= window
		}) {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, byTime)
	return out
}

type amounts struct {
	CPU    *float64 `json:"cpu,omitempty"`
	Memory *float64 `json:"memory,omitempty"`
}

// amountsOf reads the requests or limits of containers.
func amountsOf(containers []any, what string) map[string]amounts {
	out := map[string]amounts{}
	for _, c := range containers {
		read := func(name string) *float64 {
			if n, ok := k8s.Quantity(k8s.String(c, "resources", what, name)); ok {
				return &n
			}
			return nil
		}
		if a := (amounts{read("cpu"), read("memory")}); a.CPU != nil || a.Memory != nil {
			out[k8s.Text(c, "name")] = a
		}
	}
	return out
}

// requested adds up what the containers of all replicas request.
func requested(containers []any, replicas int64) (all amounts) {
	add := func(sum **float64, n *float64) {
		if n != nil {
			if *sum == nil {
				*sum = new(0.0)
			}
			**sum += *n
		}
	}
	for _, a := range amountsOf(containers, "requests") {
		add(&all.CPU, a.CPU)
		add(&all.Memory, a.Memory)
	}
	if all.CPU != nil {
		*all.CPU = math.Floor(*all.CPU*float64(replicas)*1000+0.5) / 1000
	}
	if all.Memory != nil {
		*all.Memory *= float64(replicas)
	}
	return all
}

type podSeries struct {
	CPU      []line             `json:"cpu"`
	Memory   []line             `json:"memory"`
	Restarts []mark             `json:"restarts"`
	Kills    []mark             `json:"ooms"`
	Requests map[string]amounts `json:"requests"`
	Limits   map[string]amounts `json:"limits"`
	Error    failure            `json:"error,omitempty"`
	Shared   bool               `json:"sharedSource,omitempty"`
}

type workloadSeries struct {
	CPU         []line  `json:"cpuSum"`
	Memory      []line  `json:"memSum"`
	CPUByPod    []line  `json:"cpuByPod"`
	MemoryByPod []line  `json:"memByPod"`
	Restarts    []mark  `json:"restarts"`
	Kills       []mark  `json:"ooms"`
	Requested   amounts `json:"requestedTotal"`
	Older       bool    `json:"olderRevisions"` // some revisions are gone, and so are the names of their pods
	Error       failure `json:"error,omitempty"`
	Shared      bool    `json:"sharedSource,omitempty"`
}

var workloads = map[string][2]string{ // group and plural
	"deployment": {"/apis/apps/v1", "deployments"}, "statefulset": {"/apis/apps/v1", "statefulsets"}, "daemonset": {"/apis/apps/v1", "daemonsets"},
	"job": {"/apis/batch/v1", "jobs"}, "cronjob": {"/apis/batch/v1", "cronjobs"},
}

// series shows the use of a pod or a workload over a period.
func series(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	kind, namespace, name, period := q.Get("kind"), q.Get("namespace"), q.Get("name"), q.Get("period")
	bad := func(code string) error { return api.Refuse(http.StatusBadRequest, code) }
	switch {
	case kind != "pod" && workloads[kind][0] == "":
		return bad("invalid_kind")
	case periods[period] == 0:
		return bad("invalid_period")
	case !k8s.ValidNamespace(namespace) || !k8s.ValidObject(name): // both go into queries
		return bad("invalid_name")
	case !scope.Has(namespace):
		return api.Refuse(http.StatusForbidden, "forbidden")
	}
	s, err := stored(c, c.DB, cl, "")
	if err != nil {
		return err
	}
	// Without matchers, a Prometheus of several clusters may mix them.
	shared := s != nil && s.Mode == external && s.Matchers == nil
	p, failed := find(c, cl, s)
	client, err := cl.Client()
	if failed == nil && err != nil {
		failed = badConfig
	}
	r := reader{c.Context(), client, p, spanOf(period, time.Now())}
	if kind == "pod" {
		out := podSeries{}
		if failed == nil {
			out, failed = r.pod(namespace, name)
		}
		if failed != nil {
			out = podSeries{[]line{}, []line{}, []mark{}, []mark{}, map[string]amounts{}, map[string]amounts{}, codeOf(failed), false}
		}
		out.Shared = shared
		return c.JSON(http.StatusOK, out)
	}
	out := workloadSeries{CPU: []line{}, Memory: []line{}, CPUByPod: []line{}, MemoryByPod: []line{}, Restarts: []mark{}, Kills: []mark{}}
	if failed == nil {
		failed = r.workload(&out, kind, namespace, name)
	}
	if failed != nil {
		out.Error = codeOf(failed)
	}
	out.Shared = shared
	return c.JSON(http.StatusOK, out)
}

// reader reads the series of one period.
type reader struct {
	ctx    context.Context
	client *k8s.Client
	from   *prometheus
	span   span
}

// charts asks for lines, and for the marks on them. An error is of the lines.
// Marks that cannot be read are not shown.
func (r reader) charts(selector string, queries ...string) (found [][]any, restarts, counted []mark, err error) {
	found, failed := make([][]any, len(queries)+2), make([]error, len(queries)+2)
	k8sfind.Each(len(found), len(found), func(i int) {
		switch i - len(queries) {
		case 0:
			found[i], failed[i] = r.from.now(r.ctx, fmt.Sprintf("last_over_time(container_start_time_seconds{%s}[%ds])", selector, r.span.end-r.span.start))
		case 1:
			found[i], failed[i] = r.from.over(r.ctx, fmt.Sprintf("sum by (pod, container) (increase(container_oom_events_total{%s}[%ds])) > 0", selector, r.span.window), r.span)
		default:
			found[i], failed[i] = r.from.over(r.ctx, queries[i], r.span)
		}
	})
	return found, restartsOf(found[len(queries)], r.span), killsOf(found[len(queries)+1], r.span.step), cmp.Or(failed[:len(queries)]...)
}

func (r reader) rate(selector string) string {
	return fmt.Sprintf("rate(%s{%s}[%ds])", cpuUsage, selector, r.span.window)
}

func (r reader) peak(selector string) string {
	return fmt.Sprintf("max_over_time(%s{%s}[%ds])", memoryUsage, selector, r.span.window)
}

func (r reader) pod(namespace, name string) (out podSeries, err error) {
	pod, err := r.client.Get(r.ctx, k8s.Path("/api/v1", "namespaces", namespace, "pods", name))
	if k8s.IsNotFound(err) {
		return out, notFound
	} // after another error the lines still show
	selector := with(fmt.Sprintf(`namespace="%s",pod="%s",%s`, namespace, name, everyContainer), r.from.matchers)
	found, restarts, counted, err := r.charts(selector, "sum by (container) ("+r.rate(selector)+")", "sum by (container) ("+r.peak(selector)+")")
	if err != nil {
		return out, err
	}
	containers := k8s.Items(pod, "spec", "containers")
	return podSeries{linesOf(found[0], "container"), linesOf(found[1], "container"), restarts, kills(counted, lastKills(pod, r.span), r.span.window),
		amountsOf(containers, "requests"), amountsOf(containers, "limits"), "", false}, nil
}

func (r reader) workload(out *workloadSeries, kind, namespace, name string) error {
	at := workloads[kind]
	o, err := r.client.Get(r.ctx, k8s.Path(at[0], "namespaces", namespace, at[1], name))
	if k8s.IsNotFound(err) {
		return notFound
	} else if err != nil {
		return unreachable
	}
	var labels []string
	for _, key := range slices.Sorted(maps.Keys(k8s.Texts(o, "spec", "selector", "matchLabels"))) {
		labels = append(labels, key+"="+k8s.Text(o, "spec", "selector", "matchLabels", key))
	}
	selector := strings.Join(labels, ",")
	replicas, template := k8s.At(o, "spec", "replicas"), k8s.At(o, "spec", "template")
	var owned []string
	switch kind {
	case "deployment":
		sets, err := r.owned(o, "/apis/apps/v1", namespace, "replicasets", selector)
		if err != nil {
			return unreachable
		}
		oldest := 0
		for _, set := range sets {
			if n, _ := strconv.Atoi(k8s.Text(set, "metadata", "annotations", "deployment.kubernetes.io/revision")); n > 0 && (oldest == 0 || n < oldest) {
				oldest = n
			}
		}
		out.Older, owned = oldest > 1, names(sets)
	case "daemonset":
		if replicas = k8s.At(o, "status", "desiredNumberScheduled"); replicas == nil {
			replicas = json.Number("0")
		}
	case "job":
		replicas = k8s.At(o, "spec", "parallelism")
	case "cronjob":
		jobs, err := r.owned(o, "/apis/batch/v1", namespace, "jobs", "")
		if err != nil {
			return unreachable
		}
		replicas, template = k8s.At(o, "spec", "jobTemplate", "spec", "parallelism"), k8s.At(o, "spec", "jobTemplate", "spec", "template")
		if selector, owned = "", names(jobs); len(owned) > 0 {
			selector = "job-name in (" + strings.Join(owned, ",") + ")"
		}
	}
	n := int64(1)
	if replicas != nil {
		n = k8s.Int(replicas)
	}
	out.Requested = requested(k8s.Items(template, "spec", "containers"), n)
	pattern := podPattern(kind, name, owned, k8s.Text(o, "spec", "completionMode") == "Indexed")
	if pattern == "" {
		return nil
	}
	of := with(fmt.Sprintf(`namespace="%s",pod=~"%s",%s`, namespace, pattern, everyContainer), r.from.matchers)
	var read []mark
	var found [][]any
	var restarts, counted []mark
	k8sfind.Each(2, 2, func(i int) {
		if i == 0 {
			found, restarts, counted, err = r.charts(of, "sum("+r.rate(of)+")", "sum("+r.peak(of)+")", "sum by (pod) ("+r.rate(of)+")", "sum by (pod) ("+r.peak(of)+")")
		} else if selector != "" {
			pods, _ := r.client.List(r.ctx, k8s.Path("/api/v1", "namespaces", namespace, "pods"), map[string][]string{"labelSelector": {selector}, "limit": {"500"}})
			for _, pod := range pods.Items {
				read = append(read, lastKills(pod, r.span)...)
			}
		}
	})
	if err != nil {
		return err
	}
	out.CPU, out.Memory, out.CPUByPod, out.MemoryByPod = total(found[0]), total(found[1]), largest(linesOf(found[2], "pod")), largest(linesOf(found[3], "pod"))
	out.Restarts, out.Kills = restarts, kills(counted, read, r.span.window)
	return nil
}

// owned lists what an object owns, the newest first.
func (r reader) owned(o any, group, namespace, plural, selector string) ([]any, error) {
	q := map[string][]string{"limit": {"500"}}
	if selector != "" {
		q["labelSelector"] = []string{selector}
	}
	list, err := r.client.List(r.ctx, k8s.Path(group, "namespaces", namespace, plural), q)
	if err != nil {
		return nil, err
	}
	uid := k8s.Text(o, "metadata", "uid")
	all := slices.DeleteFunc(list.Items, func(o any) bool {
		return uid == "" || !k8s.ValidObject(k8s.Name(o)) || !slices.ContainsFunc(k8s.Items(o, "metadata", "ownerReferences"), func(ref any) bool { return k8s.Text(ref, "uid") == uid })
	})
	slices.SortStableFunc(all, func(a, b any) int {
		return strings.Compare(k8s.Text(b, "metadata", "creationTimestamp"), k8s.Text(a, "metadata", "creationTimestamp"))
	})
	return all, nil
}

func names(all []any) []string {
	out := make([]string, 0, min(len(all), 50))
	for _, o := range all[:cap(out)] {
		out = append(out, k8s.Name(o))
	}
	return out
}
