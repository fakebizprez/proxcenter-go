package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// inventory is what the audit of a Kubernetes cluster looks at. A workload is
// the template of its pods, so three replicas count once.
type inventory struct {
	workloads  []workload
	namespaces []object
	policed    []string // namespaces with a network policy
	accounts   []object
	roles      []rule
	bindings   []object
	cut        []string // lists that were longer than what is read

	restriction string // of kubelets: enabled, disabled or unknown
	reason      string // where that comes from, or why it is not known
}

type workload struct {
	kind, namespace, name string
	spec                  object
}

type rule struct {
	object
	kind string
}

// ask reads a path of the API into v.
func ask(ctx context.Context, k *k8s.Client, path string, q url.Values, v any) error {
	raw, err := k.Raw(ctx, k8s.Request{Path: path, Query: q, Timeout: 15 * time.Second}, 32<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// lists are the lists the audit reads. The audit fails when one cannot be
// read: leaving it out would look like nothing is wrong there.
var lists = []struct{ name, path string }{
	{"deployments", "/apis/apps/v1/deployments"}, {"statefulsets", "/apis/apps/v1/statefulsets"}, {"daemonsets", "/apis/apps/v1/daemonsets"},
	{"cronjobs", "/apis/batch/v1/cronjobs"}, {"jobs", "/apis/batch/v1/jobs"}, {"pods", "/api/v1/pods"},
	{"namespaces", "/api/v1/namespaces"}, {"networkpolicies", "/apis/networking.k8s.io/v1/networkpolicies"}, {"serviceaccounts", "/api/v1/serviceaccounts"},
	{"clusterroles", "/apis/rbac.authorization.k8s.io/v1/clusterroles"}, {"clusterrolebindings", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"},
	{"roles", "/apis/rbac.authorization.k8s.io/v1/roles"}, {"rolebindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings"},
}

// dig follows keys through objects, and returns nil where one is missing.
func dig(o object, keys ...string) any {
	var v any = o
	for _, k := range keys {
		v = nestedObject(v)[k]
	}
	return v
}

func nestedObject(v any) object { o, _ := v.(object); return o }

func digObject(o object, keys ...string) object { return nestedObject(dig(o, keys...)) }

func metaText(o object, key string) string { return loose.Text(dig(o, "metadata", key)) }

type listed struct {
	Items    []object
	Metadata struct{ Continue string }
}

// takeStock reads a cluster. With probe, it may try to change a node in place
// of a kubelet to learn whether the cluster allows that; nothing is stored.
func takeStock(ctx context.Context, k *k8s.Client, probe bool) (*inventory, error) {
	var (
		all    sync.WaitGroup
		state  string
		reason string
		found  = make([]listed, len(lists))
		failed = make([]error, len(lists))
	)
	for i, l := range lists {
		all.Go(func() { failed[i] = ask(ctx, k, l.path, url.Values{"limit": {"500"}}, &found[i]) })
	}
	all.Go(func() { state, reason = restriction(ctx, k, probe) })
	all.Wait()
	for _, err := range failed {
		if err != nil {
			return nil, err
		}
	}
	inv := arrange(found)
	inv.restriction, inv.reason = state, reason
	return inv, nil
}

// arrange sorts what the lists hold. found is in the order of lists.
func arrange(found []listed) *inventory {
	inv := &inventory{}
	by := map[string][]object{}
	for i, l := range lists {
		by[l.name] = found[i].Items
		if found[i].Metadata.Continue != "" {
			inv.cut = append(inv.cut, l.name)
		}
	}
	add := func(kind string, items []object, spec ...string) {
		for _, o := range items {
			inv.workloads = append(inv.workloads, workload{kind, metaText(o, "namespace"), metaText(o, "name"), digObject(o, spec...)})
		}
	}
	owners := func(o object) []object { return objects(dig(o, "metadata", "ownerReferences")) }
	add("Deployment", by["deployments"], "spec", "template", "spec")
	add("StatefulSet", by["statefulsets"], "spec", "template", "spec")
	add("DaemonSet", by["daemonsets"], "spec", "template", "spec")
	add("CronJob", by["cronjobs"], "spec", "jobTemplate", "spec", "template", "spec")
	add("Job", where(by["jobs"], func(o object) bool {
		return !slices.ContainsFunc(owners(o), func(r object) bool { return r["kind"] == "CronJob" })
	}), "spec", "template", "spec")
	add("Pod", where(by["pods"], func(o object) bool { return len(owners(o)) == 0 }), "spec")
	for _, o := range by["networkpolicies"] {
		inv.policed = append(inv.policed, metaText(o, "namespace"))
	}
	for _, o := range by["clusterroles"] {
		inv.roles = append(inv.roles, rule{o, "ClusterRole"})
	}
	for _, o := range by["roles"] {
		inv.roles = append(inv.roles, rule{o, "Role"})
	}
	inv.namespaces, inv.accounts, inv.bindings = by["namespaces"], by["serviceaccounts"], append(by["clusterrolebindings"], by["rolebindings"]...)
	return inv
}

// probeName is the node that the probe pretends to add.
const probeName = "pxc-noderestriction-probe"

// The refusals that tell something apart.
var (
	refusedNode   = regexp.MustCompile(`(?i)is not allowed to modify node`)
	refusedAs     = regexp.MustCompile(`(?i)cannot impersonate`)
	refusedCreate = regexp.MustCompile(`(?i)cannot create resource "nodes"`)
)

// restriction finds out whether the cluster stops a kubelet from changing other
// nodes. The options of the API server say so where it runs as a pod.
func restriction(ctx context.Context, k *k8s.Client, probe bool) (state, reason string) {
	const unknown = "unknown"
	for _, label := range []string{"component", "k8s-app"} {
		var pods listed
		if err := ask(ctx, k, "/api/v1/namespaces/kube-system/pods", url.Values{"labelSelector": {label + "=kube-apiserver"}, "limit": {"20"}}, &pods); err != nil {
			return unknown, "error"
		}
		if on, found := restrictedBy(pods.Items); found {
			if on {
				return "enabled", "flags"
			}
			return "disabled", "flags"
		}
	}
	if !probe {
		return unknown, "no_apiserver_pod"
	}
	var nodes listed
	if err := ask(ctx, k, "/api/v1/nodes", url.Values{"limit": {"1"}}, &nodes); err != nil {
		return unknown, "error"
	}
	if len(nodes.Items) == 0 || metaText(nodes.Items[0], "name") == "" {
		return unknown, "no_node"
	}
	kubelet, err := k.As(k8s.Identity{User: "system:node:" + metaText(nodes.Items[0], "name"), Groups: []string{"system:nodes", "system:authenticated"}})
	if err == nil {
		// The dry run makes the server only say whether it would take the node.
		_, err = kubelet.Do(ctx, k8s.Request{
			Method: http.MethodPost, Path: "/api/v1/nodes", Query: url.Values{"dryRun": {"All"}},
			Body: object{"apiVersion": "v1", "kind": "Node", "metadata": object{"name": probeName}},
		})
	}
	if err == nil {
		return "disabled", "probe"
	}
	var refused *k8s.Error
	if !errors.As(err, &refused) || refused.Status != 403 {
		return unknown, "error"
	}
	switch {
	case refusedNode.MatchString(refused.Message):
		return "enabled", "probe"
	case refusedAs.MatchString(refused.Message):
		return unknown, "impersonation_denied"
	case refusedCreate.MatchString(refused.Message):
		return unknown, "not_authorized"
	}
	return unknown, "error"
}

// restrictedBy reads the options of the API servers among pods. All of them
// must switch the plugin on.
func restrictedBy(pods []object) (on, found bool) {
	on = true
	for _, pod := range pods {
		containers := objects(dig(pod, "spec", "containers"))
		i := slices.IndexFunc(containers, func(c object) bool {
			command := texts(c["command"])
			return c["name"] == "kube-apiserver" || len(command) > 0 && strings.HasSuffix(command[0], "kube-apiserver")
		})
		if i < 0 {
			continue
		}
		found = true
		words := append(texts(containers[i]["command"]), texts(containers[i]["args"])...)
		listed := func(flag string) bool {
			for j, word := range words {
				value, given := strings.CutPrefix(word, flag+"=")
				if word == flag && j+1 < len(words) {
					value, given = words[j+1], true
				}
				if given && slices.ContainsFunc(strings.Split(value, ","), func(s string) bool { return strings.TrimSpace(s) == "NodeRestriction" }) {
					return true
				}
			}
			return false
		}
		on = on && (listed("--enable-admission-plugins") || listed("--admission-control")) && !listed("--disable-admission-plugins")
	}
	return on, found
}

// texts returns a list as texts.
func texts(v any) []string {
	items, _ := v.([]any)
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = loose.Text(item)
	}
	return out
}
