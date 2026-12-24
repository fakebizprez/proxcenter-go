package k8sobjects

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

func object(t *testing.T, text string) k8s.Object {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	var o k8s.Object
	if err := d.Decode(&o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestCustomKind(t *testing.T) {
	for s, ok := range map[string]bool{
		"cr:cert-manager.io/v1/certificates": true, "cr:a.b/v1beta1/c": true,
		"cr:../api/v1": false, "cr:a.b/../v1": false, "cr:a.b/v1/..": false, "cr:a.b/v1/c/d": false, "cr:a.b/v1/c%2Fd": false, "cr:apps/v1/deployments": false,
		"cr:a.b/v1/secrets?x": false, "cr:-a.b/v1/c": false, "cr:a..b/v1/c": false, "cr:a.b//c": false, "a.b/v1/c": false, "": false,
	} {
		if _, got := customKind(s); got != ok {
			t.Errorf("%q: %v", s, got)
		}
	}
}

func TestEvaluate(t *testing.T) {
	o := object(t, `{"spec":{"size":3,"on":false,"none":null,"list":["a",1],"deep":[{"n":1},{"n":2}]},
		"status":{"conditions":[{"type":"Ready","status":"True"},{"type":"Synced","status":"False"}]}}`)
	for path, want := range map[string]string{
		".spec.size": "3", "{.spec.size}": "3", "$.spec.on": "false", ".spec.none": "", ".spec.missing.x": "", ".spec.list": "a, 1",
		".spec.deep[*].n": "1,2", ".spec.deep[-1].n": "2", ".spec.deep[7].n": "", ".spec.deep[0]": `{"n":1}`,
		`.status.conditions[?(@.type=="Ready")].status`: "True", `.status.conditions[?(@.type=='Synced')].status`: "False", ".spec.deep[": `[{"n":1},{"n":2}]`, "": js(o),
	} {
		if got := Evaluate(o, path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

func TestTrouble(t *testing.T) {
	for want, p := range map[string]string{
		"":                 `{"status":{"containerStatuses":[{"ready":false,"state":{"waiting":{"reason":"ContainerCreating"}}},{"state":{"terminated":{"reason":"Completed"}}}]}}`,
		"CrashLoopBackOff": `{"status":{"containerStatuses":[{"ready":true},{"state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}`,
		"OOMKilled":        `{"status":{"containerStatuses":[{"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"reason":"OOMKilled"}}}]}}`,
		"Error":            `{"status":{"reason":"Later","initContainerStatuses":[{"state":{"terminated":{"reason":"Error"}}}]}}`,
		"Evicted":          `{"status":{"reason":"Evicted"}}`,
		"Unschedulable":    `{"status":{"conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable"}]}}`,
	} {
		if got := Trouble(object(t, p)); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestSensitiveRules(t *testing.T) {
	for text, want := range map[string]bool{
		`{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}`:                                false,
		`{"apiGroups":[""],"resources":["pods"],"verbs":["create"]}`:                             true,
		`{"apiGroups":[""],"resources":["secrets"],"verbs":["watch"]}`:                           true,
		`{"apiGroups":[""],"resources":["secrets"],"verbs":["delete"]}`:                          false,
		`{"apiGroups":[""],"resources":["pods/exec"],"verbs":["get"]}`:                           true,
		`{"apiGroups":["fluxcd.io"],"resources":["*"],"verbs":["get","list"]}`:                   false,
		`{"apiGroups":["fluxcd.io"],"resources":["*"],"verbs":["patch"]}`:                        true,
		`{"apiGroups":[""],"resources":["*"],"verbs":["get"]}`:                                   true,
		`{"apiGroups":["rbac.authorization.k8s.io"],"resources":["roles"],"verbs":["escalate"]}`: true,
		`{"nonResourceURLs":["/metrics"],"verbs":["*"]}`:                                         true,
	} {
		if got := rulesOf(k8s.Object{"rules": []any{object(t, text)}})[0].Sensitive; got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}

func TestRights(t *testing.T) {
	list := func(texts ...string) (out []any) {
		for _, s := range texts {
			out = append(out, object(t, s))
		}
		return out
	}
	r := &rights{Refused: []string{"roles"}}
	r.index(map[string][]any{
		"clusterroles": list(`{"metadata":{"name":"cluster-admin"},"rules":[{"verbs":["*"],"resources":["*"],"apiGroups":["*"]}]}`),
		"clusterrolebindings": list(`{"metadata":{"name":"everyone"},"roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}`,
			`{"metadata":{"name":"gone"},"roleRef":{"kind":"ClusterRole","name":"none"},"subjects":[{"kind":"User","name":"system:kube-proxy"}]}`),
		"rolebindings": list(`{"metadata":{"name":"b","namespace":"shop"},"roleRef":{"kind":"Role","name":"r"},"subjects":[{"kind":"ServiceAccount","name":"x"},{"kind":"User","name":"system:serviceaccount:shop:x"},{"kind":"Robot","name":"y"}]}`),
	})
	g := r.of("sa:shop/x")
	if len(g) != 2 || !g[0].Role.Unknown || g[0].Role.Missing || g[1].Via != "system:authenticated" || !g[1].admin() {
		t.Errorf("grants: %+v", g)
	}
	if g := r.of("user:system:kube-proxy"); !g[0].Role.Missing {
		t.Errorf("a role that is not there: %+v", g[0].Role)
	}
	for _, s := range r.subjects {
		// Everyone who signs in is an administrator here, and the list says so.
		if s.Key == "group:system:authenticated" && (s.System || !s.Admin) || s.Key == "sa:shop/x" && (!s.Admin || s.Bindings != 1) {
			t.Errorf("%+v", s)
		}
	}
}

func TestRowsAreCut(t *testing.T) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	for i := range mostRows + 5 {
		s.Put(t, fmt.Sprintf("/api/v1/namespaces/a/configmaps/m%04d", i), `{}`)
	}
	c := apitest.Call(t, k, "", "id", "c1")
	cl, err := k8s.Load(c, "c1")
	if err != nil {
		t.Fatal(err)
	}
	client, err := cl.Client()
	if err != nil {
		t.Fatal(err)
	}
	got, err := list(t.Context(), client, "configmap", "")
	if err != nil || len(got.Items) != mostRows || !got.Truncated || got.Items[0].Name != "m0000" {
		t.Errorf("%d rows, cut %v, %v", len(got.Items), got.Truncated, err)
	}

	// One namespace that cannot be read fails the list of all.
	s.Refuse("GET /api/v1/namespaces/b/configmaps", http.StatusForbidden)
	if _, err := across([]string{"a", "b"}, func(ns string) (rows, error) { return list(t.Context(), client, "configmap", ns) }); k8s.Code(err) != k8s.Forbidden {
		t.Errorf("half a list: %v", err)
	}
}

func TestDrainSortsPods(t *testing.T) {
	pod := func(name, more string) any {
		return object(t, `{"metadata":{"name":"`+name+`","namespace":"a"`+more+`}`)
	}
	pods := []any{
		pod("ended", `},"status":{"phase":"Failed"}`),
		pod("mirror", `,"annotations":{"kubernetes.io/config.mirror":""}}`),
		pod("agent", `,"ownerReferences":[{"kind":"DaemonSet","controller":true}]}`),
		pod("scratch", `,"ownerReferences":[{"kind":"ReplicaSet","controller":true}]},"spec":{"volumes":[{"emptyDir":{}}]}`),
		pod("alone", `,"ownerReferences":[{"kind":"ReplicaSet"}]}`),
		pod("web", `,"ownerReferences":[{"kind":"ReplicaSet","controller":true}]}`),
	}
	names := func(p []placed) string {
		var out []string
		for _, x := range p {
			out = append(out, x.Name)
		}
		return strings.Join(out, " ")
	}
	evict, d := sortPods(pods, false)
	if got := names(evict) + "|" + names(d.Volumes) + "|" + names(d.Alone); got != "web|scratch|alone" || d.Skipped != 3 {
		t.Errorf("%s, %d stay", got, d.Skipped)
	}
	if evict, d := sortPods(pods, true); names(evict) != "scratch alone web" || len(d.Volumes)+len(d.Alone) != 0 {
		t.Errorf("by force: %s", names(evict))
	}
}

// The values of a Secret are never shown, whatever the cluster leaves out of
// its answer.
func TestSecretsStayHidden(t *testing.T) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	s.Put(t, "/api/v1/namespaces/a/secrets/db", `{"data":{"password":"aHVzaA=="},"stringData":{"b":"hush"}}`) // no kind
	c := apitest.Call(t, k, "", "id", "c1")
	cl, _ := k8s.Load(c, "c1")
	client, _ := cl.Client()
	d, err := read(t.Context(), client, "secret", "a", "db")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "aHVzaA") || strings.Contains(string(raw), "hush") || !strings.Contains(string(raw), "4 B") {
		t.Errorf("%s", raw)
	}
	if !slices.Contains(s.Calls(), "GET /api/v1/namespaces/a/secrets/db") {
		t.Error("nothing was read")
	}
}
