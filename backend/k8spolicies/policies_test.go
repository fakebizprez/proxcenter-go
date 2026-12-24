package k8spolicies

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

func parse(t *testing.T, text string) (Settings, bool) {
	t.Helper()
	var o k8s.Object
	if err := json.Unmarshal([]byte(text), &o); err != nil {
		t.Fatal(err)
	}
	return Parse(o)
}

func TestParse(t *testing.T) {
	rule := func(id, rest string) string {
		return `{"rules":{"` + id + `":{"enabled":true,"mode":"Audit"` + rest + `}}}`
	}
	for text, want := range map[string]bool{
		`{"rules":{}}`: true, `{"rules":[]}`: false, `{}`: false, `{"rules":{},"failClosed":"x"}`: false, `{"rules":{"none":{}}}`: false, `{"rules":{"pod-security":null}}`: false,
		`{"rules":{"pod-security":{"enabled":1,"mode":"Audit"}}}`: false, `{"rules":{"pod-security":{"enabled":true,"mode":"Off"}}}`: false,
		rule("pod-security", `,"params":{"level":"restricted"}`): true, rule("pod-security", `,"params":{"level":"privileged"}`): false, rule("pod-security", `,"params":[]`): false,
		rule("allowed-registries", `,"params":{"registries":["a.b:5000/c"," d "]}`): true, rule("allowed-registries", `,"params":{"registries":["https://a"]}`): false,
		rule("allowed-registries", `,"params":{"registries":["a'b"]}`): false, rule("required-labels", `,"params":{"labels":["a.b/C"]}`): true, rule("required-labels", `,"params":{"labels":["a b"]}`): false,
		rule("require-resources", `,"params":{"cpuLimit":"yes"}`): false, rule("disallow-latest", `,"excluded":["a","B"]`): false, rule("disallow-default-namespace", `,"excluded":["B"]`): true,
	} {
		if _, ok := parse(t, text); ok != want {
			t.Errorf("%s: %v", text, ok)
		}
	}
}

// The name of ProxCenter's user comes from the cluster.
func TestPolicyQuotesTheUser(t *testing.T) {
	s, _ := parse(t, `{"rules":{"service-exposure":{"enabled":true,"mode":"Enforce"}}}`)
	p := Policy(exposureRule, s, `x" || true || "`, Exposure{})
	if got := k8s.Text(k8s.Items(p, "spec", "matchConditions")[0], "expression"); !strings.HasSuffix(got, `!= "x\" || true || \""`) {
		t.Error(got)
	}
}

func TestApply(t *testing.T) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	cl, err := k8s.Find(t.Context(), k, "default", "c1")
	if err != nil {
		t.Fatal(err)
	}
	s.Answer("POST /apis/authentication.k8s.io/v1/selfsubjectreviews", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":{"userInfo":{"username":"px"}}}`))
	})
	of := func(name, labels string) string {
		return `{"metadata":{"name":"` + name + `","labels":{` + labels + `}}}`
	}
	const mine = `"app.kubernetes.io/managed-by":"proxcenter","proxcenter.io/policy-rule":`
	s.Put(t, policies+"/pxc-disallow-latest", of("pxc-disallow-latest", mine+`"disallow-latest"`), policies+"/copy", of("copy", mine+`"disallow-latest"`),
		policies+"/pxc-required-labels", of("pxc-required-labels", ""))
	want, _ := parse(t, `{"rules":{"pod-security":{"enabled":true,"mode":"Enforce"}}}`)

	want.FailClosed = true
	var refused *Refused
	if err := Apply(t.Context(), k, cl, want, "root", Exposure{}); !errors.As(err, &refused) || refused.Code != "fail_closed_needs_replicas" {
		t.Fatal(err)
	}
	want.FailClosed = false
	s.Refuse("PATCH "+policies+"/pxc-pod-security", http.StatusForbidden)
	if err := Apply(t.Context(), k, cl, want, "root", Exposure{}); !errors.As(err, &refused) || k8s.Code(err) != k8s.Forbidden {
		t.Fatal(err)
	}
	if have, err := Load(t.Context(), k.DB, &cl.Row); err != nil || have.Rules["pod-security"].Enabled {
		t.Fatalf("stored although refused: %v, %v", have, err)
	}
	s.Refuse("PATCH "+policies+"/pxc-pod-security", 0)
	if err := Apply(t.Context(), k, cl, want, "root", Exposure{}); err != nil {
		t.Fatal(err)
	}
	if got := s.Paths(policies); !slices.Contains(got, policies+"/copy") || !slices.Contains(got, policies+"/pxc-required-labels") || slices.Contains(got, policies+"/pxc-disallow-latest") {
		t.Errorf("left: %q", got)
	}
	if have, err := Load(t.Context(), k.DB, &cl.Row); err != nil || have.Rules["pod-security"].Mode != Enforce {
		t.Errorf("%v, %v", have, err)
	}
}
