package k8sobjects

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

func TestBaselineBreach(t *testing.T) {
	pod := func(spec string) string { return `{"kind":"Pod","spec":` + spec + `}` }
	in := func(c string) string { return pod(`{"containers":[{"name":"c",` + c + `}]}`) }
	for text, want := range map[string]string{
		`{"kind":"ConfigMap"}`: "", pod(`{}`): "", in(`"securityContext":{"privileged":false}`): "", in(`"ports":[{"hostPort":0}]`): "",
		pod(`{"hostIPC":true}`): "hostIPC", `{"kind":"Deployment","spec":{"template":{"spec":{"hostNetwork":true}}}}`: "hostNetwork",
		pod(`{"volumes":"x"}`): "unreadable volumes", pod(`{"initContainers":[{"securityContext":{"privileged":true}}]}`): "privileged container ?",
		pod(`{"ephemeralContainers":[{"name":"e","securityContext":{"procMount":"Unmasked"}}]}`): "unmasked /proc on container e",
		pod(`{"securityContext":{"seccompProfile":{"type":"Unconfined"}}}`):                       "unconfined seccomp",
		pod(`{"securityContext":{"windowsOptions":{"hostProcess":true}}}`):                         "Windows host process",
		in(`"securityContext":{"windowsOptions":{"hostProcess":true}}`):                            "Windows host process",
		in(`"securityContext":{"appArmorProfile":{"type":"Unconfined"}}`):                          "unconfined AppArmor on container c",
		in(`"securityContext":{"capabilities":{"add":["CAP_CHOWN","NET_ADMIN"]}}`):                 "capability NET_ADMIN on container c",
		in(`"securityContext":{"capabilities":{"add":"ALL"}}`):                                     "unreadable capabilities on container c",
		in(`"ports":{"hostPort":1}`):                                                               "unreadable ports on container c",
		in(`"ports":[{"hostPort":"80"}]`):                                                          "hostPort on container c",
		pod(`{"volumes":[{"name":"d","emptyDir":{}},{"hostPath":{"path":"/"}}]}`):                  "hostPath volume ?",
	} {
		if got := baselineBreach(object(t, text)); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

func TestParseObjects(t *testing.T) {
	const good = "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\n"
	for text, want := range map[string]string{
		good: "", "---\n---\n" + good: "", "": "", "- a\n": "not_an_object", "x": "not_an_object", "kind: List\nitems: [1]\n": "not_an_object",
		"apiVersion: v1\nkind: Pod\nmetadata: {name: ''}\n": "not_an_object", "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: [shop]}\n": "not_an_object",
		"a: &a [x]\nb: !!omap [a: 1]\n": "invalid_yaml", "a: {": "invalid_yaml", strings.Repeat(good+"---\n", mostDocuments+1): "too_many",
	} {
		got := ""
		if _, err := parse(text); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%.60q: %q, want %q", text, got, want)
		}
	}
}

// What a text says it is goes into the path of a call.
func TestApplyStaysOnThePath(t *testing.T) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	cl, err := k8s.Find(t.Context(), k, "default", "c1")
	if err != nil {
		t.Fatal(err)
	}
	client, err := cl.Client()
	if err != nil {
		t.Fatal(err)
	}
	s.Put(t, "/api/v1", `{"resources":[{"name":"pods","kind":"Pod","namespaced":true},{"name":"../nodes","kind":"Node"},{"name":"pods/log","kind":"PodLog"}]}`)
	s.Calls()
	for _, text := range []string{
		"apiVersion: v1/../../version\nkind: Pod\nmetadata: {name: a}", "apiVersion: 'v1?x'\nkind: Pod\nmetadata: {name: a}", "apiVersion: v1\nkind: Pod\nmetadata: {name: ..}",
		"apiVersion: v1\nkind: Pod\nmetadata: {name: a/b}", "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: ../x}", "apiVersion: v1\nkind: Node\nmetadata: {name: a}", "apiVersion: v1\nkind: PodLog\nmetadata: {name: a}",
	} {
		got, err := apply(t.Context(), client, text, job{})
		if err != nil || len(got) != 1 || got[0].Action != "failed" {
			t.Errorf("%q: %+v, %v", text, got, err)
		}
	}
	if calls := s.Calls(); slices.ContainsFunc(calls, func(c string) bool { return c != "GET /api/v1" }) {
		t.Errorf("calls: %q", calls)
	}
}

// An import may bring a kind and then an object of it.
func TestFindAKindMadeMeanwhile(t *testing.T) {
	k, s := apitest.New(t), k8stest.New(t)
	s.Register(t, k, "c1")
	cl, err := k8s.Find(t.Context(), k, "default", "c1")
	if err != nil {
		t.Fatal(err)
	}
	client, err := cl.Client()
	if err != nil {
		t.Fatal(err)
	}
	s.Put(t, "/apis/a.example/v1", `{"resources":[{"name":"olds","kind":"Old"}]}`)
	find := &k8s.Kinds{Client: client}
	if _, err := find.Find(t.Context(), "a.example/v1", "New"); !errors.Is(err, k8s.ErrNoKind) {
		t.Fatal(err)
	}
	s.Put(t, "/apis/a.example/v1", `{"resources":[{"name":"olds","kind":"Old"},{"name":"news","kind":"New"}]}`)
	if at, err := find.Find(t.Context(), "a.example/v1", "New"); err != nil || at.At("", "x") != "/apis/a.example/v1/news/x" {
		t.Fatal(at, err)
	}
}
