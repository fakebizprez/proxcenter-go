package k8snetwork

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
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

func TestSelector(t *testing.T) {
	labels := map[string]string{"app": "web", "tier": ""}
	for text, want := range map[string]bool{
		`{}`: true, `{"matchLabels":{"app":"web"}}`: true, `{"matchLabels":{"k8s:app":"web"}}`: true, `{"matchLabels":{"app":"db"}}`: false, `{"matchLabels":{"none":""}}`: false,
		`{"matchExpressions":[{"key":"tier","operator":"Exists"}]}`: true, `{"matchExpressions":[{"key":"app","operator":"DoesNotExist"}]}`: false,
		`{"matchExpressions":[{"key":"app","operator":"In","values":["web","db"]}]}`: true, `{"matchExpressions":[{"key":"app","operator":"NotIn","values":["web"]}]}`: false,
		`{"matchExpressions":[{"key":"none","operator":"NotIn","values":["web"]}]}`: true, `{"matchExpressions":[{"key":"none","operator":"In","values":[""]}]}`: false,
	} {
		if s := selectorOf(object(t, text)); s == nil || s.matches(labels) != want {
			t.Errorf("%s: %v, want %v", text, !want, want)
		}
	}
	for _, text := range []string{`{"matchLabels":{"a":1}}`, `{"matchExpressions":[{"key":"a","operator":"Like"}]}`, `{"matchExpressions":[{"operator":"Exists"}]}`} {
		if selectorOf(object(t, text)) != nil {
			t.Errorf("%s: taken", text)
		}
	}
	if selectorOf("text") != nil {
		t.Error("a text is taken for a selector")
	}
}

func TestDrift(t *testing.T) {
	const head, tail = `{"metadata":{"labels":{"app.kubernetes.io/managed-by":"proxcenter"}},"spec":{"podSelector":{},"policyTypes":["Ingress"],"ingress":[`, `]}}`
	names := func(values, more string) string {
		return `{"from":[{"namespaceSelector":{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"In","values":[` + values + `]}]}` + more + `}]}`
	}
	for text, want := range map[string]string{
		head + names(`"b","a"`, "") + tail:                                                        "ok",
		head + names(`"a"`, "") + tail:                                                            "changed",
		head + names(`"a","b"`, `,"podSelector":{}`) + tail:                                       "changed",
		head + names(`"a","b"`, "") + `,{"from":[]}` + tail:                                       "changed",
		strings.Replace(head, "proxcenter", "x", 1) + tail:                                        "foreign",
		strings.Replace(head+names(`"a","b"`, "")+tail, `["Ingress"]`, `["Ingress","Egress"]`, 1): "changed",
	} {
		if got := drift(object(t, text), []string{"a", "b", "a"}); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
	if got := drift(nil, nil); got != "missing" {
		t.Error(got)
	}
}

func TestPreset(t *testing.T) {
	for text, want := range map[string]string{
		`{"preset":"deny-all"}`: "proxcenter-deny-all", `{"preset":"cidr","cidr":"10.0.0.0/8"}`: "proxcenter-allow-cidr-10-0-0-0-8",
		`{"preset":"cidr","cidr":"FD00::/8","ports":[{"port":53,"protocol":"UDP"}]}`: "proxcenter-allow-cidr-fd00-8-udp53",
		`{"preset":"cidr","cidr":"::/0"}`:                                            "proxcenter-allow-cidr-0", `{}`: "invalid_preset", `{"preset":"cidr","cidr":"::ffff:10.0.0.0/104"}`: "invalid_cidr", `{"preset":"cidr","cidr":"10.0.0.1"}`: "invalid_cidr",
		`{"preset":"cidr","cidr":"10.0.0.0/8","ports":[{"port":1.5}]}`: "invalid_ports", `{"preset":"cidr","cidr":"10.0.0.0/8","ports":[{"port":"80"}]}`: "invalid_ports",
		`{"preset":"cidr","cidr":"10.0.0.0/8","ports":[{"port":80,"protocol":"SCTP"}]}`: "invalid_ports", `{"preset":"cidr","cidr":"10.0.0.0/8","ports":{}}`: "invalid_ports",
	} {
		p, got := parsePreset(object(t, text))
		if got == "" {
			if got = p.name(); !isPreset(got) {
				t.Errorf("%s could not be deleted", got)
			}
		}
		if got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
	for _, name := range []string{"proxcenter-project-isolation", "proxcenter-allow-cidr-", "proxcenter-allow-cidr-a-", "x"} {
		if isPreset(name) {
			t.Errorf("%s could be deleted", name)
		}
	}
}

func TestMessage(t *testing.T) {
	whole := putBytes(put(nil, 2, 300), 3, "text")
	if m, err := readMessage(whole); err != nil || m.number(2) != 300 || m.text(3) != "text" || m.number(9) != 0 || m.text(9) != "" {
		t.Errorf("%v, %v", m, err)
	}
	if m, err := readMessage(put(nil, 2, math.MaxUint64)); err != nil || m.number(2) != math.MaxInt64 {
		t.Errorf("%v, %v", m, err)
	}
	if m, err := readMessage(append([]byte{5<<3 | 5, 1, 2, 3, 4, 6<<3 | 1, 1, 2, 3, 4, 5, 6, 7, 8}, whole...)); err != nil || m.number(2) != 300 {
		t.Errorf("fields of a fixed size: %v, %v", m, err)
	}
	for _, b := range [][]byte{whole[:len(whole)-1], {8}, {0}, {1<<3 | 3}, {1<<3 | 5, 1}, {1<<3 | 2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1}} {
		if _, err := readMessage(b); err == nil {
			t.Errorf("%v is taken", b)
		}
	}
	// A flow whose inner message is broken is an error, not an empty flow.
	if _, _, err := flowOf(putBytes(nil, 1, putBytes(nil, 8, "\x08"))); err == nil {
		t.Error("a broken end is taken")
	}
}

func TestNames(t *testing.T) {
	for in, want := range map[string]string{"web": "pxc-web-ingress", "a.b": "pxc-a-b-ingress", strings.Repeat("x", 80): "pxc-" + strings.Repeat("x", 51) + "-ingress"} {
		if got := policyNameFor(in); got != want || len(got) > 63 {
			t.Errorf("%s: %s", in, got)
		}
	}
	got := []string{networkOf("192.0.2.1"), networkOf("2001:db8::1"), networkOf("api.example.test"), networkOf("fe80::1%eth0")}
	if want := []string{"192.0.2.1/32", "2001:db8::1/128", "", ""}; !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

// A graph keeps the busiest edges, and those with drops first.
func TestGraphLimit(t *testing.T) {
	b := builder{nodes: map[string]*node{}, edges: map[string]*edge{}}
	to := end{namespace: "a", workload: "to", workloadKind: "Deployment"}
	for i := range mostEdges + 5 {
		f := flow{from: end{namespace: "a", pod: "p" + strings.Repeat("i", i)}, to: to, protocol: "TCP", port: 1}
		b.addFlow(f)
		if i == mostEdges+4 {
			f.dropped, f.reason = true, "x"
			b.addFlow(f)
		}
	}
	g := b.finish()
	if !g.Truncated || len(g.Edges) != mostEdges || len(g.Nodes) != mostEdges+1 || g.Edges[0].Dropped != 1 || g.Edges[0].Kind != "unknown" {
		t.Errorf("%v, %d edges, %d nodes, first %+v", g.Truncated, len(g.Edges), len(g.Nodes), g.Edges[0])
	}
}
