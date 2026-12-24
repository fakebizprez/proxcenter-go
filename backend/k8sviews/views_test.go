package k8sviews

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func object(t *testing.T, text string) k8s.Object {
	t.Helper()
	v, err := k8s.ParseYAML(text)
	if err != nil {
		t.Fatal(err)
	}
	return k8s.Map(v[0])
}

// The harness masks times, so what they are is tested here.
func TestEventTimes(t *testing.T) {
	for text, want := range map[string][2]string{
		`{"lastTimestamp":"2026-01-02T03:04:05Z","firstTimestamp":"2026-01-01T00:00:00Z"}`:                                      {"2026-01-02T03:04:05Z", "2026-01-01T00:00:00Z"},
		`{"eventTime":"2026-01-02T03:04:05.123456Z","lastTimestamp":null}`:                                                      {"2026-01-02T03:04:05Z", ""},
		`{"metadata":{"creationTimestamp":"2026-01-02T03:04:05Z"}}`:                                                             {"2026-01-02T03:04:05Z", ""},
		`{"lastTimestamp":"2026-01-02T03:04:05Z","firstTimestamp":"2026-01-02T03:04:05Z","eventTime":"2025-01-01T00:00:00.0Z"}`: {"2026-01-02T03:04:05Z", ""},
	} {
		if h := eventEntry(object(t, text)); h.At != want[0] || h.First != want[1] {
			t.Errorf("%s: at %q, first %q", text, h.At, h.First)
		}
	}
}

func TestRevisionTime(t *testing.T) {
	const fields = `"managedFields":[{"time":"2026-01-03T00:00:00Z"},{"time":"2026-01-05T00:00:00Z"},{}]`
	for text, want := range map[string]string{
		`{"metadata":{"creationTimestamp":"2026-01-01T00:00:00Z",` + fields + `}}`:                                                                       "2026-01-01T00:00:00Z",
		`{"metadata":{"creationTimestamp":"2026-01-01T00:00:00Z","annotations":{"deployment.kubernetes.io/revision-history":"2"},` + fields + `}}`:       "2026-01-05T00:00:00Z",
		`{"metadata":{"creationTimestamp":"2026-01-01T00:00:00Z","annotations":{"deployment.kubernetes.io/revision-history":"2"},"managedFields":[{}]}}`: "2026-01-01T00:00:00Z",
	} {
		if got := revisionTime(object(t, text)); got != want {
			t.Errorf("%s: %s", text, got)
		}
	}
}

func TestMerge(t *testing.T) {
	since := time.Date(2026, 1, 1, 0, 0, 0, 500e6, time.UTC)
	all := []happened{{At: "2025-12-31T23:59:59Z", Name: "old"}, {At: "2026-01-01T00:00:00Z", Name: "same second"}, {Name: "no time"}}
	for range maxEntries {
		all = append(all, happened{At: "2026-01-02T00:00:00Z", Name: "new", Namespace: "a"})
	}
	got, more := merge(all, "", since)
	if len(got) != maxEntries || !more || got[0].Name != "new" {
		t.Errorf("%d entries, more %v", len(got), more)
	}
	if got, more = merge(got[:3], "b", since); len(got) != 0 || more {
		t.Errorf("another namespace: %v", got)
	}
}

func TestSubject(t *testing.T) {
	attribute := func(oid asn1.ObjectIdentifier, value string) any {
		return struct {
			Type  asn1.ObjectIdentifier
			Value string `asn1:"utf8"`
		}{oid, value}
	}
	type set []any
	one, err := asn1.MarshalWithParams(set{attribute(asn1.ObjectIdentifier{2, 5, 4, 10}, "A, B"), attribute(asn1.ObjectIdentifier{2, 5, 4, 11}, "Ops")}, "set")
	if err != nil {
		t.Fatal(err)
	}
	two, err := asn1.MarshalWithParams(set{attribute(asn1.ObjectIdentifier{2, 5, 4, 3}, "kube")}, "set")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := asn1.Marshal([]asn1.RawValue{{FullBytes: one}, {FullBytes: two}})
	if err != nil {
		t.Fatal(err)
	}
	if got := subject(&x509.Certificate{RawSubject: raw}); got != `OU=Ops + O=A\, B, CN=kube` {
		t.Error(got)
	}
}

// People often put a password into the address of a repository.
func TestGitOpsHidesPasswords(t *testing.T) {
	const address = "https://bot:hunter2@git.example.test/shop.git"
	condition := `"conditions":[{"type":"ComparisonError","status":"True","message":"cannot read ` + address + `"},{"type":"Ready","status":"False","message":"cannot read ` + address + `"}]`
	objects := map[string][]any{
		"Application":    {object(t, `{"metadata":{"name":"a","namespace":"n"},"spec":{"source":{"repoURL":"`+address+`"}},"status":{`+condition+`,"operationState":{"phase":"Failed","message":"`+address+`"}}}`)},
		"ApplicationSet": {object(t, `{"metadata":{"name":"b","namespace":"n"},"spec":{"template":{"spec":{"sources":[{"repoURL":"`+address+`"}]}}}}`)},
		"AppProject":     {object(t, `{"metadata":{"name":"c","namespace":"n"},"spec":{"sourceRepos":["`+address+`"]}}`)},
		"GitRepository":  {object(t, `{"metadata":{"name":"d","namespace":"n"},"spec":{"url":"`+address+`"},"status":{`+condition+`}}`)},
		"Kustomization":  {object(t, `{"metadata":{"name":"e","namespace":"n"},"spec":{"sourceRef":{"kind":"GitRepository","name":"d"}}}`)},
	}
	for _, kind := range gitKinds {
		for _, o := range objects[kind.name] {
			raw, err := json.Marshal(gitDetailOf(kind, o, objects))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "hunter2") || !strings.Contains(string(raw), "git.example.test") {
				t.Errorf("%s: %s", kind.name, raw)
			}
		}
	}
}

func TestShortRevision(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef01234567"
	for in, want := range map[string]string{"main@sha1:" + hash: "main@0123456", "sha256:" + hash: "0123456", hash: "0123456", "v1.2": "v1.2", "main": "main", "": ""} {
		if got := short(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
