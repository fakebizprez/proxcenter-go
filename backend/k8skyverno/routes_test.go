package k8skyverno

import (
	"encoding/json"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func TestTimesOfViolations(t *testing.T) {
	report := k8s.Object{"metadata": k8s.Object{"namespace": "a"}, "scope": k8s.Object{"kind": "Pod", "name": "p"}, "results": []any{
		k8s.Object{"result": "fail", "policy": "pxc-disallow-latest", "timestamp": k8s.Object{"seconds": json.Number("1767323045")}},
		k8s.Object{"result": "warn", "policy": "pxc-none", "timestamp": k8s.Object{"seconds": "x"}},
		k8s.Object{"result": "skip"},
	}}
	got := violationsOf(report)
	if len(got) != 2 {
		t.Fatalf("%+v", got)
	}
	if at := got[0].At; at == nil || at.UTC().Format("2006-01-02T15:04:05") != "2026-01-02T03:04:05" || got[1].At != nil {
		t.Errorf("%v, %v", at, got[1].At)
	}
	if got[0].Rule == nil || *got[0].Rule != "disallow-latest" || got[1].Rule != nil || got[0].Namespace != "a" {
		t.Errorf("%+v", got)
	}
	if n := (view{Violations: append(got, got[0])}).byRule(); len(n) != 1 || n["disallow-latest"] != 1 {
		t.Errorf("%v", n)
	}
}
