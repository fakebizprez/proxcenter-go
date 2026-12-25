package k8setcd

import (
	"encoding/json"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func TestSnapshotOf(t *testing.T) {
	of := func(spec, status k8s.Object) Snapshot {
		return snapshotOf(k8s.Object{"metadata": k8s.Object{"name": "a", "creationTimestamp": "made"}, "spec": spec, "status": status})
	}
	for given, want := range map[any]any{"247124k": 247124000.0, "2Ki": 2048.0, "x": nil, json.Number("5"): json.Number("5"), true: nil} {
		if got := of(nil, k8s.Object{"size": given}).Size; got != want {
			t.Errorf("the size of %v is %v, want %v", given, got, want)
		}
	}
	if s := of(nil, nil); s.Created != "made" || !s.Ready || s.Location != "local" || s.Error != nil {
		t.Errorf("%+v", s)
	}
	s := of(k8s.Object{"s3": k8s.Object{}}, k8s.Object{"creationTime": "taken", "readyToUse": false, "error": k8s.Object{"message": "full"}})
	if s.Created != "taken" || s.Ready || s.Location != "s3" || s.Error != "full" {
		t.Errorf("%+v", s)
	}
}

// The harness masks the times by which snapshots are sorted.
func TestNewestFirst(t *testing.T) {
	all := newestFirst([]Snapshot{{Name: "none"}, {Name: "b", Created: "2026-01-01T00:00:00Z"}, {Name: "a", Created: "2026-01-01T00:00:00Z"}, {Name: "new", Created: "2026-01-02T00:00:00Z"}})
	for i, want := range []string{"new", "a", "b", "none"} {
		if all[i].Name != want {
			t.Errorf("%d is %s, want %s", i, all[i].Name, want)
		}
	}
}
