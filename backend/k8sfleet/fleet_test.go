package k8sfleet

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
)

func ask(t *testing.T, k *api.Kit, user string, do func(*api.Call) error, query string) (string, error) {
	t.Helper()
	c := apitest.Call(t, k, "")
	c.Caller.UserID, c.R.URL.RawQuery = user, query
	err := do(c)
	return c.W.(*httptest.ResponseRecorder).Body.String(), err
}

func pod(name, reason string) string {
	return fmt.Sprintf(`{"metadata": {"name": %q, "namespace": "shop", "labels": {"pod-template-hash": "abc"}, "ownerReferences": [{"kind": "ReplicaSet", "name": "web-abc", "controller": true}]}, "spec": {"containers": [{}]},
		"status": {"phase": "Running", "containerStatuses": [{"restartCount": 3, "state": {"waiting": {"reason": %q}}}]}}`, name, reason)
}

func TestFleet(t *testing.T) {
	k := apitest.New(t)
	east, west := k8stest.New(t), k8stest.New(t)
	east.Register(t, k, "east")
	west.Register(t, k, "west")
	down := k8stest.New(t)
	down.Register(t, k, "down")
	down.Refuse("GET /api/v1/nodes", 500)
	const ns = "/namespaces/shop/"
	east.Put(t, "/api/v1/nodes/n1", `{"metadata": {"name": "n1"}, "spec": {"unschedulable": true}, "status": {"conditions": [{"type": "Ready", "status": "True"}, {"type": "DiskPressure", "status": "True"}]}}`,
		"/api/v1/nodes/n2", `{"metadata": {"name": "n2"}}`,
		"/apis/apps/v1"+ns+"deployments/web", `{"metadata": {"name": "web", "namespace": "shop"}, "spec": {"replicas": 2}, "status": {"readyReplicas": 0}}`,
		"/apis/apps/v1"+ns+"deployments/off", `{"metadata": {"name": "off", "namespace": "shop"}, "spec": {"replicas": 0}}`,
		"/api/v1"+ns+"pods/web-abc-1", pod("web-abc-1", "CrashLoopBackOff"), "/api/v1"+ns+"pods/web-abc-2", pod("web-abc-2", "CrashLoopBackOff"), "/api/v1"+ns+"pods/web-abc-3", pod("web-abc-3", "ErrImagePull"),
		"/api/v1"+ns+"pods/done", `{"metadata": {"name": "done", "namespace": "shop"}, "status": {"phase": "Succeeded"}}`,
		"/api/v1"+ns+"persistentvolumeclaims/data", `{"metadata": {"name": "data", "namespace": "shop"}, "spec": {"storageClassName": "fast"}, "status": {"phase": "Pending"}}`,
		"/api/v1"+ns+"secrets/web-key", `{"metadata": {"name": "web-key", "namespace": "shop"}}`)
	west.Put(t, "/api/v1/nodes/w1", `{"metadata": {"name": "w1"}, "status": {"conditions": [{"type": "Ready", "status": "True"}]}}`,
		"/api/v1"+ns+"services/web", `{"metadata": {"name": "web", "namespace": "shop"}, "spec": {"type": "ClusterIP"}}`)
	k8stest.Person(t, k, "all", "k8s.view")
	k8stest.Person(t, k, "none", "vm.view")
	k8stest.Person(t, k, "west", "k8s.view")
	apitest.Exec(t, k, `UPDATE rbac_user_roles SET scope_type = 'k8s_cluster', scope_target = 'west' WHERE user_id = 'west'`)

	body, err := ask(t, k, "all", show, "")
	if err != nil {
		t.Fatal(err)
	}
	var a struct {
		Data struct {
			Clusters []summary
			Problems []Problem
		}
	}
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range a.Data.Problems {
		got = append(got, fmt.Sprintf("%s %s %s %s %s %d", p.ClusterName, p.Severity, p.Reason, p.Kind, p.Name, p.Pods))
	}
	want := []string{"east critical nodeNotReady node n2 0", "east critical crashLoop deployment web 2", "east critical workloadDown deployment web 0", "east critical imagePull pod web-abc-3 1",
		"east warning nodeCordoned node n1 0", "east warning nodePressure node n1 0", "east warning pvcPending pvc data 0"}
	if !slices.Equal(got, want) {
		t.Errorf("the problems are\n%s", strings.Join(got, "\n"))
	}
	if c := a.Data.Clusters; len(c) != 3 || c[0].Name != "down" || c[0].Error == nil || c[1].Critical != 4 || c[1].Warning != 3 || c[1].Counts["pod"] != 4 || c[2].Error != nil || c[2].Critical != 0 {
		t.Errorf("the clusters are %+v", c)
	}

	if changed := append(east.Changes(), west.Changes()...); len(changed) != 0 {
		t.Errorf("looking changed something: %v", changed)
	}
	for _, c := range []struct{ user, query, want string }{
		{"all", "q=WEB", `"objects":[{"clusterId":"east","clusterName":"east","kind":"deployment","namespace":"shop","name":"web","status":"0/2"},{"clusterId":"west"`},
		{"all", "q=web&kind=service", `[{"clusterId":"west","clusterName":"west","kind":"service","namespace":"shop","name":"web","status":"ClusterIP"}]`},
		{"all", "q=web&limit=1", `"more":true`},
		{"all", "q=web-key", `"objects":[]`},
		{"all", "q=web", `"incomplete":["down"]`},
		{"west", "q=web", `{"data":{"incomplete":[],"more":false,"objects":[{"clusterId":"west"`},
	} {
		if body, err := ask(t, k, c.user, search, c.query); err != nil || !strings.Contains(body, c.want) {
			t.Errorf("%s of %s: %v %s", c.query, c.user, err, body)
		}
	}
	if again := east.Calls(); len(again) != 0 {
		t.Errorf("it asked the clusters again: %v", again)
	}
	if body, err := ask(t, k, "west", show, ""); err != nil || strings.Contains(body, "east") {
		t.Errorf("someone with one cluster sees %s, %v", body, err)
	}
	for query, code := range map[string]string{"q=a": "invalid_query", "q=web&limit=0": "invalid_limit", "q=web&limit=201": "invalid_limit", "q=web&kind=secret": "invalid_kind"} {
		if _, err := ask(t, k, "all", search, query); err == nil || err.Error() != code {
			t.Errorf("%s: %v", query, err)
		}
	}
	for _, do := range []func(*api.Call) error{show, search} {
		if _, err := ask(t, k, "none", do, "q=web"); err == nil || !strings.Contains(err.Error(), "Permission denied: k8s.view") {
			t.Errorf("without the right: %v", err)
		}
	}
}
