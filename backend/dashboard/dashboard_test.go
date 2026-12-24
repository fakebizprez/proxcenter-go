package dashboard

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

func parse(t *testing.T, text string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOSDs(t *testing.T) {
	want := []osd{{0, true, true}, {1, false, false}}
	for _, text := range []string{
		`{"root":{"children":[{"id":-1,"children":[{"id":1,"type":"osd","status":"down","in":0},{"id":0,"status":"UP","in":"1"}]}]}}`,
		`[{"root":{"children":[{"id":0,"up":true,"reweight":0.5},{"id":1}]}}]`,
		`[{"id":-1,"children":[{"id":1,"reweight":0},{"id":"0","type":"osd","up":1,"in":true}]}]`,
		`[{"id":1},{"id":0,"up":"1","in":1},{"id":-3},{"id":"x"}]`,
	} {
		if got := osds(parse(t, text)); !slices.Equal(got, want) {
			t.Errorf("%s: got %v", text, got)
		}
	}
	for _, text := range []string{`null`, `[]`, `"x"`, `{"root":5}`} {
		if got := osds(parse(t, text)); got == nil || len(got) > 0 {
			t.Errorf("%s: got %v", text, got)
		}
	}
}

func TestMonitorNode(t *testing.T) {
	nodes := []Row{{"node": "c", "status": "online"}, {"node": "b.example.test", "status": "online"}, {"node": "a", "status": "offline"}}
	for mons, want := range map[string]string{
		`[{"name":"c"},{"name":"b"}]`: "b.example.test", `[{"name":"a"}]`: "c", `[{"name":5}]`: "c", `null`: "c", `[{"name":"C.other"}]`: "c",
	} {
		if got := monitorNode(Row{"monmap": Row{"mons": parse(t, mons)}}, nodes); got != want {
			t.Errorf("%s: got %q, want %q", mons, got, want)
		}
	}
	if monitorNode(nil, nodes) != "" || monitorNode(Row{}, nodes[2:]) != "" {
		t.Error("a node to ask although there is none")
	}
	if nodeOf("x.one", []string{"x.two", "x"}) != "x" || nodeOf("x", []string{"x.one", "x.two"}) != "" {
		t.Error("a name that fits several nodes")
	}
}

// The stand-in for a backup server filters tasks as the real one does, which
// leaves none for the filter Node sends.
func TestServerTasks(t *testing.T) {
	task := func(kind, status string, start float64) Row {
		return Row{"worker_type": kind, "worker_id": "w", "status": status, "starttime": start}
	}
	tasks := []Row{task("backup", "OK", 9), task("backup", "no space", 9), task("backup", "old", 5), task("backup", "", 9), task("verify", "OK", 9), task("verify", "bad", 9), task("verify", "", 9)}
	for range 5 {
		tasks = append(tasks, task("garbage_collection", "stopped", 9))
	}
	b := &server{source: source{Name: "s"}, good: 3}
	b.addTasks(tasks, 5)
	if b.failed != 1 || b.verifies != 3 || b.verified != 1 || b.badVerifies != 1 || len(b.errors) != 5 {
		t.Errorf("got %+v", b)
	}
	if want := (Row{"server": "s", "type": "backup", "id": "w", "status": "no space", "time": 9.0}); !reflect.DeepEqual(b.errors[0], want) {
		t.Errorf("got %v", b.errors[0])
	}
	same := limit{80, 90}
	alerts := serverAlerts(b, 85, limits{same, same, same})
	if len(alerts) != 2 || alerts[0].Message != "PBS s: Storage high (85%)" || alerts[1].Message != "PBS s: 1 backup(s) failed (24h)" {
		t.Errorf("got %+v", alerts)
	}
}

func TestRound(t *testing.T) {
	for in, want := range map[float64]float64{1.005: 1, 1.25: 1.3, 0.05: 0.1, 99.95: 100, 0: 0} {
		if got := round1(in); got != want {
			t.Errorf("%v: got %v, want %v", in, got, want)
		}
	}
}
