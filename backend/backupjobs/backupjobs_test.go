package backupjobs

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// same compares two values as JSON.
func same(t *testing.T, what string, got any, want json.RawMessage) {
	t.Helper()
	var a, b any
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(raw, &a) != nil || json.Unmarshal(want, &b) != nil || !reflect.DeepEqual(a, b) {
		t.Errorf("%s:\n got %s\nwant %s", what, raw, want)
	}
}

// TestNode compares the readers of logs and commands with what Node made of the
// same text. The file comes from vzdumpLog.ts and vzdumpCommandLine.ts, with
// the logs of real tasks among their tests.
func TestNode(t *testing.T) {
	raw, err := os.ReadFile("testdata/node.json")
	if err != nil {
		t.Fatal(err)
	}
	var node struct {
		Logs []struct {
			Name    string
			Lines   []logLine
			Options struct {
				TaskStart  int64
				Running    bool
				ExitStatus string
				Offset     *int64 `json:"utcOffsetSec"`
			}
			Want json.RawMessage
		}
		Commands []struct {
			Line string
			Want json.RawMessage
		}
		Jobs []struct {
			Job  row
			Want json.RawMessage
		}
		Zones []struct {
			Zone string
			At   int64
			Want *int64
		}
	}
	if err := json.Unmarshal(raw, &node); err != nil {
		t.Fatal(err)
	}
	for _, l := range node.Logs {
		o := l.Options
		same(t, l.Name, parseLog(l.Lines, logOptions{o.TaskStart, o.Running, o.ExitStatus, o.Offset}), l.Want)
	}
	// Node has null where Go has no name.
	named := func(want json.RawMessage) json.RawMessage {
		return json.RawMessage(strings.NewReplacer(`"pool": null`, `"pool": ""`, `"node": null`, `"node": ""`).Replace(string(want)))
	}
	for _, c := range node.Commands {
		same(t, c.Line, parseCommand(c.Line), named(c.Want))
	}
	for _, j := range node.Jobs {
		same(t, "a job", ofJob(j.Job), named(j.Want))
	}
	for _, z := range node.Zones {
		if got, known := zoneOffset(z.Zone, z.At); known != (z.Want != nil) || known && got != *z.Want {
			t.Errorf("%s at %d: %d", z.Zone, z.At, got)
		}
	}
}

func TestShellSplit(t *testing.T) {
	for line, want := range map[string][]string{
		"":                       nil,
		"a  b\tc":                {"a", "b", "c"},
		`'a b' "c d" ''`:         {"a b", "c d", ""},
		`'it'"'"'s' x"\""y a\ b`: {"it's", `x"y`, "a b"},
		`'a\b' c\`:               {`a\b`, `c\`},
	} {
		if got := shellSplit(line); !slices.Equal(got, want) {
			t.Errorf("%s: %q", line, got)
		}
	}
}

func TestPlan(t *testing.T) {
	at, online := map[int]string{1: "a", 2: "b", 3: "a", 4: "off"}, []string{"a", "b"}
	for _, tt := range []struct {
		name    string
		job     row
		want    string
		missing []int
	}{
		{"a node", row{"node": "b", "vmid": "1,9"}, "b vmid=1%2C9", nil},
		{"a node and all", row{"node": "off", "all": 1.0, "exclude": "1"}, "off all=1&exclude=1", nil},
		{"a node and a pool", row{"node": "a", "pool": "p"}, "a pool=p", nil},
		{"all", row{"all": 1.0}, "a all=1|b all=1", nil},
		{"some", row{"vmid": "2, 1,3,4,5"}, "b vmid=2|a vmid=1%2C3", []int{4, 5}},
		{"a pool", row{"pool": "p"}, "a vmid=3|b vmid=2", nil},
		{"nothing", row{}, "", nil},
	} {
		parts, missing := plan(tt.job, at, online, []int{3, 2})
		var got []string
		for _, d := range parts {
			got = append(got, d.node+" "+d.selection.Encode())
		}
		if strings.Join(got, "|") != tt.want || !slices.Equal(missing, tt.missing) {
			t.Errorf("%s: %q, missing %v", tt.name, got, missing)
		}
	}
	if n := reached([]dispatch{{vmids: []int{1, 2}}, {vmids: []int{2}}}, nil); n != 2 {
		t.Error(n)
	}
	if n := reached([]dispatch{{}}, []int{1, 2, 3}); n != 3 {
		t.Error(n)
	}
	if n := reached([]dispatch{{}}, nil); n != 1 {
		t.Error(n)
	}
}

func TestRunMatchesItsJob(t *testing.T) {
	j := row{"id": "x", "vmid": "1,2", "storage": "s", "script": "/x", "mailnotification": "always", "starttime": "01:00", "exclude-path": []any{"/a", "/b"}, "prune-backups": row{"keep-last": 3.0}, "remove": false}
	line := startMarker + "vzdump 1 --node a"
	for _, field := range replayed(j) {
		line += " --" + field[0] + " '" + field[1] + "'"
	}
	if strings.Contains(line, "script") || strings.Contains(line, "mailnotification") || strings.Contains(line, "starttime") {
		t.Error(line)
	}
	task := parseCommand(line)
	if !ofJob(j).started(task) {
		t.Error("a run by hand does not match its job:", line)
	}
	j["vmid"] = "2"
	if ofJob(j).started(task) {
		t.Error("a job took a task with another guest")
	}
	j["vmid"], j["node"] = "1", "b"
	if ofJob(j).started(task) {
		t.Error("a job took a task of another node")
	}
}

func TestSelection(t *testing.T) {
	for _, tt := range []struct {
		body   loose.Object
		stored row
		vmids  []string
		named  bool
	}{
		{loose.Object{"selectionMode": "all", "vmids": []any{"1"}}, nil, nil, false},
		{loose.Object{"selectionMode": "pool"}, row{"vmid": "1"}, nil, false},
		{loose.Object{"selectionMode": "include", "vmids": []any{" 1", 2.0, ""}}, row{"all": 1.0}, []string{"1", "2"}, true},
		{loose.Object{"selectionMode": "include", "vmids": []any{"1,2"}}, nil, []string{"1,2"}, true},
		{loose.Object{"vmids": "1"}, row{"vmid": "3, 4"}, []string{"3", "4"}, true},
		{loose.Object{"selectionMode": "include", "vmids": 1.0}, row{"vmid": "9"}, nil, true}, // a number is never sent
		{loose.Object{"vmids": 1.0}, nil, nil, true},
		{loose.Object{}, row{"vmid": 1.0}, []string{"1"}, true}, // Proxmox may list one guest so
		{loose.Object{}, row{"all": "1"}, nil, false},
		{loose.Object{}, row{"pool": "p"}, nil, false},
		{loose.Object{}, nil, nil, true},
	} {
		vmids, named := selection(tt.body, tt.stored)
		if !slices.Equal(vmids, tt.vmids) || named != tt.named {
			t.Errorf("%v on %v: %v %v", tt.body, tt.stored, vmids, named)
		}
	}
}

// TestPlaces checks that a tenant cannot name a foreign place in another form
// than a text, because the text of it is what Proxmox gets.
func TestPlaces(t *testing.T) {
	v := view{masked: true, pools: tenant.NewSet("mine"), part: &tenant.Cluster{Nodes: tenant.NewSet("a"), Writable: tenant.NewSet("s"), Namespaces: tenant.NewSet("n")}}
	for _, tt := range []struct {
		body loose.Object
		ok   bool
	}{
		{loose.Object{}, true},
		{loose.Object{"storage": "s", "node": "a", "fleecing": true, "fleecingStorage": "s", "namespace": "n"}, true},
		{loose.Object{"node": nil, "fleecingStorage": "x"}, true},
		{loose.Object{"storage": "x"}, false},
		{loose.Object{"storage": []any{"x"}}, false},
		{loose.Object{"storage": map[string]any{}}, false},
		{loose.Object{"node": []any{"b"}}, false},
		{loose.Object{"fleecing": 1.0, "fleecingStorage": []any{"x"}}, false},
		{loose.Object{"fleecing": 1.0, "fleecingStorage": "s,storage=x"}, false},
		{loose.Object{"namespace": "x"}, false},
	} {
		if err := v.checkPlaces(tt.body); (err == nil) != tt.ok {
			t.Errorf("%v: %v", tt.body, err)
		}
	}
	for _, tt := range []struct {
		body loose.Object
		ok   bool
	}{
		{loose.Object{"selectionMode": "pool", "pool": "mine"}, true},
		{loose.Object{"selectionMode": "pool", "pool": []any{"theirs"}}, false},
		{loose.Object{"selectionMode": "pool"}, false},
		{loose.Object{"selectionMode": "all", "pool": "mine"}, false},
		{loose.Object{"pool": "mine"}, false},
	} {
		if err := v.checkSelection(tt.body); (err == nil) != tt.ok {
			t.Errorf("%v: %v", tt.body, err)
		}
	}
	for _, tt := range []struct {
		job row
		ok  bool
	}{{row{"pool": "mine"}, true}, {row{"pool": "theirs"}, false}, {row{"all": 1.0}, false}, {nil, false}} {
		if v.owns(tt.job) != tt.ok {
			t.Error(tt.job)
		}
	}
}

func TestRetention(t *testing.T) {
	for _, tt := range []struct {
		maxfiles, prune any
		want            string
	}{
		{nil, nil, ""}, {0.0, nil, ""}, {-1.0, nil, ""}, {"x", nil, ""}, {"4x", nil, "keep-last=4"}, {4.0, "keep-daily=7", "keep-daily=7,keep-last=4"},
		{4.0, "keep-last=1,, keep-daily=7", "keep-last=4,keep-daily=7"}, {4.0, row{"keep-last": "1", "keep-daily": 7.0}, "keep-daily=7,keep-last=4"},
	} {
		if got := withKeepLast(tt.maxfiles, tt.prune); got != tt.want {
			t.Errorf("%v on %v: %q", tt.maxfiles, tt.prune, got)
		}
	}
	for _, tt := range []struct {
		prune any
		want  float64
		ok    bool
	}{{"keep-daily=1,keep-last=30", 30, true}, {"keep-daily=1", 0, false}, {row{"keep-last": "3"}, 3, true}, {row{"keep-last": "x"}, 0, false}, {nil, 0, false}} {
		if got, ok := keepLast(tt.prune); got != tt.want || ok != tt.ok {
			t.Errorf("%v: %v %v", tt.prune, got, ok)
		}
	}
}

func TestWithGuest(t *testing.T) {
	// Proxmox may list a single guest as a number, which must not be lost.
	set, _, reason := WithGuest(row{"vmid": 1.0}, "2", "a")
	if set["vmid"] != "1,2" || reason != "" {
		t.Error(set, reason)
	}
}

func TestAbsent(t *testing.T) {
	for text, want := range map[string]bool{
		"PVE 500 /cluster/backup/x: Job 'x' Not Found": true, "PVE 500 /cluster/backup/not found 404: broken": false,
	} {
		if got := absent(&proxmox.StatusError{Status: 500, Message: text}); got != want {
			t.Error(text)
		}
	}
	if !absent(&proxmox.StatusError{Status: 404}) || absent(nil) || absent(&proxmox.ConnError{Message: "not found"}) {
		t.Error("only an answer of Proxmox says that something is missing")
	}
}

func did(node, upid string, start int64, status, command string, guests ...result) facts {
	f := facts{task: taskRow{UPID: upid, Node: node, Start: start, Status: status}, command: parseCommand(startMarker + "vzdump " + command)}
	if status != "RUNNING" {
		f.task.End = new(start + 10)
	}
	if guests != nil {
		f.log = &summary{guests: guests}
	}
	return f
}

func TestOverview(t *testing.T) {
	prune := "prune"
	p := &past{jobs: []row{{"id": "b", "vmid": "1,2", "storage": "s"}, {"id": "a", "vmid": "1", "storage": "s"}, {"id": "p", "pool": "mine", "storage": "q"}}, tasks: []facts{
		did("n1", "u1", 1000, "OK", "2 --storage s --quiet 1"),
		did("n2", "u2", 1599, "WARNINGS: 1", "2 --storage s --quiet 1"),
		did("n1", "u3", 1599, "OK", "2 --storage s"), // the node has a task in the run
		did("n3", "u4", 2200, "job errors", "1 --storage s", result{VMID: 1, Status: postStepFailed, Step: &prune}),
		did("n3", "u5", 5000, "RUNNING", "--pool mine --storage q --quiet 1", result{VMID: 1, Status: running}),
		did("n3", "u6", 6000, "job errors", "--all 1 --storage q", result{VMID: 1, Status: ok}, result{VMID: 9, Status: failed}),
		did("n3", "u7", 7000, "RUNNING", "--all 1 --storage q", result{VMID: 1, Status: running}),
		{task: taskRow{UPID: "u8", Node: "n3", Start: 8000, End: new(int64(8001)), Status: "OK"}},
	}}
	o := p.overview(nil)
	short := func(r runs) (out []string) {
		for _, r := range r.Runs {
			ids := []string{}
			for _, task := range r.Tasks {
				ids = append(ids, task.UPID)
			}
			out = append(out, strings.Join(ids, "+")+" "+r.Origin+" "+r.Status+strings.Join(r.Shared, ","))
		}
		return out
	}
	for i, want := range [][]string{{"u3 manual ok", "u1+u2 scheduled warning"}, {"u4 manual post_step_failedb"}, {"u5 scheduled running"}} {
		if got := short(o.Jobs[i].runs); !slices.Equal(got, want) {
			t.Errorf("job %s: %q", o.Jobs[i].ID, got)
		}
	}
	if got := short(o.Manual); !slices.Equal(got, []string{"u8 manual ok", "u7 manual running", "u6 manual partial"}) {
		t.Errorf("%q", got)
	}
	if !o.Manual.Runs[0].Tasks[0].NoLog || o.Jobs[1].Runs[0].Detail.Step != "prune" {
		t.Error(o.Manual.Runs[0], o.Jobs[1].Runs[0])
	}

	// A tenant with guest 1 sees its pool job, and no task with a guest of
	// others or one that can still come to them.
	v := view{masked: true, pools: tenant.NewSet("mine"), part: &tenant.Cluster{Nodes: tenant.NewSet("n3")}}
	mine := theirs{v.pools, map[int]string{1: "mine", 2: "theirs"}}
	got := mine.overview(p, v)
	if len(got.Jobs) != 1 || !slices.Equal(short(got.Jobs[0].runs), []string{"u5 scheduled running"}) || got.Manual.Last != nil {
		t.Errorf("%+v", got)
	}
	if !got.has("n3", "u5") || got.has("n3", "u4") || got.has("n1", "u5") || got.has("n3", "u7") {
		t.Error("a tenant can open the wrong tasks")
	}

	// It hears that something is missing, but neither what nor where.
	says := func(what string, hidden, unread bool, change func(*past)) {
		t.Helper()
		now := *p
		now.tasks = slices.Clone(p.tasks)
		change(&now)
		got := mine.overview(&now, v)
		if got.Jobs[0].Hidden != hidden || got.Unread != unread || len(got.Unreachable)+len(got.Truncated) != 0 || !slices.Equal(short(got.Jobs[0].runs), []string{"u5 scheduled running"}) {
			t.Errorf("%s: %+v", what, got)
		}
	}
	run := func(node, command string) func(*past) {
		return func(p *past) { p.tasks = append(p.tasks, did(node, "u9", 9000, "OK", command)) }
	}
	says("nothing is missing", false, false, func(*past) {})
	says("a run with a guest that is gone", true, false, run("n3", "1 7 --storage q --quiet 1"))
	says("a run of the pool in which nobody is left", true, false, run("n3", "--pool mine --storage q --quiet 1"))
	says("a run with the options of the job for guests of others", false, false, run("n3", "2 --storage q"))
	says("a run of another job", false, false, run("n3", "1 7 --storage other"))
	says("a node of the tenant that does not answer", false, true, func(p *past) { p.unreachable = []string{"n3"} })
	says("a node of the tenant with too many tasks", false, true, func(p *past) { p.truncated = []string{"n3"} })
	says("a node of others", false, false, func(p *past) { p.unreachable, p.truncated = []string{"n1"}, []string{"n2"} })
	says("a task whose log cannot be read", false, true, func(p *past) { p.tasks = append(p.tasks, facts{task: taskRow{UPID: "u9", Node: "n3"}, unread: true}) })
	says("a log of others", false, false, func(p *past) { p.tasks = append(p.tasks, facts{task: taskRow{UPID: "u9", Node: "n1"}, unread: true}) })
	if all := p.overview(nil); all.Unread || all.Jobs[2].Hidden {
		t.Error("whoever sees everything misses nothing")
	}
}

func TestLRU(t *testing.T) {
	l := newLRU[int](2)
	l.set("a", 1)
	l.set("b", 2)
	l.get("a")
	l.set("a", 3)
	l.set("c", 4)
	_, hasB := l.get("b")
	if a, _ := l.get("a"); hasB || a != 3 || len(l.at) != 2 {
		t.Error(hasB, a, len(l.at))
	}
}

func TestWithoutHosts(t *testing.T) {
	got, err := withoutHosts(row{"node": "pve1", "text": []string{"on pve1", "pve10"}, "n": 1}, []string{"pve1"}, "node")
	if err != nil {
		t.Fatal(err)
	}
	same(t, "hidden", got, json.RawMessage(`{"node": "pve1", "text": ["on (host)", "pve10"], "n": 1}`))
}
