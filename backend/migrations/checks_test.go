package migrations

import (
	"context"
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

func TestPlanCopies(t *testing.T) {
	a, b := copyPath{"10.0.0.1", ""}, copyPath{"10.0.0.2", "vc.lab"}
	from := func(p copyPath) *copySource { return &copySource{"esx", "vmk0", p} }
	closed := reach{Ports: map[string]bool{"902": false, "443": true}}
	silent := reach{Ports: map[string]bool{"902": true}, VCenter: &vcenterReach{Host: "vc.lab", Resolved: true}}
	name := func(id string) batchVM { return batchVM{ID: id, Name: id} }
	for _, test := range []struct {
		why      string
		p        placement
		assigned string // "vm=node", in the order of the machines
		problems []string
		infos    int
	}{
		{"the nodes take turns", placement{[]batchVM{name("1"), name("2"), name("3")}, []*copySource{from(a), from(a), from(a)}, []string{"x", "y"}, true, map[probePair]reach{{"x", a}: {OK: true}, {"y", a}: {OK: true}}}, "1=x 2=y 3=x", nil, 0},
		{"a node that does not reach it gets nothing", placement{[]batchVM{name("1"), name("2")}, []*copySource{from(a), nil}, []string{"x", "y"}, true, map[probePair]reach{{"x", a}: closed, {"y", a}: {OK: true}}}, "1=y 2=x", nil, 1},
		{"no node reaches it", placement{[]batchVM{name("1")}, []*copySource{from(a)}, []string{"x"}, true, map[probePair]reach{{"x", a}: closed}}, "1=-", []string{"No target node can reach the copy network of 1: vmk0 10.0.0.1 (host esx)"}, 0},
		{"the vCenter is to blame when every node says so", placement{[]batchVM{name("1")}, []*copySource{from(b)}, []string{"x", "y"}, true, map[probePair]reach{{"x", b}: silent, {"y", b}: silent}}, "1=-", []string{"No target node can reach the vCenter vc.lab on port 443, needed to copy 1"}, 0},
		{"a named node is told once for all machines", placement{[]batchVM{name("1"), name("2")}, []*copySource{from(a), from(a)}, []string{"x", "y"}, false, map[probePair]reach{{"x", a}: {Ports: map[string]bool{"902": false, "443": false}}}}, "1=x 2=x", []string{"x cannot reach vmk0 10.0.0.1 (host esx) on port 443 and 902"}, 0},
		{"a node that was not asked does not count as reaching it", placement{[]batchVM{name("1")}, []*copySource{from(a)}, []string{"x"}, true, nil}, "1=-", []string{"No target node can reach the copy network of 1: vmk0 10.0.0.1 (host esx)"}, 0},
	} {
		for i := range test.p.VMs {
			test.p.VMs[i].Node = test.p.Nodes[0]
		}
		plan := planCopies(test.p)
		var assigned, problems []string
		for _, vm := range test.p.VMs {
			node := "-"
			if n := plan.Assignment[vm.ID]; n != nil {
				node = *n
			}
			assigned = append(assigned, vm.ID+"="+node)
		}
		for _, p := range plan.Problems {
			switch p := p.(type) {
			case unreachable:
				problems = append(problems, p.Message)
				if len(p.VMs) != len(test.p.VMs) {
					t.Errorf("%s: machines %v", test.why, p.VMs)
				}
			case noNode:
				problems = append(problems, p.Message)
			}
		}
		if got := strings.Join(assigned, " "); got != test.assigned || !reflect.DeepEqual(problems, test.problems) || len(plan.Infos) != test.infos {
			t.Errorf("%s: %s, %q, %d infos", test.why, got, problems, len(plan.Infos))
		}
	}
}

func TestFit(t *testing.T) {
	size := func(n float64) *float64 { return &n }
	vms := []batchVM{{Node: "x", Estimate: 1}, {Node: "y", Estimate: 100}, {Node: "x", Estimate: 1}}
	sizes := []*float64{size(50), nil, size(50)}
	has := func(free float64, shared any) func(string) (storageStatus, error) {
		return func(string) (storageStatus, error) { return storageStatus{free, "dir", shared}, nil }
	}
	for _, test := range []struct {
		why                string
		read               func(string) (storageStatus, error)
		problems, warnings int
	}{
		{"room for all", has(111, nil), 0, 0},
		{"a tenth more is needed", has(109, nil), 1, 1},
		{"a shared storage takes all, and the estimate only warns", has(111, 1.0), 0, 1},
		{"a shared storage too small for what is known", has(109, true), 1, 0},
		{"a storage that cannot be read", func(string) (storageStatus, error) { return storageStatus{}, errors.New("no") }, 2, 0},
	} {
		s := fit("s", vms, sizes, test.read)
		if len(s.Problems) != test.problems || len(s.Warnings) != test.warnings || s.OK != (test.problems == 0) {
			t.Errorf("%s: %+v", test.why, s)
		}
	}
}

func TestWorkspaceIn(t *testing.T) {
	const gb = "1073741824"
	for _, test := range []struct{ output, folder string }{
		{"", ""}, {"v2v-space=/tmp," + gb + ",/tmp", ""},
		{"v2v-space=/var/tmp,5368709120,/ v2v-space=/tmp," + gb + ",/", "/var/tmp"},
		{"v2v-space=/var/tmp,5368709119,/ v2v-space=/tmp,3288334336,/tmp", "/tmp"},
		{"v2v-space=/var/tmp,5368709119,/ v2v-space=/tmp,5368709119,/", "no /var/tmp"}, // the same disk
		{"v2v-space=/var/tmp,2147483647,/ v2v-space=/tmp,9288334336,/tmp", "no /var/tmp"},
		{"v2v-space=/var/tmp,5368709120,/ v2v-space=/tmp,67108863,/tmp", "no /tmp"},
	} {
		got := ""
		if w := workspaceIn(test.output, false); w != nil {
			if got = w.Folder; !w.OK {
				got = "no " + got
			}
		}
		if got != test.folder {
			t.Errorf("%s: %q, want %q", test.output, got, test.folder)
		}
	}
}

func TestJudgeSource(t *testing.T) {
	for _, test := range []struct {
		version, library string
		blocked, warning bool
	}{
		{"", "", false, false}, {"odd", "", false, false}, {"6.4.9", "", true, false}, {"6.5", "", false, false},
		{"6.5.0", "/x/libvixDiskLib.so.8.0.3", false, true}, {"6.7", "/x/libvixDiskLib.so.8", false, false},
		{"6.10", "/x/libvixDiskLib.so.9.1", false, true}, {"7.0", "/x/libvixDiskLib.so.9.1", false, false}, {"6.5", "/x/libvixDiskLib.so.12", false, false},
	} {
		v := judgeSource(test.version, test.library)
		if blocked, warning := v != nil && v.Blocked, v != nil && v.Warning; blocked != test.blocked || warning != test.warning {
			t.Errorf("%s with %s: %+v", test.version, test.library, v)
		}
	}
}

func TestProxyOf(t *testing.T) {
	for raw, want := range map[string]proxy{
		"": {}, "https://a": {}, "http://a b": {}, "http://a/;id": {"http://a:80", "http://a:80", false}, "http://$(id)": {},
		" http://A.lab:3128/x ":      {"http://a.lab:3128", "http://a.lab:3128", false},
		"http://me:p%27$(id)@a:1":    {"http://me:p%27%24%28id%29@a:1", "http://a:1", true},
		"http://%C3%A9@[fd00::1]":    {"http://%C3%A9@[fd00::1]:80", "http://[fd00::1]:80", true},
		"http://a:80\nhttp://b:80\n": {},
	} {
		if got := proxyOf(raw); got != want {
			t.Errorf("%q: %+v, want %+v", raw, got, want)
		}
	}
	p := proxyOf("http://me:secret@a:1")
	script, input := p.exports()
	if strings.Contains(script, "secret") || input != "http://me:secret@a:1\n" {
		t.Errorf("the password is in the command: %s, %q", script, input)
	}
	if got := p.hide("curl: http://me:secret@a:1 is down"); got != "curl: http://a:1 is down" {
		t.Error(got)
	}
	out, err := exec.Command("sh", "-c", bash(script+`echo "$http_proxy $https_proxy"`)).Output()
	if err != nil || string(out) != " \n" { // without input
		t.Errorf("%q, %v", out, err)
	}
	c := exec.Command("sh", "-c", bash(script+`bash -c 'echo "$http_proxy $https_proxy"'`))
	c.Stdin = strings.NewReader(input)
	if out, err := c.Output(); err != nil || string(out) != "http://me:secret@a:1 http://me:secret@a:1\n" {
		t.Errorf("%q, %v", out, err)
	}
}

func TestScripts(t *testing.T) {
	for name, script := range map[string]string{"tools": toolScript, "backport": backportScript, "kit": kitScript, "library": libraryProbe("/it's"), "conversion": conversionProbe,
		"probe": nameProbe("vc.lab", "a") + portProbe("vc.lab", 443, "b")} {
		c := exec.Command("bash", "-n")
		c.Stdin = strings.NewReader(script)
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%s: %v: %s", name, err, out)
		}
	}
	for _, value := range []string{kitVersion, "LIB='" + kitFolder + "'", "lib/" + kitFile, "LIB_SHA=" + kitFileSum} {
		if !strings.Contains(kitScript, value) {
			t.Errorf("openvddk.sh does not have %s", value)
		}
	}
}

func TestFailureIn(t *testing.T) {
	for _, test := range []struct{ output, want string }{
		{"", "no output"}, {"W: a\n\nb  \n", "b"}, {"x\n proxcenter: one\nproxcenter: two\nproxcenter: one\n", "one two"},
		{strings.Repeat("a\n", 20), strings.TrimSpace(strings.Repeat("a\n", 12))}, {strings.Repeat("é", 2000), strings.Repeat("é", 1500)},
	} {
		if got := failureIn(nodessh.Result{Output: test.output}); got != test.want {
			t.Errorf("%.40q: %.80q", test.output, got)
		}
	}
}

func TestEachStopsInTime(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	got := each(ctx, []int{0, 1, 2, 3}, 2, func(ctx context.Context, i int) (int, error) {
		if i == 0 {
			return 7, nil
		}
		<-ctx.Done()
		return 0, ctx.Err()
	})
	if len(got) != 4 || got[0] == nil || *got[0] != 7 || got[1] != nil || got[3] != nil {
		t.Errorf("%v", got)
	}
}
