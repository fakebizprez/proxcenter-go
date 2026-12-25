package firewall

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

func TestReadDraft(t *testing.T) {
	const (
		cluster = `"scope":{"kind":"cluster"}`
		guest   = `"scope":{"kind":"guest","node":"pve1","vmType":"qemu","vmid":100}`
	)
	op := func(kind, rest string) string { return `{"ops":[{"kind":"` + kind + `",` + rest + `}]}` }
	add := func(rule string) string { return op("rule.add", cluster+`,"index":0,"rule":`+rule) }
	for body, want := range map[string]string{
		`{`:                          "ops must be a list",
		`[]`:                         "ops must be a list",
		`{"ops":[]}`:                 "nothing to publish",
		`{"ops":[1]}`:                "operation 1: an operation must be an object",
		op("x", cluster):             "operation 1: unknown operation kind",
		op("rule.add", `"scope":[]`): "operation 1: scope must be an object",
		op("rule.add", `"scope":{"kind":"host","node":"../x"}`):                                                            "operation 1: scope.node is not a node name",
		op("rule.add", `"scope":{"kind":"zone","node":"pve1"}`):                                                            "operation 1: scope.kind must be cluster, host or guest",
		op("rule.add", `"scope":{"kind":"guest","node":"pve1","vmType":"vz","vmid":100}`):                                  "operation 1: scope.vmType must be qemu or lxc",
		op("rule.add", `"scope":{"kind":"guest","node":"pve1","vmType":"qemu","vmid":"100"}`):                              "operation 1: scope.vmid is not a guest id",
		op("rule.add", cluster+`,"index":-1`):                                                                              "operation 1: rule.add needs an index",
		op("rule.edit", cluster+`,"pos":1.5`):                                                                              "operation 1: rule.edit needs a pos",
		op("rule.edit", cluster+`,"pos":1,"patch":{}`):                                                                     "operation 1: rule.edit has nothing to change",
		op("rule.edit", cluster+`,"pos":1,"patch":{"type":"in"}`):                                                          "operation 1: rule.action is missing",
		op("rule.move", cluster+`,"pos":1,"to":1`):                                                                         "operation 1: rule.move needs another position to go to",
		op("rule.delete", cluster+`,"pos":1,"expect":{"comment":5}`):                                                       "operation 1: expect.comment is not acceptable",
		op("guest.enable", cluster):                                                                                        "operation 1: guest.enable applies to a guest",
		op("options.set", cluster+`,"options":{}`):                                                                         "operation 1: options is empty",
		op("options.set", cluster+`,"options":{"enable":true}`):                                                            "operation 1: options.enable must be 0 or 1",
		op("options.set", cluster+`,"options":{"policy_in":"drop"}`):                                                       "operation 1: options.policy_in must be ACCEPT, DROP or REJECT",
		op("options.set", cluster+`,"options":{"log_level_in":"loud"}`):                                                    "operation 1: options.log_level_in is not a log level",
		op("options.set", cluster+`,"options":{"macfilter":1}`):                                                            "operation 1: options is empty",
		op("options.set", guest+`,"options":{"macfilter":"1"}`):                                                            "operation 1: options.macfilter must be 0 or 1",
		op("options.set", guest+`,"options":{"nosmurfs":1}`):                                                               "operation 1: options is empty",
		add(`{"type":"in","action":"LOG"}`):                                                                                "operation 1: rule.action must be ACCEPT, DROP or REJECT",
		add(`{"type":"group","action":"PCZ-web"}`):                                                                         "operation 1: the zone groups of the micro-segmentation are attached by its engine only",
		add(`{"type":"group","action":"a b"}`):                                                                             "operation 1: rule.action is not a security group name",
		add(`{"type":"in","action":"DROP","comment":"a\nb"}`):                                                              "operation 1: rule.comment is not acceptable",
		add(`{"type":"in","action":"DROP","source":"` + strings.Repeat("é", 513) + `"}`):                                   "operation 1: rule.source is not acceptable",
		add(`{"type":"in","action":"DROP","comment":" [pc-microseg] x"}`):                                                  "operation 1: a rule marked for the micro-segmentation engine cannot be written here",
		add(`{"type":"in","action":"DROP","comment":"\ufeff[pc-microseg]"}`):                                               "operation 1: a rule marked for the micro-segmentation engine cannot be written here",
		`{"ops":[` + strings.Repeat(`{"kind":"guest.enable",`+guest+`},`, 100) + `{"kind":"x"}]}`:                          "operation 101: scope must be an object",
		`{"ops":[` + strings.Repeat(`{"kind":"guest.enable",`+guest+`},`, 100) + `{"kind":"guest.enable",` + guest + `}]}`: "at most 200 writes per publish",
		`{"ops":[{"kind":"guest.enable",` + guest + `}],"digests":{"cluster":1}}`:                                          "digests holds a value that is not a digest",
		`{"ops":[{"kind":"guest.enable",` + guest + `}],"x":"` + strings.Repeat("x", maxDraft) + `"}`:                      "ops must be a list",
		`{"ops":[{"kind":"guest.enable",` + guest + `}]}`:                                                                  "",
		add(`{"type":"in","action":"DROP","source":"` + strings.Repeat("é", 512) + `"}`):                                   "",
	} {
		_, err := readDraft(strings.NewReader(body))
		if got := errorText(err); got != want {
			t.Errorf("%.120s: %q, want %q", body, got, want)
		}
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

const inCluster = `"scope":{"kind":"cluster"},`

func TestPublish(t *testing.T) {
	const (
		remove = `{"kind":"rule.delete",` + inCluster + `"pos":0}`
		conf   = "detected modified configuration - file changed by other user? Try again."
	)
	add := func(at string) string {
		return `{"kind":"rule.add",` + inCluster + `"index":` + at + `,"rule":{"type":"in","action":"DROP","comment":"new"}}`
	}
	for _, tt := range []struct {
		name, ops, digest string
		refuse            [2]string
		after             func(*cluster)
		status, applied   int
		code, order       string
		calls             []string // without the reads of the list
		left              string   // the digest the caller gets
	}{
		{name: "each change has the digest of the read before it", ops: remove + `,{"kind":"rule.edit",` + inCluster + `"pos":0,"patch":{"comment":"B","source":""}},{"kind":"rule.move",` + inCluster + `"pos":0,"to":1}`,
			digest: "d0", status: 200, applied: 3, order: "c B", left: "d3",
			calls: []string{"DELETE /cluster/firewall/rules/0 digest=d0", "PUT /cluster/firewall/rules/0 comment=B&delete=source&digest=d1", "PUT /cluster/firewall/rules/0 digest=d2&moveto=2"}},
		{name: "a new rule is moved to its place", ops: add("2"), status: 200, applied: 1, order: "a b new c", left: "d2",
			calls: []string{"POST /cluster/firewall/rules action=DROP&comment=new&enable=1&type=in", "PUT /cluster/firewall/rules/0 digest=d1&moveto=3"}},
		{name: "a new rule on top stays there", ops: add("0"), status: 200, applied: 1, order: "new a b c", left: "d1",
			calls: []string{"POST /cluster/firewall/rules action=DROP&comment=new&enable=1&type=in"}},
		{name: "a list that changed before", ops: remove, digest: "old", status: 409, code: "DIGEST_CONFLICT", order: "a b c", left: "old"},
		{name: "a list that changes in between", ops: remove + "," + remove, refuse: [2]string{"DELETE /cluster/firewall/rules/0", conf}, status: 409, code: "DIGEST_CONFLICT", order: "a b c", left: "",
			calls: []string{"DELETE /cluster/firewall/rules/0 digest=d0"}},
		{name: "another rule on top is not moved", ops: remove + "," + add("1"), status: 409, applied: 1, code: "NOT_OURS", order: "other new b c", left: "d1",
			after: func(c *cluster) {
				if c.edits == 2 {
					c.rules = append([]object{{"type": "in", "action": "DROP", "comment": "other"}}, c.rules...)
				}
			},
			calls: []string{"DELETE /cluster/firewall/rules/0 digest=d0", "POST /cluster/firewall/rules action=DROP&comment=new&enable=1&type=in"}},
		{name: "a move that is refused does not happen again", ops: add("1"), digest: "d0", refuse: [2]string{"PUT /cluster/firewall/rules/0", "no"}, status: 502, code: "PVE_ERROR", order: "new a b c", left: "d0",
			calls: []string{"POST /cluster/firewall/rules action=DROP&comment=new&enable=1&type=in", "PUT /cluster/firewall/rules/0 digest=d1&moveto=2"}},
		{name: "a rule that is another one", ops: `{"kind":"rule.delete",` + inCluster + `"pos":0,"expect":{"type":"in","action":"ACCEPT","comment":"b"}}`, status: 409, code: "STALE_POSITION", order: "a b c"},
		{name: "a rule that is not there", ops: `{"kind":"rule.delete",` + inCluster + `"pos":3}`, status: 409, code: "STALE_POSITION", order: "a b c"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newCluster(t, "a", "b", "c")
			c.refuse[tt.refuse[0]] = tt.refuse[1]
			if tt.after != nil {
				c.after = func() { tt.after(c) }
			}
			p := &publisher{watch: newWatch(c.Kit), running: map[string]bool{}}
			body := `{"ops":[` + tt.ops + `]`
			if tt.digest != "" {
				body += `,"digests":{"cluster":"` + tt.digest + `"}`
			}
			status, out, calls := c.call(t, provider(manage, p.publish), body+"}")
			var changes []string
			for _, call := range calls {
				if !strings.HasPrefix(call, "GET ") {
					changes = append(changes, call)
				}
			}
			failed, _ := out["failed"].(object)
			scopes, _ := out["scopes"].(object)
			left, _ := scopes["cluster"].(object)
			same(t, "status", status, tt.status)
			same(t, "applied", out["applied"], tt.applied)
			same(t, "code", field(failed, "code"), tt.code)
			same(t, "changes", changes, tt.calls)
			same(t, "order", c.order(), tt.order)
			same(t, "digest", field(left, "digest"), tt.left)
		})
	}
}

// What the engine of the micro-segmentation wrote stays as it is.
func TestPublishLeavesTheEngineAlone(t *testing.T) {
	const engine = engineMark + " web"
	for ops, want := range map[string]string{
		`{"kind":"rule.delete",` + inCluster + `"pos":0}`:                                                         "MANAGED_RULE",
		`{"kind":"rule.edit",` + inCluster + `"pos":0,"patch":{"comment":"mine"}}`:                                "MANAGED_RULE",
		`{"kind":"rule.move",` + inCluster + `"pos":1,"to":0}`:                                                    "MANAGED_RULE",
		`{"kind":"rule.move",` + inCluster + `"pos":1,"to":3}`:                                                    "MANAGED_RULE",
		`{"kind":"rule.add",` + inCluster + `"index":0,"rule":{"type":"in","action":"DROP"}}`:                     "MANAGED_RULE",
		`{"kind":"rule.add",` + inCluster + `"index":4,"rule":{"type":"in","action":"DROP"}}`:                     "MANAGED_RULE",
		`{"kind":"rule.add",` + inCluster + `"index":3,"rule":{"type":"in","action":"DROP","comment":"allowed"}}`: "",
		`{"kind":"rule.move",` + inCluster + `"pos":1,"to":2}`:                                                    "",
	} {
		c := newCluster(t, engine, "a", "b", engineMark+" observe")
		p := &publisher{watch: newWatch(c.Kit), running: map[string]bool{}}
		_, out, _ := c.call(t, provider(manage, p.publish), `{"ops":[`+ops+`]}`)
		failed, _ := out["failed"].(object)
		if got := field(failed, "code"); got != want || (want != "") != (c.edits == 0) {
			t.Errorf("%s: %q after %d changes, want %q", ops, got, c.edits, want)
		}
	}
}

func TestPublishGuest(t *testing.T) {
	const (
		scope  = `"scope":{"kind":"guest","node":"pve1","vmType":"qemu","vmid":100}`
		path   = "/nodes/pve1/qemu/100"
		enable = `{"ops":[{"kind":"guest.enable",` + scope + `}]}`
	)
	c := newCluster(t)
	c.answers[path+"/firewall/options"] = `{"digest":"o1"}`
	c.answers[path+"/config"] = `{"digest":"c1","net0":"virtio=A","net1":"virtio=B,firewall=1"}`
	p := &publisher{watch: newWatch(c.Kit), running: map[string]bool{}}
	do := provider(manage, p.publish)
	status, _, calls := c.call(t, do, enable)
	same(t, "status", status, 200)
	same(t, "enable", calls, []string{"GET " + path + "/firewall/options", "PUT " + path + "/firewall/options digest=o1&enable=1", "GET " + path + "/config", "PUT " + path + "/config digest=c1&net0=virtio%3DA%2Cfirewall%3D1"})

	c.answers[path+"/firewall/options"] = `{"digest":"o1","enable":"1"}`
	c.answers[path+"/config"] = `{"digest":"c1","net1":"virtio=B,firewall=1"}`
	_, _, calls = c.call(t, do, enable)
	same(t, "nothing to do", calls, []string{"GET " + path + "/firewall/options", "GET " + path + "/config"})

	set := func(options string) string {
		return `{"ops":[{"kind":"options.set",` + scope + `,"options":` + options + `}],"digests":{"guest:qemu/100#options":"o1"}}`
	}
	c.answers[path+"/firewall/rules"] = `[{"comment":"` + engineMark + ` web"}]`
	status, out, _ := c.call(t, do, set(`{"policy_in":"DROP"}`))
	same(t, "owned by the engine", []any{status, out["failed"].(object)["code"]}, []any{409, "MANAGED_RULE"})
	status, _, calls = c.call(t, do, set(`{"policy_out":"DROP"}`))
	same(t, "status", status, 200)
	same(t, "not owned", calls, []string{"GET " + path + "/firewall/options", "PUT " + path + "/firewall/options digest=o1&policy_out=DROP"})
	_, _, calls = c.call(t, do, set(`{"macfilter":0,"ipfilter":1}`))
	same(t, "more switches", calls, []string{"GET " + path + "/firewall/options", "PUT " + path + "/firewall/options digest=o1&ipfilter=1&macfilter=0"})
	c.answers[path+"/firewall/options"] = `{"digest":"o2"}`
	status, _, calls = c.call(t, do, set(`{"policy_out":"DROP"}`))
	same(t, "changed meanwhile", []any{status, len(calls)}, []any{409, 1})
}

// Two publications of one connection would mix their changes.
func TestPublishOneAtATime(t *testing.T) {
	c := newCluster(t, "a")
	p := &publisher{watch: newWatch(c.Kit), running: map[string]bool{}}
	const body = `{"ops":[{"kind":"rule.delete",` + inCluster + `"pos":0}]}`
	if !p.start("c1") || !p.start("c2") {
		t.Fatal("cannot start")
	}
	status, out, calls := c.call(t, provider(manage, p.publish), body)
	same(t, "second", []any{status, out["failed"].(object)["code"], len(calls)}, []any{http.StatusConflict, "PUBLISH_RUNNING", 0})
	var reason, text string
	if err := c.DB.QueryRow(t.Context(), `SELECT details::jsonb->>'reason', error_message FROM audit_logs WHERE action = 'firewall.publish' AND status = 'failure'`).Scan(&reason, &text); err != nil || reason != "publish_running" || !strings.Contains(text, "already running") {
		t.Errorf("audit row: %q %q %v", reason, text, err)
	}
	p.end("c1")
	if status, _, _ = c.call(t, provider(manage, p.publish), body); status != 200 || p.running["c1"] {
		t.Errorf("after the first: %d, still running: %v", status, p.running["c1"])
	}
}

// An operation that could end too late does not start.
func TestPublishStopsInTime(t *testing.T) {
	c := newCluster(t, "a", "b")
	conn, err := apitest.Call(t, c.Kit, "").PVE("c1")
	if err != nil {
		t.Fatal(err)
	}
	remove := operation{kind: "rule.delete", scope: scope{kind: "cluster"}}
	for spent, want := range map[time.Duration]int{publishFor - 25*time.Second: 1, publishFor - 17*time.Second: 0} {
		c.edits, c.rules = 0, []object{{"comment": "a"}, {"comment": "b"}}
		e := &executor{source: source{c.Proxmox, conn, c.Log}, scopes: map[string]*list{}, started: time.Now().Add(-spent)}
		out := e.apply(t.Context(), []operation{remove})
		if out.Applied != want || (want == 0) != (out.Failed != nil && out.Failed.Code == "TIME_BUDGET" && out.status() == 503) || c.edits != want {
			t.Errorf("after %s: %+v", spent, out)
		}
	}
}

// A rule of a group is found by its position, so the digest must go along.
func TestGroupRuleDigest(t *testing.T) {
	c := newCluster(t)
	const path = "/cluster/firewall/groups/web/2"
	call := func(query string, do func(*request) error, body string) []string {
		status, _, calls := c.call(t, func(r *api.Call) error {
			r.R.SetPathValue("groupName", "web")
			r.R.SetPathValue("pos", "2")
			r.R.URL.RawQuery = query
			return provider(manage, do, groupName, position)(r)
		}, body)
		same(t, "status", status, 200)
		return calls
	}
	same(t, "change", call("", changeRule(groupPath, done), `{"enable":0,"digest":"d1"}`), []string{"PUT " + path + " digest=d1&enable=0"})
	same(t, "delete", call("digest=d%261", removeRule(groupPath, done), ""), []string{"DELETE " + path + " digest=d%261"})
	same(t, "without", call("", removeRule(groupPath, done), ""), []string{"DELETE " + path})
}
