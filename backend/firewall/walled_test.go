package firewall

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const wallPath = "/api/v1/firewall/vms/c/pve1/qemu/100"

// walled is a server with a machine that has a wall, which had switched its firewall
// on.
func walled(t *testing.T, set string) (*api.Kit, *lab.Cluster) {
	t.Helper()
	k := apitest.New(t)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	c := lab.New(t, "pve1", nil)
	c.Firewall(true)
	c.Put(100, lab.Guest{Kind: "qemu", Status: "running", Config: object{"name": "web", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"}})
	c.Wall(100, object{"enable": 1, "policy_in": "ACCEPT", "ipfilter": 1, "policy_out": "DROP"}, object{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "192.0.2.53", "comment": WallMark + " name server"}, object{"type": "in", "action": "DROP", "enable": 1, "comment": "mine"})
	apitest.Connect(t, k, "c", c.URL, lab.Token)
	Register(k)
	apitest.Exec(t, k, `INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, blocked, switched, state, created_at, updated_at) VALUES ('c', 100, 'qemu', 'web', true, true, '{"options": {"enable": null, "policy_in": null, "ipfilter": null, "policy_out": null}, "cards": ["net0"]}', 'held', now(), now())`)
	if set != "" {
		apitest.Exec(t, k, `UPDATE guest_walls SET `+set)
	}
	return k, c
}

func ask(t *testing.T, k *api.Kit, method, path, body string) (int, string, object) {
	t.Helper()
	w := apitest.Ask(t, k, "root", method, path, body)
	var out object
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, w.Body.String(), out
}

func published1(op string) string {
	return `{"ops":[{"scope":{"kind":"guest","node":"pve1","vmType":"qemu","vmid":100},` + op + `}]}`
}

// Nobody switches off by accident what a wall needs, and the answer says where to
// do it. All else goes on as before.
func TestWalledOptions(t *testing.T) {
	const publish = "/api/v1/firewall/publish/c"
	for name, tt := range map[string]struct {
		set                string // of the row
		method, path, body string
		refused            bool
		code               string // WALLED when empty
	}{
		"the firewall off":                         {method: "PUT", path: wallPath, body: `{"enable":0}`, refused: true},
		"the firewall off, in another way":         {method: "PUT", path: wallPath, body: `{"enable":false}`, refused: true},
		"the firewall off in a draft":              {method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"enable":0}`), refused: true},
		"the filter off":                           {method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"ipfilter":0}`), refused: true},
		"the filter for hardware addresses off":    {method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"macfilter":0}`), refused: true},
		"the filter on":                            {method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"ipfilter":1,"macfilter":1}`)},
		"a card off":                               {method: "PUT", path: wallPath + "/nic-firewall", body: `{"enable":false}`, refused: true},
		"a card on":                                {method: "PUT", path: wallPath + "/nic-firewall", body: `{"enable":true}`},
		"what goes out":                            {method: "PUT", path: wallPath, body: `{"policy_out":"ACCEPT"}`, refused: true},
		"what goes out in a draft":                 {method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"policy_out":"REJECT"}`), refused: true},
		"what goes out as it is":                   {method: "PUT", path: wallPath, body: `{"policy_out":"DROP"}`},
		"what comes in":                            {method: "PUT", path: wallPath, body: `{"policy_in":"DROP"}`},
		"a level of the log":                       {method: "PUT", path: wallPath, body: `{"log_level_out":"info"}`},
		"our rule goes":                            {method: "POST", path: publish, body: published1(`"kind":"rule.delete","pos":0`), refused: true, code: "MANAGED_RULE"},
		"our rule changes":                         {method: "POST", path: publish, body: published1(`"kind":"rule.edit","pos":0,"patch":{"dest":"0.0.0.0/0"}`), refused: true, code: "MANAGED_RULE"},
		"another rule goes":                        {method: "POST", path: publish, body: published1(`"kind":"rule.delete","pos":1`)},
		"a new rule":                               {method: "POST", path: wallPath, body: `{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80"}`},
		"a rule that looks like ours":              {method: "POST", path: publish, body: published1(`"kind":"rule.add","index":0,"rule":{"type":"out","action":"ACCEPT","comment":" [pc-wall] allowed"}`), refused: true, code: "INVALID"},
		"what goes out, only held":                 {set: `blocked = false`, method: "PUT", path: wallPath, body: `{"policy_out":"ACCEPT"}`},
		"the filter off, only blocked":             {set: `spoofing = false`, method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"ipfilter":0}`)},
		"the firewall off, only blocked":           {set: `spoofing = false`, method: "PUT", path: wallPath, body: `{"enable":0}`, refused: true},
		"a wall that rests after an import":        {set: `state = 'paused'`, method: "PUT", path: wallPath, body: `{"enable":0}`, refused: true},
		"without a wall":                           {set: `spoofing = false, blocked = false`, method: "PUT", path: wallPath, body: `{"enable":0,"policy_out":"ACCEPT"}`},
		"a guest that was deleted":                 {set: `gone_at = now()`, method: "PUT", path: wallPath, body: `{"enable":0}`},
		"a container with the number":              {set: `kind = 'lxc'`, method: "PUT", path: wallPath, body: `{"enable":0}`},
		"the wall of another cluster":              {set: `connection_id = 'd'`, method: "PUT", path: wallPath, body: `{"enable":0}`},
		"a guest that is just being made":          {set: `identity = ''`, method: "PUT", path: wallPath, body: `{"enable":0}`},
		"a card off, and nothing but a public one": {set: `spoofing = false, blocked = false, name = 'public'`, method: "PUT", path: wallPath + "/nic-firewall", body: `{"enable":false}`, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			k, c := walled(t, "")
			if strings.Contains(tt.set, "'d'") {
				apitest.Connect(t, k, "d", "https://192.0.2.1", "x")
			}
			if tt.set != "" {
				apitest.Exec(t, k, `UPDATE guest_walls SET `+tt.set)
			}
			if strings.Contains(tt.set, "'public'") {
				apitest.Exec(t, k, `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, who_kind, who_id, created_at) VALUES ('p', 'c', 100, 'net0', '203.0.113.9/32', 'public-address', 'p', now())`)
			}
			c.Changes()
			status, text, _ := ask(t, k, tt.method, tt.path, tt.body)
			changes := c.Changes()
			if !tt.refused {
				if status >= 300 || len(changes) == 0 {
					t.Errorf("%d %s, after %q", status, text, changes)
				}
				return
			}
			code := tt.code
			if code == "" {
				code = "WALLED"
			}
			if status != http.StatusConflict && code != "INVALID" || !strings.Contains(text, `"`+code+`"`) || code == "WALLED" && !strings.Contains(text, "“Walls”") || len(changes) != 0 {
				t.Errorf("%d %s, after %q", status, text, changes)
			}
		})
	}
}

// Who switches the firewall of a guest on expects that it refuses what no rule lets
// in. The policy that lets all in is ours, and only there because the wall switched
// the firewall on.
func TestPolicyBecomesTheirs(t *testing.T) {
	const publish = "/api/v1/firewall/publish/c"
	web := lab.Packet{VMID: 100, From: "192.0.2.9", Proto: "tcp", Port: 80}
	for name, tt := range map[string]struct {
		set, method, path, body string
		before                  func(*lab.Cluster)
		policy                  any    // after it
		ours                    string // what the wall still gives back
		trouble                 *lab.Trouble
	}{
		"the firewall on":                 {method: "PUT", path: wallPath, body: `{"enable":1}`, ours: "ipfilter,policy_out"},
		"the firewall on in a draft":      {method: "POST", path: publish, body: published1(`"kind":"options.set","options":{"enable":1}`), ours: "ipfilter,policy_out"},
		"the firewall on with its cards":  {method: "POST", path: publish, body: published1(`"kind":"guest.enable"`), ours: "ipfilter,policy_out"},
		"with a policy":                   {method: "PUT", path: wallPath, body: `{"enable":1,"policy_in":"ACCEPT"}`, policy: "ACCEPT", ours: "ipfilter,policy_out"},
		"only a policy":                   {method: "PUT", path: wallPath, body: `{"policy_in":"ACCEPT"}`, policy: "ACCEPT", ours: "enable,ipfilter,policy_out"},
		"a policy that slept before":      {set: `switched = jsonb_set(switched, '{options,policy_in}', '"REJECT"')`, method: "PUT", path: wallPath, body: `{"enable":1}`, policy: "REJECT", ours: "ipfilter,policy_out"},
		"a policy that is theirs already": {set: `switched = switched #- '{options,policy_in}'`, method: "PUT", path: wallPath, body: `{"enable":1}`, policy: "ACCEPT", ours: "ipfilter,policy_out"},
		"something else":                  {method: "PUT", path: wallPath, body: `{"log_level_in":"info"}`, policy: "ACCEPT", ours: "enable,ipfilter,policy_in,policy_out"},
		"a policy somebody changed": {before: func(c *lab.Cluster) {
			c.Wall(100, object{"enable": 1, "policy_in": "REJECT", "ipfilter": 1, "policy_out": "DROP"})
		}, method: "PUT", path: wallPath, body: `{"enable":1}`, policy: "REJECT", ours: "ipfilter,policy_out"},
		"it is refused":       {method: "PUT", path: wallPath, body: `{"enable":1}`, policy: "ACCEPT", ours: "enable,ipfilter,policy_in,policy_out", trouble: &lab.Trouble{Status: 500, Message: "got no lock"}},
		"the answer is lost":  {method: "PUT", path: wallPath, body: `{"enable":1}`, ours: "ipfilter,policy_out", trouble: &lab.Trouble{Lost: true}},
		"nobody knows of one": {set: `spoofing = false, blocked = false`, method: "PUT", path: wallPath, body: `{"enable":1}`, policy: "ACCEPT", ours: "enable,ipfilter,policy_in,policy_out"},
	} {
		t.Run(name, func(t *testing.T) {
			k, c := walled(t, tt.set)
			if tt.before != nil {
				tt.before(c)
			}
			if tt.trouble != nil {
				c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
					return map[bool]*lab.Trouble{true: tt.trouble}[method == "PUT"]
				}
			}
			status, text, _ := ask(t, k, tt.method, tt.path, tt.body)
			if (status < 300) != (tt.trouble == nil) {
				t.Fatalf("%d %s", status, text)
			}
			if got := c.WallOptions(100); fmt.Sprint(got["policy_in"]) != fmt.Sprint(tt.policy) || got["enable"] != 1 || got["ipfilter"] != 1 || got["policy_out"] != "DROP" {
				t.Errorf("the options are %v, want the policy %v", got, tt.policy)
			}
			c.Edit("guest/100", func([]object) []object { return nil })
			if action, _ := c.Verdict(web); tt.policy == nil && action != "DROP" {
				t.Errorf("what no rule lets in gets %s", action)
			}
			var ours string
			if err := k.DB.QueryRow(t.Context(), `SELECT coalesce(string_agg(key, ',' ORDER BY key), '') FROM guest_walls, jsonb_object_keys(switched->'options') key`).Scan(&ours); err != nil || ours != tt.ours {
				t.Errorf("the wall gives back %q, want %q (%v)", ours, tt.ours, err)
			}
		})
	}
}
