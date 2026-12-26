package firewall

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held/heldtest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// The rules of a public address are changed on its page and nowhere else, also by the
// provider. Rules of others can be, wherever they stand.
func TestPublicRulesStay(t *testing.T) {
	const (
		publish = "/api/v1/firewall/publish/c"
		rules   = wallPath + "/rules/"
	)
	for name, tt := range map[string]struct {
		method, path, body string
		refused            string // the code, "" when it is done
		without            bool   // the guest has no address (any more)
	}{
		"an opening goes":                      {method: "DELETE", path: rules + "0", refused: "MANAGED_RULE"},
		"the last rule goes":                   {method: "DELETE", path: rules + "1", refused: "MANAGED_RULE"},
		"the last rule is switched off":        {method: "PUT", path: rules + "1", body: `{"enable":0}`, refused: "MANAGED_RULE"},
		"an opening is moved down":             {method: "PUT", path: rules + "0", body: `{"moveto":3}`, refused: "MANAGED_RULE"},
		"another rule goes":                    {method: "DELETE", path: rules + "2"},
		"another rule changes":                 {method: "PUT", path: rules + "2", body: `{"enable":0}`},
		"another rule moves above":             {method: "PUT", path: rules + "2", body: `{"moveto":0}`},
		"another rule gets the mark":           {method: "PUT", path: rules + "2", body: `{"comment":" [pc-public] web"}`, refused: "INVALID"},
		"a new rule has the mark":              {method: "POST", path: wallPath, body: `{"type":"in","action":"ACCEPT","comment":"[pc-public] web"}`, refused: "INVALID"},
		"a new rule":                           {method: "POST", path: wallPath, body: `{"type":"in","action":"ACCEPT","comment":"web"}`},
		"an opening goes, in a draft":          {method: "POST", path: publish, body: published1(`"kind":"rule.delete","pos":0`), refused: "MANAGED_RULE"},
		"the last rule changes, in a draft":    {method: "POST", path: publish, body: published1(`"kind":"rule.edit","pos":1,"patch":{"enable":0}`), refused: "MANAGED_RULE"},
		"an opening is moved, in a draft":      {method: "POST", path: publish, body: published1(`"kind":"rule.move","pos":0,"to":2`), refused: "MANAGED_RULE"},
		"another rule goes, in a draft":        {method: "POST", path: publish, body: published1(`"kind":"rule.delete","pos":2`)},
		"a new rule has the mark, in a draft":  {method: "POST", path: publish, body: published1(`"kind":"rule.add","index":0,"rule":{"type":"in","action":"ACCEPT","comment":"[pc-public] web"}`), refused: "INVALID"},
		"what was left behind goes":            {method: "DELETE", path: rules + "0", without: true},
		"what was left behind goes in a draft": {method: "POST", path: publish, body: published1(`"kind":"rule.delete","pos":0`), without: true},
	} {
		t.Run(name, func(t *testing.T) {
			k, c := walled(t, "")
			heldtest.Pool(t, k, "c")
			apitest.Exec(t, k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('t', 't', 'T', 'iaas', now(), now())`,
				`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name) VALUES ('v', 't', 'c', 'V', 'v', 'p')`)
			if !tt.without {
				heldtest.Give(t, k, "c", "v", "qemu", 100, "web", `{}`)
			}
			c.Wall(100, object{"enable": 1},
				object{"type": "in", "action": "ACCEPT", "enable": 1, "iface": "net1", "proto": "tcp", "dport": "443", "comment": "[pc-public]"},
				object{"type": "in", "action": "DROP", "enable": 1, "iface": "net1", "comment": "[pc-public] all else"},
				object{"type": "in", "action": "ACCEPT", "enable": 1, "comment": "mine"})
			c.Changes()
			status, text, _ := ask(t, k, tt.method, tt.path, tt.body)
			changes := c.Changes()
			switch {
			case tt.refused == "" && (status >= 300 || len(changes) != 1):
				t.Errorf("%d %s, after %q", status, text, changes)
			case tt.refused == "" && !tt.without && !strings.Contains(changes[0], "digest=") && tt.method != "POST":
				t.Errorf("%q can hit another rule", changes)
			case tt.refused == "INVALID" && (status != http.StatusBadRequest || len(changes) != 0),
				tt.refused == "MANAGED_RULE" && (status != http.StatusConflict || !strings.Contains(text, tt.refused) || !strings.Contains(text, heldtest.Address) || len(changes) != 0):
				t.Errorf("%d %s, after %q", status, text, changes)
			}
		})
	}

	// Without an address nothing more is asked than before.
	k, c := walled(t, "")
	reads := 0
	c.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "GET" {
			reads++
		}
		return nil
	}
	if status, text, _ := ask(t, k, "DELETE", rules+"1", ""); status != http.StatusOK || reads != 0 {
		t.Errorf("a guest without an address: %d %s, after %d questions", status, text, reads)
	}
}
