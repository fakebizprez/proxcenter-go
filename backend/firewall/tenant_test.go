package firewall

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/seed"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// owned is a server with one cluster. The tenant acme has the vDC shop with the
// machine web (100) and the container box (101), beta has the vDC other with a
// machine (200), and racks has a cluster of its own with a machine (300).
type owned struct {
	*testing.T
	k          *api.Kit
	lab, racks *lab.Cluster
}

const (
	ownWeb   = "/api/v1/firewall/vms/c/pve1/qemu/100"
	ownBox   = "/api/v1/firewall/vms/c/pve1/lxc/101"
	theirWeb = "/api/v1/firewall/vms/c/pve1/qemu/200"

	noManage = "Permission denied: node.manage"
	noView   = "Permission denied: node.view"
)

func owning(t *testing.T) *owned {
	t.Helper()
	k := apitest.New(t)
	if err := seed.Run(t.Context(), k.DB); err != nil {
		t.Fatal(err)
	}
	s := &owned{T: t, k: k, lab: lab.New(t, "pve1", nil), racks: lab.New(t, "rack1", nil)}
	s.lab.Pools("shop", "other")
	s.lab.Firewall(true)
	put := func(c *lab.Cluster, vmid int, kind, pool string) {
		c.Put(vmid, lab.Guest{Kind: kind, Status: "running", Pool: pool, Config: object{"name": fmt.Sprint("guest-", vmid), "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1"}})
	}
	put(s.lab, 100, "qemu", "shop")
	put(s.lab, 101, "lxc", "shop")
	put(s.lab, 200, "qemu", "other")
	put(s.racks, 300, "qemu", "")
	apitest.Connect(t, k, "c", s.lab.URL, lab.Token)
	sealed, err := k.Keys.Encrypt(lab.Token)
	if err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('beta', 'beta', 'Beta', 'iaas', now(), now()), ('racks', 'racks', 'Racks', 'msp', now(), now())`,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", tenant_id, "updatedAt") VALUES ('r', 'r', 'pve', '`+s.racks.URL+`', true, '`+sealed+`', 'racks', now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, sdn_zone_name) VALUES ('v', 'acme', 'c', 'Shop', 'shop', 'shop', 'z'), ('w', 'beta', 'c', 'Other', 'other', 'other', 'y')`,
		`INSERT INTO vdc_nodes (id, vdc_id, node_name) VALUES ('n1', 'v', 'pve1'), ('n2', 'w', 'pve1')`,
		`INSERT INTO rbac_roles (id, name, created_at, updated_at) VALUES ('onlythis', 'Only this', now(), now()), ('whole', 'The whole firewall', now(), now()), ('every', 'Everything', now(), now())`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'every', id FROM rbac_permissions`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'onlythis', id FROM rbac_permissions WHERE name = 'vm.firewall'`,
		`INSERT INTO rbac_role_permissions (role_id, permission_id) SELECT 'whole', id FROM rbac_permissions WHERE name IN ('node.view', 'node.manage')`)
	s.person("admin", "acme", "role_tenant_admin", "global", "")
	s.reset()
	Register(k)
	return s
}

// on is the same server for a part of a test.
func (s *owned) on(t *testing.T) *owned { return &owned{T: t, k: s.k, lab: s.lab, racks: s.racks} }

// reset gives the machine web an own rule, one of ours, and another own one.
func (s *owned) reset() {
	s.Helper()
	rules := []map[string]any{
		{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "22", "comment": "ssh"},
		{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "192.0.2.53", "comment": WallMark + " name server"},
		{"type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80", "comment": "web"},
		{"type": "in", "action": "DROP", "enable": 1, "comment": "rest"},
	}
	for _, vmid := range []int{100, 101, 200} {
		s.lab.Wall(vmid, object{"enable": 0, "policy_in": "DROP"}, rules...)
	}
	s.racks.Wall(300, object{"enable": 0}, rules...)
	s.lab.Changes()
	s.racks.Changes()
}

func (s *owned) person(user, tenant, role, scope, target string) {
	s.Helper()
	apitest.Exec(s.T, s.k,
		fmt.Sprintf(`INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('%[1]s', '%[1]s@example.test', 'user', now(), now())`, user),
		fmt.Sprintf(`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('%s', '%s', true, now())`, user, tenant),
		fmt.Sprintf(`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, scope_target, tenant_id, granted_at) VALUES ('%[1]s', '%[1]s', '%[2]s', '%[3]s', nullif('%[4]s', ''), '%[5]s', now())`, user, role, scope, target, tenant))
}

// digest is that of the rules of a guest as they are now.
func (s *owned) digest(path string) string {
	s.Helper()
	return s.read(path, "rules")
}

func (s *owned) read(path, what string) string {
	s.Helper()
	w := apitest.Ask(s.T, s.k, "root", "GET", path+"?type="+what, "")
	_, after, _ := strings.Cut(w.Body.String(), `"digest":"`)
	digest, _, _ := strings.Cut(after, `"`)
	if w.Code != http.StatusOK || digest == "" {
		s.Fatalf("%s: %d %s", path, w.Code, w.Body)
	}
	return digest
}

// attempt is a change of the firewall of a guest.
type attempt struct{ method, below, body string }

const newRule = `{"type":"in","action":"ACCEPT","proto":"tcp","dport":"443","source":"192.0.2.0/24","comment":"shop"}`

// attempts are one of each kind that vm.firewall allows.
func (s *owned) attempts(path string) map[string]attempt {
	d := s.digest(path)
	return map[string]attempt{
		"add":     {"POST", "", newRule},
		"change":  {"PUT", "/rules/2", `{"dport":"8080","digest":"` + d + `"}`},
		"delete":  {"DELETE", "/rules/0?digest=" + d, ""},
		"options": {"PUT", "", `{"enable":1,"policy_in":"REJECT"}`},
	}
}

func (s *owned) try(user, path string, a attempt, headers ...string) (int, string) {
	s.Helper()
	w := apitest.Ask(s.T, s.k, user, a.method, path+a.below, a.body, headers...)
	return w.Code, w.Body.String()
}

// The right vm.firewall is that of a Tenant Admin over the guests of the own vDCs, and
// of nobody else.
func TestTenantRules(t *testing.T) {
	s := owning(t)
	s.person("operator", "acme", "role_tenant_operator", "global", "")
	s.person("viewer", "acme", "role_tenant_viewer", "global", "")
	s.person("ofvdc", "acme", "role_tenant_admin", "pool", "shop")
	s.person("ofothervdc", "acme", "role_tenant_admin", "pool", "other")
	s.person("ofguest", "acme", "onlythis", "vm", "c:pve1:qemu:100")
	s.person("ofbox", "acme", "onlythis", "vm", "c:pve1:lxc:101")
	s.person("whole", "acme", "whole", "global", "")
	s.person("neighbor", "beta", "role_tenant_admin", "global", "")
	s.person("racker", "racks", "onlythis", "global", "")
	s.person("provider", "default", "onlythis", "global", "")
	s.person("onnode", "default", "every", "node", "c:pve1")
	_, secret, err := s.k.Tokens.Create(t.Context(), "acme", apitoken.Request{Name: "t", Scopes: []string{"nodes:read", "vms:write"}, Connections: principal.Connections{All: true}, RateLimit: 100, WriteRateLimit: 100}, "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	const yes, no, none = http.StatusOK, http.StatusForbidden, http.StatusNotFound
	for name, tt := range map[string]struct {
		user, path string
		token      bool
		get, put   int
		text       string // of the refusal of a change
	}{
		"an administrator":              {user: "admin", path: ownWeb, get: yes, put: yes},
		"an administrator, a container": {user: "admin", path: ownBox, get: yes, put: yes},
		"an operator":                   {user: "operator", path: ownWeb, get: yes, put: no, text: noManage},
		"a viewer":                      {user: "viewer", path: ownWeb, get: yes, put: no, text: noManage},
		"for this vDC only":             {user: "ofvdc", path: ownWeb, get: yes, put: yes},
		"for another vDC only":          {user: "ofothervdc", path: ownWeb, get: no, put: no, text: noManage},
		"another guest, for a vDC only": {user: "ofvdc", path: theirWeb, get: no, put: no, text: noManage},
		"with only this right":          {user: "ofguest", path: ownWeb, get: yes, put: yes},
		"with it for another guest":     {user: "ofbox", path: ownWeb, get: no, put: no, text: noManage},
		"a guest of another tenant":     {user: "admin", path: theirWeb, get: none, put: none, text: "Guest not found"},
		"another tenant":                {user: "neighbor", path: ownWeb, get: none, put: none, text: "Guest not found"},
		"another cluster":               {user: "admin", path: "/api/v1/firewall/vms/r/rack1/qemu/300", get: none, put: none, text: "Connection not found"},
		"a cluster of its own":          {user: "racker", path: "/api/v1/firewall/vms/r/rack1/qemu/300", get: no, put: no, text: noManage},
		"somebody of the provider":      {user: "provider", path: ownWeb, get: no, put: no, text: noManage},
		"every right on one node":       {user: "onnode", path: ownWeb, get: no, put: no, text: noManage},
		"a token":                       {token: true, path: ownWeb, get: yes, put: no},
		"nobody":                        {path: ownWeb, get: http.StatusUnauthorized, put: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			s := s.on(t)
			var headers []string
			if tt.token {
				headers = []string{"Authorization", "Bearer " + secret}
			}
			for _, what := range []string{"rules", "options"} {
				if status, text := s.try(tt.user, tt.path, attempt{"GET", "?type=" + what, ""}, headers...); status != tt.get || tt.get == no && !strings.Contains(text, noView) {
					t.Errorf("reading the %s: %d %s, want %d", what, status, text, tt.get)
				}
			}
			for what, a := range s.attempts(tt.path) {
				s.reset()
				status, text := s.try(tt.user, tt.path, a, headers...)
				changed := append(s.lab.Changes(), s.racks.Changes()...)
				if want := tt.put; want == yes && (status < 200 || status > 299 || len(changed) != 1) || want != yes && (status != want || !strings.Contains(text, tt.text) || len(changed) != 0) {
					t.Errorf("%s: %d %s after %q, want %d %s", what, status, text, changed, want, tt.text)
				}
			}
			// The firewall of the cards and the rest of the cluster stay with the provider.
			s.reset()
			for _, a := range []struct{ path, body string }{{tt.path + "/nic-firewall", `{"enable":false}`}, {"/api/v1/firewall/cluster/c", `{"enable":0}`}, {"/api/v1/firewall/nodes/c/pve1", `{"enable":0}`}} {
				if status, _ := s.try(tt.user, a.path, attempt{"PUT", "", a.body}, headers...); status < 400 {
					t.Errorf("%s: %d", a.path, status)
				}
			}
			if changed := s.lab.Changes(); len(changed) != 0 {
				t.Errorf("changed: %q", changed)
			}
		})
	}
	t.Run("what it did", func(t *testing.T) {
		s := s.on(t)
		s.reset()
		for _, what := range []string{"add", "change", "delete", "options"} {
			a := s.attempts(ownWeb)[what]
			if what == "change" {
				a.below = "/rules/3"
			}
			if status, text := s.try("admin", ownWeb, a); status > 299 {
				t.Fatalf("%s: %d %s", what, status, text)
			}
		}
		same(t, "the rules", s.lab.Rules(100), []string{"in ACCEPT tcp 22 ssh", "out ACCEPT 192.0.2.53 [pc-wall] name server", "in ACCEPT tcp 8080 web", "in DROP rest"})
		same(t, "the options", s.lab.WallOptions(100), object{"enable": 1, "policy_in": "REJECT"})
		var rows int
		if err := s.k.DB.QueryRow(t.Context(), `SELECT count(*) FROM audit_logs WHERE user_id = 'admin' AND tenant_id = 'acme' AND category = 'firewall' AND status = 'success'`).Scan(&rows); err != nil || rows < 4 {
			t.Errorf("%d rows in the audit log (%v)", rows, err)
		}
	})
	t.Run("who holds node.manage", func(t *testing.T) {
		s := s.on(t)
		s.reset()
		// They keep what they have, as people of the provider do.
		for _, a := range []attempt{{"PUT", "", `{"enable":0,"policy_out":"DROP"}`}, {"PUT", "/rules/1", `{"comment":"x"}`}, {"DELETE", "/rules/0", ""}, {"PUT", "/nic-firewall", `{"enable":true}`}} {
			if status, text := s.try("whole", ownWeb, a); status != http.StatusOK {
				t.Errorf("%s %s: %d %s", a.method, a.below, status, text)
			}
		}
	})
}

// refused tries changes that must all be refused, and change nothing.
func (s *owned) refused(cases map[string]refusedCase) {
	s.Helper()
	for name, tt := range cases {
		s.Run(name, func(t *testing.T) {
			s := s.on(t)
			s.reset()
			if tt.before != nil {
				tt.before()
				s.lab.Changes()
			}
			a := tt.attempt
			a.body = strings.ReplaceAll(a.body, "DIGEST", s.digest(ownWeb))
			a.below = strings.ReplaceAll(a.below, "DIGEST", s.digest(ownWeb))
			before := s.lab.Rules(100)
			status, text := s.try("admin", ownWeb, a)
			if status != tt.status || !strings.Contains(text, tt.text) {
				t.Errorf("%d %s, want %d %s", status, text, tt.status, tt.text)
			}
			if changed := s.lab.Changes(); len(changed) != 0 || !slices.Equal(before, s.lab.Rules(100)) {
				t.Errorf("it changed something: %q", changed)
			}
		})
	}
}

type refusedCase struct {
	attempt
	status int
	text   string
	before func()
}

func rule(body string) attempt { return attempt{"POST", "", body} }

// What vm.firewall alone does not allow.
func TestTenantRulesRefused(t *testing.T) {
	s := owning(t)
	const conflict, bad, no = http.StatusConflict, http.StatusBadRequest, http.StatusForbidden
	comment := func(text string) attempt { return rule(`{"type":"in","action":"ACCEPT","comment":"` + text + `"}`) }
	field := func(name, value string) attempt {
		return rule(`{"type":"in","action":"ACCEPT","proto":"tcp","` + name + `":"` + value + `"}`)
	}
	s.refused(map[string]refusedCase{
		"the firewall off":                 {attempt{"PUT", "", `{"enable":0}`}, no, "OPTION_OF_PROVIDER", nil},
		"the firewall off, in another way": {attempt{"PUT", "", `{"enable":false}`}, no, "OPTION_OF_PROVIDER", nil},
		"what goes out":                    {attempt{"PUT", "", `{"enable":1,"policy_out":"ACCEPT"}`}, no, "policy_out", nil},
		"a level of the log":               {attempt{"PUT", "", `{"log_level_in":"debug"}`}, no, "log_level_in", nil},
		"the filter for addresses":         {attempt{"PUT", "", `{"ipfilter":0}`}, no, "ipfilter", nil},
		"the neighbor discovery":           {attempt{"PUT", "", `{"ndp":1}`}, no, "ndp", nil},
		"no option":                        {attempt{"PUT", "", `{}`}, bad, "options", nil},
		"a policy nobody knows":            {attempt{"PUT", "", `{"policy_in":"OPEN"}`}, bad, "policy_in", nil},
		"options somebody changed":         {attempt{"PUT", "", `{"enable":1,"digest":"old"}`}, conflict, "RULES_CHANGED", nil},
		"a body that is no JSON":           {attempt{"POST", "", `{"type"`}, bad, "", nil},

		"our rule changes":             {attempt{"PUT", "/rules/1", `{"dest":"0.0.0.0/1","digest":"DIGEST"}`}, conflict, "MANAGED_RULE", nil},
		"our rule goes off":            {attempt{"PUT", "/rules/1", `{"enable":0,"digest":"DIGEST"}`}, conflict, "MANAGED_RULE", nil},
		"our rule loses its mark":      {attempt{"PUT", "/rules/1", `{"comment":"","digest":"DIGEST"}`}, conflict, "MANAGED_RULE", nil},
		"our rule moves":               {attempt{"PUT", "/rules/1", `{"moveto":0,"digest":"DIGEST"}`}, conflict, "MANAGED_RULE", nil},
		"our rule goes":                {attempt{"DELETE", "/rules/1?digest=DIGEST", ""}, conflict, "MANAGED_RULE", nil},
		"a rule of another feature":    {attempt{"DELETE", "/rules/0?digest=DIGEST", ""}, conflict, "MANAGED_RULE", func() { s.mark(0, "[pc-public] tcp 22") }},
		"below our last one":           {attempt{"PUT", "/rules/0", `{"moveto":2,"digest":"DIGEST"}`}, conflict, "MANAGED_RULE", nil},
		"below our last one, at last":  {attempt{"PUT", "/rules/0", `{"moveto":4,"digest":"DIGEST"}`}, conflict, "MANAGED_RULE", nil},
		"a new one below our last one": {rule(`{"type":"in","action":"ACCEPT","pos":3}`), bad, "on top", nil},
		"two things at once":           {attempt{"PUT", "/rules/3", `{"moveto":2,"action":"ACCEPT","type":"in","digest":"DIGEST"}`}, bad, "moveto", nil},
		"far away":                     {attempt{"PUT", "/rules/3", `{"moveto":99,"digest":"DIGEST"}`}, bad, "moveto", nil},

		"a list nobody saw":            {attempt{"PUT", "/rules/2", `{"dport":"81"}`}, bad, "digest", nil},
		"a deletion without a look":    {attempt{"DELETE", "/rules/2", ""}, bad, "digest", nil},
		"another list":                 {attempt{"PUT", "/rules/2", `{"dport":"81","digest":"old"}`}, conflict, "RULES_CHANGED", nil},
		"a deletion from another list": {attempt{"DELETE", "/rules/2?digest=old", ""}, conflict, "RULES_CHANGED", nil},
		"a rule that is gone":          {attempt{"DELETE", "/rules/4?digest=DIGEST", ""}, conflict, "RULES_CHANGED", nil},
		"no position":                  {attempt{"DELETE", "/rules/x?digest=DIGEST", ""}, bad, "position", nil},

		"a forged mark":                      {comment("[pc-wall] name server"), bad, "[pc-", nil},
		"a mark that nobody uses yet":        {comment("[pc-other]"), bad, "[pc-", nil},
		"a mark in capitals":                 {comment("[PC-WALL]"), bad, "[pc-", nil},
		"after a space":                      {comment("  [pc-wall]"), bad, "[pc-", nil},
		"after a tab":                        {comment(`\t[pc-wall]`), bad, "comment", nil},
		"after a line break":                 {comment(`\n[pc-wall]`), bad, "comment", nil},
		"in the second line":                 {comment(`x\n[pc-wall]`), bad, "comment", nil},
		"after a carriage return":            {comment(`x\r[pc-wall]`), bad, "comment", nil},
		"after a space of another kind":      {comment(`\u00a0\u2003[pc-wall]`), bad, "[pc-", nil},
		"after a letter nobody sees":         {comment(`\u200b\ufeff[pc-wall]`), bad, "[pc-", nil},
		"after another line break":           {comment(`x\u2028[pc-wall]`), bad, "comment", nil},
		"in a rule that is there":            {attempt{"PUT", "/rules/2", `{"comment":" [pc-microseg] last","digest":"DIGEST"}`}, bad, "[pc-", nil},
		"the group of a zone":                {rule(`{"type":"group","action":"pcz-front"}`), bad, "action", nil},
		"a rule becomes the group of a zone": {attempt{"PUT", "/rules/2", `{"type":"group","action":"PCZ-front","digest":"DIGEST"}`}, bad, "action", nil},

		"no address":                    {field("source", "10.0.0.300"), bad, `"source"`, nil},
		"no network":                    {field("dest", "10.0.0.0/33"), bad, `"dest"`, nil},
		"no list of addresses":          {field("dest", "10.0.0.1,,10.0.0.2"), bad, `"dest"`, nil},
		"an address in a network":       {field("source", "10.0.0.1/24"), bad, "The network is 10.0.0.0/24", nil},
		"two kinds of addresses":        {field("source", "10.0.0.1,2001:db8::1"), bad, `"source"`, nil},
		"a range the wrong way round":   {field("source", "10.0.0.9-10.0.0.1"), bad, `"source"`, nil},
		"a range in a list":             {field("source", "10.0.0.1-10.0.0.9,10.0.0.20"), bad, `"source"`, nil},
		"no name of a list":             {field("source", "+a b"), bad, `"source"`, nil},
		"no port":                       {field("dport", "99999"), bad, `"dport"`, nil},
		"ports the wrong way round":     {field("sport", "90:80"), bad, `"sport"`, nil},
		"ports of no protocol":          {rule(`{"type":"in","action":"ACCEPT","dport":"80"}`), bad, `"dport"`, nil},
		"no card":                       {field("iface", "vmbr0"), bad, `"iface"`, nil},
		"no protocol":                   {rule(`{"type":"in","action":"ACCEPT","proto":"tcp udp"}`), bad, `"proto"`, nil},
		"no level of the log":           {field("log", "loud"), bad, `"log"`, nil},
		"no action":                     {rule(`{"type":"in","action":"ALLOW"}`), bad, `"action"`, nil},
		"a field nobody knows":          {rule(`{"type":"in","action":"ACCEPT","src":"192.0.2.1"}`), bad, "src", nil},
		"a number in place of a text":   {rule(`{"type":"in","action":"ACCEPT","proto":"tcp","dport":80}`), bad, `"dport"`, nil},
		"a change that changes nothing": {attempt{"PUT", "/rules/2", `{"digest":"DIGEST"}`}, bad, "nothing", nil},
	})
}

// mark makes a rule of the machine web ours.
func (s *owned) mark(at int, comment string) {
	s.lab.Edit("guest/100", func(rules []map[string]any) []map[string]any {
		rules[at]["comment"] = comment
		return rules
	})
}

// While a guest is in a zone, its firewall is a matter of the provider. It is in one
// from the moment somebody chose it, until nothing of the zone is left at it.
func TestTenantRulesInZone(t *testing.T) {
	s := owning(t)
	apitest.Exec(t, s.k, `INSERT INTO zones (id, connection_id, tag, name, created_at, updated_at) VALUES ('front', 'c', 'pcz-front', 'Front', now(), now())`)
	in := func(row string) func() {
		return func() {
			apitest.Exec(t, s.k, `DELETE FROM zone_guests`, `INSERT INTO zone_guests (connection_id, vmid, kind, zone_id, sets, gone) VALUES `+row)
		}
	}
	for name, before := range map[string]func(){
		"in a zone":                in(`('c', 100, 'qemu', 'front', '{}', false)`),
		"on its way out":           in(`('c', 100, 'qemu', NULL, '{pcz-front}', false)`),
		"with the rules of a zone": func() { in(`('c', 999, 'qemu', 'front', '{}', false)`)(); s.mark(3, Mark+" last") },
		"with the group of a zone": func() {
			in(`('c', 999, 'qemu', 'front', '{}', false)`)()
			s.lab.Edit("guest/100", func(rules []map[string]any) []map[string]any {
				return append(rules, object{"type": "group", "action": "pcz-front", "enable": 1})
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := s.on(t)
			cases := map[string]refusedCase{}
			for what, a := range s.attempts(ownWeb) {
				if a.below != "" {
					a = attempt{a.method, strings.ReplaceAll(a.below, s.digest(ownWeb), "DIGEST"), strings.ReplaceAll(a.body, s.digest(ownWeb), "DIGEST")}
				}
				cases[what] = refusedCase{a, http.StatusConflict, "ZONED", before}
			}
			s.refused(cases)
			if status, _ := s.try("admin", ownWeb, attempt{"GET", "?type=rules", ""}); status != http.StatusOK {
				t.Errorf("nobody may look at it: %d", status)
			}
		})
	}
	for name, row := range map[string]string{
		"another guest is":            `('c', 101, 'lxc', 'front', '{}', false)`,
		"a container of this number":  `('c', 100, 'lxc', 'front', '{}', false)`,
		"a guest that is gone was":    `('c', 100, 'qemu', 'front', '{}', true)`,
		"the number elsewhere is one": `('r', 100, 'qemu', NULL, '{x}', false)`,
	} {
		t.Run(name, func(t *testing.T) {
			s := s.on(t)
			s.reset()
			in(row)()
			for what, a := range s.attempts(ownWeb) {
				s.reset()
				if status, text := s.try("admin", ownWeb, a); status > 299 {
					t.Errorf("%s: %d %s", what, status, text)
				}
			}
		})
	}
}

// The list can change between the look of the server and its change. Then nothing
// happens, and no rule of ours is hit.
func TestTenantRulesRace(t *testing.T) {
	s := owning(t)
	ours := WallMark + " allowed: x"
	for name, a := range map[string]attempt{
		"a change":   {"PUT", "/rules/0", `{"action":"DROP","type":"in","digest":"DIGEST"}`},
		"a switch":   {"PUT", "/rules/0", `{"enable":0,"digest":"DIGEST"}`},
		"a move":     {"PUT", "/rules/2", `{"moveto":0,"digest":"DIGEST"}`},
		"a deletion": {"DELETE", "/rules/0?digest=DIGEST", ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := s.on(t)
			s.reset()
			digest := s.digest(ownWeb)
			s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
				if method != "GET" {
					s.lab.Trouble = nil
					s.lab.Edit("guest/100", func(rules []map[string]any) []map[string]any {
						return append([]map[string]any{{"type": "out", "action": "ACCEPT", "enable": 1, "comment": ours}}, rules...)
					})
				}
				return nil
			}
			defer func() { s.lab.Trouble = nil }()
			a.below, a.body = strings.ReplaceAll(a.below, "DIGEST", digest), strings.ReplaceAll(a.body, "DIGEST", digest)
			status, text := s.try("admin", ownWeb, a)
			if status != http.StatusConflict || !strings.Contains(text, "RULES_CHANGED") {
				t.Errorf("%d %s", status, text)
			}
			want := []string{"out ACCEPT " + ours, "in ACCEPT tcp 22 ssh", "out ACCEPT 192.0.2.53 [pc-wall] name server", "in ACCEPT tcp 80 web", "in DROP rest"}
			same(t, "the rules", s.lab.Rules(100), want)
		})
	}
	t.Run("the options", func(t *testing.T) {
		s := s.on(t)
		s.reset()
		s.lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
			if method != "GET" {
				s.lab.Trouble = nil
				s.lab.Wall(100, object{"enable": 0, "policy_in": "ACCEPT", "policy_out": "DROP"})
			}
			return nil
		}
		defer func() { s.lab.Trouble = nil }()
		if status, text := s.try("admin", ownWeb, attempt{"PUT", "", `{"enable":1,"policy_in":"DROP"}`}); status != http.StatusConflict || !strings.Contains(text, "RULES_CHANGED") {
			t.Errorf("%d %s", status, text)
		}
		same(t, "the options", s.lab.WallOptions(100), object{"enable": 0, "policy_in": "ACCEPT", "policy_out": "DROP"})
	})
	t.Run("Proxmox does not take a value", func(t *testing.T) {
		s := s.on(t)
		s.reset()
		s.lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
			return map[bool]*lab.Trouble{true: {Status: 400, Message: "Parameter verification failed. source: no such alias"}}[method == "POST"]
		}
		defer func() { s.lab.Trouble = nil }()
		if status, text := s.try("admin", ownWeb, rule(newRule)); status != http.StatusBadRequest || !strings.Contains(text, "no such alias") {
			t.Errorf("%d %s", status, text)
		}
	})
}

// A rule that says exactly what another one says does nothing, and its deletion would
// leave the other one. So it is refused, also when both come at once.
func TestTenantRuleOnce(t *testing.T) {
	s := owning(t)
	const there = "RULE_THERE"
	try := func(body string, want int, code string) {
		t.Helper()
		if status, text := s.try("admin", ownWeb, rule(body)); status != want || !strings.Contains(text, code) {
			t.Errorf("%s: %d %s, want %d %s", body, status, text, want, code)
		}
	}
	try(`{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80","comment":"web"}`, http.StatusConflict, there)
	try(`{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80","comment":" web ","log":"nolog","source":""}`, http.StatusConflict, there)
	if changed := s.lab.Changes(); len(changed) != 0 {
		t.Errorf("changed: %q", changed)
	}
	for _, other := range []string{
		`{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80","comment":"another"}`,
		`{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80","comment":"web","enable":0}`,
		`{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80","comment":"web","iface":"net0"}`,
		`{"type":"in","action":"ACCEPT","proto":"tcp","dport":"80","comment":"web","log":"info"}`,
		`{"type":"out","action":"ACCEPT","dest":"192.0.2.53"}`, // as ours, but it is not ours
	} {
		try(other, http.StatusCreated, "")
		try(other, http.StatusConflict, there)
	}

	s.reset()
	s.lab.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "POST" {
			time.Sleep(50 * time.Millisecond) // the others have looked meanwhile
		}
		return nil
	}
	defer func() { s.lab.Trouble = nil }()
	var made, refused atomic.Int32
	var work sync.WaitGroup
	for range 6 {
		work.Go(func() {
			switch w := apitest.Ask(t, s.k, "admin", "POST", ownWeb, newRule); {
			case w.Code == http.StatusCreated:
				made.Add(1)
			case w.Code == http.StatusConflict && strings.Contains(w.Body.String(), there):
				refused.Add(1)
			default:
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
	work.Wait()
	if made.Load() != 1 || refused.Load() != 5 || len(s.lab.Rules(100)) != 5 {
		t.Errorf("%d were made and %d refused, and there are %q", made.Load(), refused.Load(), s.lab.Rules(100))
	}
}

// All nodes read the file with the rules, so a tenant cannot fill it without end. Rules
// of ours do not count.
func TestTenantRulesEnd(t *testing.T) {
	s := owning(t)
	var all []map[string]any
	for i := range mostRules - 1 {
		all = append(all, object{"type": "in", "action": "DROP", "enable": 1, "comment": fmt.Sprint("own ", i)})
	}
	for i := range 20 {
		all = append(all, object{"type": "out", "action": "ACCEPT", "enable": 1, "dest": "192.0.2.53", "comment": fmt.Sprint(WallMark, " allowed: ", i)})
	}
	s.lab.Wall(100, object{}, all...)
	if status, text := s.try("admin", ownWeb, rule(newRule)); status != http.StatusCreated {
		t.Fatalf("the last one: %d %s", status, text)
	}
	const more = `{"type":"in","action":"DROP","comment":"one more"}`
	if status, text := s.try("admin", ownWeb, rule(more)); status != http.StatusConflict || !strings.Contains(text, "TOO_MANY_RULES") || !strings.Contains(text, "200") {
		t.Errorf("one more: %d %s", status, text)
	}
	if n := len(s.lab.Rules(100)); n != mostRules+20 {
		t.Errorf("there are %d rules", n)
	}
	if status, text := s.try("admin", ownWeb, attempt{"DELETE", "/rules/5?digest=" + s.digest(ownWeb), ""}); status != http.StatusOK {
		t.Fatalf("%d %s", status, text)
	}
	if status, text := s.try("admin", ownWeb, rule(more)); status != http.StatusCreated {
		t.Errorf("after one is gone: %d %s", status, text)
	}
}

// What it may do beside our rules: a new rule comes on top, those below ours change
// places, and one from there may go above ours.
func TestTenantRulesBesideOurs(t *testing.T) {
	s := owning(t)
	const ssh, ours, web, rest = "in ACCEPT tcp 22 ssh", "out ACCEPT 192.0.2.53 [pc-wall] name server", "in ACCEPT tcp 80 web", "in DROP rest"
	for name, tt := range map[string]struct {
		attempt
		want []string
	}{
		"one of those below moves up":      {attempt{"PUT", "/rules/3", `{"moveto":2,"digest":"DIGEST"}`}, []string{ssh, ours, rest, web}},
		"one of those below moves to last": {attempt{"PUT", "/rules/2", `{"moveto":4,"digest":"DIGEST"}`}, []string{ssh, ours, rest, web}},
		"one from below goes on top":       {attempt{"PUT", "/rules/3", `{"moveto":0,"digest":"DIGEST"}`}, []string{rest, ssh, ours, web}},
		"one above stays above":            {attempt{"PUT", "/rules/0", `{"moveto":1,"digest":"DIGEST"}`}, []string{ssh, ours, web, rest}},
		"a new one":                        {rule(`{"type":"in","action":"REJECT","source":"192.0.2.0/28,198.51.100.7","proto":"udp","sport":"53","dport":"1000:2000,ntp","iface":"net0","log":"info","comment":" a note "}`), []string{"in REJECT 192.0.2.0/28,198.51.100.7 udp 1000:2000,ntp info  a note ", ssh, ours, web, rest}},
		"a new one that is off":            {rule(`{"type":"out","action":"DROP","enable":0,"dest":"dc/office"}`), []string{"off out DROP dc/office", ssh, ours, web, rest}},
		"a range":                          {rule(`{"type":"in","action":"DROP","source":"2001:db8::1-2001:db8::9"}`), []string{"in DROP 2001:db8::1-2001:db8::9", ssh, ours, web, rest}},
		"lists with spaces":                {rule(`{"type":"in","action":"DROP","source":" 192.0.2.0/28, 198.51.100.7","dest":"192.0.2.99 ,192.0.2.98","proto":"tcp","dport":"80, 443 ","sport":"53, 54"}`), []string{"in DROP 192.0.2.0/28,198.51.100.7 192.0.2.99,192.0.2.98 tcp 80,443", ssh, ours, web, rest}},
		"a list with spaces in a change":   {attempt{"PUT", "/rules/2", `{"dport":"80, 8080","digest":"DIGEST"}`}, []string{ssh, ours, "in ACCEPT tcp 80,8080 web", rest}},
		"a group":                          {rule(`{"type":"group","action":"webserver"}`), []string{"group webserver", ssh, ours, web, rest}},
		"a macro":                          {rule(`{"type":"in","action":"ACCEPT","macro":"SSH","pos":0}`), []string{"in ACCEPT", ssh, ours, web, rest}},
		"fields that are emptied":          {attempt{"PUT", "/rules/2", `{"proto":"","dport":"","comment":"","digest":"DIGEST"}`}, []string{ssh, ours, "in ACCEPT", rest}},
		"one that is switched off":         {attempt{"PUT", "/rules/3", `{"enable":0,"digest":"DIGEST"}`}, []string{ssh, ours, web, "off " + rest}},
	} {
		t.Run(name, func(t *testing.T) {
			s := s.on(t)
			s.reset()
			tt.body = strings.ReplaceAll(tt.body, "DIGEST", s.digest(ownWeb))
			if status, text := s.try("admin", ownWeb, tt.attempt); status > 299 {
				t.Errorf("%d %s", status, text)
			}
			same(t, "the rules", s.lab.Rules(100), tt.want)
		})
	}
	t.Run("the first rule of all", func(t *testing.T) {
		s := s.on(t)
		s.lab.Wall(100, object{})
		if status, text := s.try("admin", ownWeb, rule(newRule)); status != http.StatusCreated {
			t.Errorf("%d %s", status, text)
		}
		same(t, "the rules", s.lab.Rules(100), []string{"in ACCEPT 192.0.2.0/24 tcp 443 shop"})
	})
}

// A wall that had switched the firewall on hands it over to a tenant too.
func TestTenantOptionsWithWall(t *testing.T) {
	s := owning(t)
	s.lab.Wall(100, object{"enable": 1, "policy_in": "ACCEPT", "ipfilter": 1})
	apitest.Exec(t, s.k, `INSERT INTO guest_walls (connection_id, vmid, kind, identity, spoofing, blocked, switched, state, created_at, updated_at) VALUES ('c', 100, 'qemu', 'web', true, false, '{"options": {"enable": null, "policy_in": null, "ipfilter": null}, "cards": []}', 'held', now(), now())`)
	seen := s.read(ownWeb, "options")
	if status, text := s.try("admin", ownWeb, attempt{"PUT", "", `{"enable":1,"digest":"` + seen + `"}`}); status != http.StatusOK {
		t.Fatalf("%d %s", status, text)
	}
	same(t, "the options", s.lab.WallOptions(100), object{"enable": 1, "ipfilter": 1})
	var switched string
	if err := s.k.DB.QueryRow(t.Context(), `SELECT switched->>'options' FROM guest_walls`).Scan(&switched); err != nil || strings.Contains(switched, "policy_in") || strings.Contains(switched, "enable") {
		t.Errorf("the wall still gives back %s (%v)", switched, err)
	}
}
