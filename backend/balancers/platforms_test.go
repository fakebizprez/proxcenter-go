package balancers

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

const platforms = "/admin/balancer-platforms"

// settings is what the provider sends for the cluster of the stage.
func settings(changes ...object) object {
	out := object{"offered": true, "nodes": []string{"pve1", "pve2"}, "storage": "disks", "images": "local", "snippets": "local", "pool": "pxc-balancers", "firstNumber": 9000, "most": 3,
		"network": object{"bridge": "vmbr0", "vlan": 0, "address": "", "gateway": "", "dns": []string{}}, "aptProxy": "", "ownTemplates": []int{}}
	for _, c := range changes {
		maps.Copy(out, c)
	}
	return out
}

func (s *stage) provides() {
	s.lab.Storage("local", object{"type": "dir", "path": "/var/lib/vz", "content": "import,snippets"})
	s.lab.Storage("other", object{"type": "dir", "path": "/mnt/other", "content": "images,import,snippets", "nodes": "pve1"})
	s.lab.Storage("bucket", object{"type": "esxi", "content": "snippets"})
}

func (s *stage) list(user string) []object {
	s.Helper()
	r := s.want(http.StatusOK, user, "GET", platforms, nil)
	var out struct{ Data []object }
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		s.Fatal(err)
	}
	return out.Data
}

func TestPlatform(t *testing.T) {
	s := newStage(t)
	s.provides()
	const one = platforms + "/c1"
	s.role("looks", "admin.settings.view")
	s.role("changes", "admin.settings.view", "admin.settings.vdcs")
	s.user("lena", "default", "looks", "global", "")
	s.user("carl", "default", "changes", "global", "")
	s.user("near", "default", "changes", "connection", "c1")

	before := s.list("lena")
	if len(before) != 1 || before[0]["connectionId"] != "c1" || before[0]["set"] != false || before[0]["offered"] != false || before[0]["pool"] != "pxc-balancers" {
		t.Errorf("before anybody set it: %v", before)
	}
	for user, status := range map[string]int{"": 401, "ann": 403, "olga": 403, "bob": 403, "near": 403} {
		if got := s.ask(user, "GET", platforms, nil).Code; got != status {
			t.Errorf("%q reads the settings: %d", user, got)
		}
		if got := s.ask(user, "PUT", one, settings()).Code; got != status {
			t.Errorf("%q writes the settings: %d", user, got)
		}
	}
	if got := s.ask("lena", "PUT", one, settings()).Code; got != 403 {
		t.Errorf("who may look changes the settings: %d", got)
	}
	s.want(200, "carl", "PUT", one, settings())
	if got := s.list("lena")[0]; got["set"] != true || got["offered"] != true || got["ready"] != false || got["why"] == "" || got["connection"] != "c1" || got["firstNumber"] != 9000.0 {
		t.Errorf("the settings: %v", got)
	}
	if rows := s.names(`SELECT action || ' ' || status || ' ' || resource_id FROM audit_logs WHERE resource_type = 'balancer_platform'`); !slices.Contains(rows, "update success c1") {
		t.Errorf("the log: %q", rows)
	}

	refused := func(name string, status int, code string, body any) {
		t.Helper()
		if r := s.ask("root", "PUT", one, body); r.Code != status || r.text("code") != code || r.text("error") == "" {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	network := func(changes object) object {
		n := maps.Clone(settings()["network"].(object))
		maps.Copy(n, changes)
		return object{"network": n}
	}
	for name, change := range map[string]object{
		"the pool of a vDC":              {"pool": "vdc-acme-shop"},
		"what will be the pool of a vDC": {"pool": "vdc-acme-new"},
		"a pool inside that of a vDC":    {"pool": "vdc-acme-shop/x"},
		"no pool":                        {"pool": ""},
		"a pool with a space":            {"pool": "a b"},
		"no node":                        {"nodes": []string{}},
		"a node that is not there":       {"nodes": []string{"pve1", "pve9"}},
		"a node twice":                   {"nodes": []string{"pve1", "pve1"}},
		"a storage without disks":        {"storage": "local"},
		"a storage that is not there":    {"storage": "nothing"},
		"a storage for no images":        {"images": "disks"},
		"a storage that a node lacks":    {"images": "other"},
		"a storage for no snippets":      {"snippets": "disks"},
		"snippets without a folder":      {"snippets": "bucket"},
		"a small number":                 {"firstNumber": 99},
		"no number":                      {"firstNumber": 0},
		"less than none":                 {"most": -1},
		"too many":                       {"most": 1000},
		"no bridge":                      network(object{"bridge": ""}),
		"the network of a tenant":        network(object{"bridge": "front"}),
		"a bridge with a comma":          network(object{"bridge": "vmbr0,tag=5"}),
		"a VLAN":                         network(object{"vlan": 5000}),
		"an address without a gateway":   network(object{"address": "10.9.0.5/24"}),
		"a gateway elsewhere":            network(object{"address": "10.9.0.5/24", "gateway": "10.8.0.1", "dns": []string{"10.9.0.1"}}),
		"no name server":                 network(object{"address": "10.9.0.5/24", "gateway": "10.9.0.1"}),
		"a proxy with a password":        {"aptProxy": "http://me:secret@proxy.example.test:3128"},
		"a proxy that is a command":      {"aptProxy": "http://proxy\n  - rm -rf /"},
		"a field nobody knows":           {"paused": false},
	} {
		refused(name, 400, "INVALID", settings(change))
	}
	if r := s.ask("root", "PUT", platforms+"/c9", settings()); r.Code != 404 {
		t.Errorf("a cluster that is not there: %d %s", r.Code, r.Body)
	}
	s.exec(`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('gamma', 'gamma', 'Gamma', 'msp', now(), now())`,
		`INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt", tenant_id) VALUES ('own', 'own', 'pve', 'https://x', 'x', now(), 'gamma')`)
	if r := s.ask("root", "PUT", platforms+"/own", settings()); r.Code != 404 {
		t.Errorf("the own cluster of a tenant: %d %s", r.Code, r.Body)
	}

	s.lab.Firewall(false)
	refused("a firewall that is off", 409, "CLUSTER_FIREWALL_OFF", settings())
	s.want(200, "root", "PUT", one, settings(object{"offered": false}, network(object{"address": "10.9.0.5/24", "gateway": "10.9.0.1", "dns": []string{"10.9.0.1"}, "vlan": 7}), object{"aptProxy": "http://proxy.example.test:3128", "most": 0}))
	if got := s.list("root")[0]; got["offered"] != false || got["network"].(object)["address"] != "10.9.0.5/24" {
		t.Errorf("the settings: %v", got)
	}
	s.lab.Firewall(true)
	for _, call := range s.lab.Changes() {
		t.Errorf("the settings changed the cluster: %s", call)
	}

	s.exec(`UPDATE balancer_platforms SET paused = true`)
	refused("while it rests", 409, "BALANCERS_PAUSED", settings())
	s.exec(`UPDATE balancer_platforms SET paused = false`)
	s.exec(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, state, shared, made_at, created_at) VALUES ('t1', 'c1', 'pve1', 9000, 'x', true, 'ready', false, now(), now())`)
	s.want(200, "root", "PUT", one, settings(object{"nodes": []string{"pve1"}}))
	if got := s.list("root")[0]; got["ready"] != true || got["why"] != "" {
		t.Errorf("with a template on its node: %v", got)
	}
	s.want(200, "root", "PUT", one, settings())
	if got := s.list("root")[0]; got["ready"] != false || !strings.Contains(got["why"].(string), "pve2") {
		t.Errorf("with a template on one of two nodes: %v", got)
	}
	refused("another pool while a machine is in the old one", 409, "IN_USE", settings(object{"pool": "another"}))
}

// A template of the provider is only written down. Nothing of it is ever changed.
func TestOwnTemplates(t *testing.T) {
	s := newStage(t)
	s.provides()
	const one = platforms + "/c1"
	own := func(vmid int, node, pool string, config object) {
		s.lab.Put(vmid, lab.Guest{Kind: "qemu", Node: node, Pool: pool, Config: config})
	}
	whole := object{"name": "mine", "template": 1, "agent": "enabled=1", "smbios1": "uuid=aa", "scsi0": "disks:base-9100-disk-0,size=4G", "ide2": "disks:vm-9100-cloudinit,media=cdrom"}
	but := func(key string) object {
		out := maps.Clone(whole)
		delete(out, key)
		return out
	}
	own(9100, "pve1", "", whole)
	own(9101, "pve2", "", whole)
	own(9102, "pve1", "", object{"name": "a machine", "agent": "enabled=1"})
	own(9103, "pve1", "", but("agent"))
	own(9104, "pve1", "vdc-acme-shop", whole)
	s.lab.Put(9105, lab.Guest{Kind: "lxc", Config: object{"template": 1}})
	own(9106, "pve1", "", but("ide2"))
	own(9107, "pve1", "", but("smbios1"))
	for name, vmid := range map[string]int{"a machine": 9102, "one without an agent": 9103, "one of a tenant": 9104, "a container": 9105, "one without cloud-init": 9106, "one that cannot be told from another": 9107, "nothing": 9199} {
		if r := s.ask("root", "PUT", one, settings(object{"ownTemplates": []int{vmid}})); r.Code != 400 || r.text("field") != "ownTemplates" {
			t.Errorf("%s: %d %s", name, r.Code, r.Body)
		}
	}
	s.want(200, "root", "PUT", one, settings(object{"ownTemplates": []int{9100, 9101}}))
	if got := s.list("root")[0]; got["ready"] != true {
		t.Errorf("with templates on both nodes: %v", got)
	}
	// One that was moved is found where it is now, and stays the same row.
	before := s.names(`SELECT id FROM balancer_templates WHERE vmid = 9100`)
	own(9100, "pve2", "", whole)
	s.want(200, "root", "PUT", one, settings(object{"ownTemplates": []int{9100, 9101}}))
	if rows := s.names(`SELECT id || ' ' || node FROM balancer_templates WHERE vmid = 9100`); !slices.Equal(rows, []string{before[0] + " pve2"}) {
		t.Errorf("a template that was moved: %q, before %q", rows, before)
	}
	s.exec(`INSERT INTO balancer_templates (id, connection_id, node, vmid, name, ours, state, created_at) VALUES ('ours', 'c1', 'pve1', 9000, 'x', true, 'ready', now())`)
	s.want(200, "root", "PUT", one, settings(object{"ownTemplates": []int{9101}}))
	if rows := s.names(`SELECT vmid || ' ' || node || ' ' || ours || ' ' || state FROM balancer_templates`); !slices.Equal(rows, []string{"9000 pve1 true ready", "9101 pve2 false ready"}) {
		t.Errorf("the templates: %q", rows)
	}
	if calls := s.lab.Changes(); len(calls) != 0 {
		t.Errorf("something was changed: %q", calls)
	}
	all, err := templatesOf(t.Context(), s.DB, `WHERE connection_id = 'c1'`)
	if err != nil {
		t.Fatal(err)
	}
	for node, want := range map[string]int{"pve1": 9000, "pve2": 9101, "pve3": 0} {
		if got, _ := templateFor(all, node); got.VMID != want {
			t.Errorf("%s clones %d", node, got.VMID)
		}
	}
	all[0].Shared, all[1].Shared = true, true
	if got, _ := templateFor(all, "pve1"); got.VMID != 9101 {
		t.Errorf("ours comes before that of the provider: %d", got.VMID)
	}
}

func TestLimits(t *testing.T) {
	s := newStage(t)
	const at = "/admin/balancer-limits/"
	for user, status := range map[string]int{"": 401, "ann": 403, "bob": 403} {
		if got := s.ask(user, "PUT", at+"v1", object{"most": 5}).Code; got != status {
			t.Errorf("%q sets a limit: %d", user, got)
		}
	}
	s.want(200, "root", "PUT", at+"v1", object{"most": 5})
	if got := s.names(`SELECT vdc_id || ' ' || most FROM balancer_limits`); !slices.Equal(got, []string{"v1 5"}) {
		t.Errorf("the limits: %q", got)
	}
	if got := s.list("root")[0]["limits"].([]any); len(got) != 1 || got[0].(object)["vdc"] != "Shop" || got[0].(object)["tenant"] != "Acme" || got[0].(object)["most"] != 5.0 {
		t.Errorf("the limits in the list: %v", got)
	}
	s.want(200, "root", "PUT", at+"v1", object{"most": nil})
	if got := s.names(`SELECT vdc_id FROM balancer_limits`); len(got) != 0 {
		t.Errorf("the limits: %q", got)
	}
	for _, body := range []any{object{}, object{"most": -1}, object{"most": 101}, object{"most": "5"}, object{"most": 1, "x": 1}} {
		s.want(400, "root", "PUT", at+"v1", body)
	}
	s.want(404, "root", "PUT", at+"v9", object{"most": 5})
}
