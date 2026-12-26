package k8sbricks

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

type fixture struct {
	t    *testing.T
	k    *api.Kit
	kube *k8stest.Server
	pve  *k8stest.PVE
	runs *k8sruns.Engine
}

func setUp(t *testing.T) *fixture {
	slowest, pause = 50*time.Millisecond, 5*time.Millisecond
	k := apitest.New(t)
	f := &fixture{t: t, k: k, kube: k8stest.New(t), pve: k8stest.NewPVE(t), runs: k8sruns.Of(k)}
	f.kube.Live()
	f.kube.Register(t, k, "one")
	f.pve.Register(t, k, "lab")
	Register(k)
	for i, name := range []string{"n1", "n2"} {
		f.kube.Put(t, "/api/v1/nodes/"+name, fmt.Sprintf(`{"kind":"Node","apiVersion":"v1","status":{"addresses":[{"type":"InternalIP","address":"10.0.0.%d"}]}}`, 11+i))
		f.pve.VMs[101+i] = &k8stest.VM{Node: f.pve.Nodes[i], Config: map[string]string{"name": name}, Running: true}
	}
	apitest.Exec(t, k, `INSERT INTO kubernetes_cluster_nodes (id, cluster_id, node_name, connection_id, vmid) VALUES ('1', 'one', 'n1', 'lab', 101)`)
	return f
}

func (f *fixture) install(user string, body any) (run string, err error) {
	raw, _ := json.Marshal(body)
	c := apitest.Call(f.t, f.k, string(raw), "id", "one")
	c.Caller.UserID = user
	return f.answer(c, install(c))
}

func (f *fixture) uninstall(user, brick string) (run string, err error) {
	c := apitest.Call(f.t, f.k, "", "id", "one")
	c.R.URL.RawQuery = "brick=" + brick
	c.Caller.UserID = user
	return f.answer(c, uninstall(c))
}

func (f *fixture) answer(c *api.Call, err error) (string, error) {
	if err != nil {
		return "", err
	}
	var out struct{ Data struct{ RunID string } }
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil || out.Data.RunID == "" {
		f.t.Fatalf("no run in %s", c.W.(*httptest.ResponseRecorder).Body)
	}
	f.runs.Wait()
	return out.Data.RunID, nil
}

// done installs or removes something that must work, and returns all that the
// database has of its run.
func (f *fixture) done(run string, err error) string {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
	status, all := k8stest.Story(f.t, f.k, run)
	if status != k8sruns.Done {
		f.t.Fatalf("%s: %s", status, all)
	}
	return all
}

func (f *fixture) brick(name string) string {
	var status, problem string
	_ = f.k.DB.QueryRow(f.t.Context(), `SELECT status, coalesce(error, '') FROM k8s_infra_bricks WHERE brick = $1`, name).Scan(&status, &problem)
	return strings.TrimSpace(status + " " + problem)
}

// code is what a refusal says, with its details.
func code(err error) string {
	if err == nil {
		return "accepted"
	}
	var r *api.Refusal
	if ok := asRefusal(err, &r); ok {
		if m, ok := r.Body.(map[string]any); ok {
			raw, _ := json.Marshal(m)
			return string(raw)
		}
	}
	return err.Error()
}

func asRefusal(err error, to **api.Refusal) bool {
	r, ok := err.(*api.Refusal)
	*to = r
	return ok
}

func csi(options map[string]any, guests ...int) map[string]any {
	return map[string]any{"brick": "csi", "options": options, "guests": guests}
}

const class = "/apis/storage.k8s.io/v1/storageclasses/"

func TestDriver(t *testing.T) {
	f := setUp(t)
	f.kube.Put(t, class+"local-path", `{"kind":"StorageClass","apiVersion":"storage.k8s.io/v1","metadata":{"annotations":{"`+defaultClass+`":"true"}},"provisioner":"rancher.io/local-path"}`)
	want := csi(map[string]any{"storages": []string{"fast"}, "defaultStorage": "fast", "makeDefault": true})

	// The second node only has the name of a guest, and anyone could have named it so.
	if _, err := f.install("root", want); code(err) != `{"error":"guests_unconfirmed","guests":[{"node":"n2","pveNode":"b","vmid":102}]}` {
		t.Fatalf("an unconfirmed guest: %s", code(err))
	}
	if c := f.pve.Calls(); len(c) > 0 {
		t.Fatalf("Proxmox already got %v", c)
	}
	want["guests"] = []int{102}
	story := f.done(f.install("root", want))

	user := "pxc-csi-one-one@pve"
	acl := []string{}
	for _, path := range []string{"/storage/fast", "/vms/101", "/vms/102"} {
		acl = append(acl, path+" PxcCsi "+user, path+" PxcCsi "+user+"!csi")
	}
	if got := slices.Sorted(maps.Keys(f.pve.ACL)); !slices.Equal(got, acl) {
		t.Errorf("the rights are %v", got)
	}
	if f.pve.Roles["PxcCsi"] != "Datastore.Allocate,Datastore.AllocateSpace,Datastore.Audit,VM.Audit,VM.Config.Disk" || !slices.Equal(f.pve.Users, []string{user}) {
		t.Errorf("Proxmox has the roles %v and the users %v", f.pve.Roles, f.pve.Users)
	}
	if calls := strings.Join(f.pve.Calls(), "\n"); !strings.Contains(calls, "/token/csi comment=ProxCenter CSI driver privsep=1") || strings.Contains(calls, "password") {
		t.Errorf("Proxmox got\n%s", calls)
	}
	secret := f.pve.Tokens[user+"!csi"]
	config, _ := k8s.Decode([]byte(f.kube.Object("/api/v1/namespaces/csi-proxmox/secrets/proxmox-csi-plugin")))
	if text := k8s.Text(config, "data", "config.yaml") + k8s.Text(config, "stringData", "config.yaml"); text == "" {
		t.Errorf("the driver has no configuration: %v", f.kube.Paths("csi-proxmox"))
	}
	if strings.Contains(story, secret) || strings.Contains(story, "secret_enc") {
		t.Error("the secret of the token is in the run")
	}
	var stored string
	if err := f.k.DB.QueryRow(t.Context(), `SELECT token_enc FROM k8s_csi_identities`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if plain, err := f.k.Keys.Decrypt(stored); err != nil || plain != secret {
		t.Errorf("the stored token is %q, %v", plain, err)
	}
	if f.brick("csi") != "installed" {
		t.Errorf("the brick is %q", f.brick("csi"))
	}
	if o := f.kube.Object(class + "local-path"); !strings.Contains(o, `"false"`) {
		t.Errorf("two default classes: %s", o)
	}
	if o := f.kube.Object(class + "proxmox-fast"); !strings.Contains(o, `"true"`) || !strings.Contains(o, `"fast"`) {
		t.Errorf("our class is %s", o)
	}
	if o := f.kube.Object("/api/v1/nodes/n2"); !strings.Contains(o, `"topology.kubernetes.io/region":"lab"`) || !strings.Contains(o, `"topology.kubernetes.io/zone":"b"`) {
		t.Errorf("the node is %s", o)
	}
	if o := f.kube.Object("/api/v1/namespaces/csi-proxmox"); !strings.Contains(o, `"pod-security.kubernetes.io/enforce":"privileged"`) {
		t.Errorf("the namespace is %s", o)
	}

	// Again, with fewer rights: nothing is made twice, and what is not needed goes.
	apitest.Exec(t, f.k, `UPDATE k8s_csi_identities SET storages = '{fast,old}'`)
	f.pve.Look(func() {
		f.pve.ACL["/storage/old PxcCsi "+user], f.pve.ACL["/storage/old PxcCsi "+user+"!csi"] = true, true
	})
	f.done(f.install("root", want))
	if got := slices.Sorted(maps.Keys(f.pve.ACL)); !slices.Equal(got, acl) || f.pve.Tokens[user+"!csi"] != secret {
		t.Errorf("a second installation left %v", got)
	}

	// A volume holds the driver, and its storage.
	volume := `{"kind":"PersistentVolume","apiVersion":"v1","spec":{"claimRef":{"namespace":"shop","name":"db"},"csi":{"driver":"csi.proxmox.sinextra.dev","volumeHandle":"lab/a/fast/vm-9999-pvc-1"}}}`
	f.kube.Put(t, "/api/v1/persistentvolumes/pvc-1", volume)
	if _, err := f.uninstall("root", "csi"); !strings.Contains(code(err), `"error":"volumes_exist"`) {
		t.Errorf("an uninstall with volumes: %s", code(err))
	}
	f.pve.Storages[1]["content"] = "images"
	if _, err := f.install("root", csi(map[string]any{"storages": []string{"local"}}, 102)); code(err) != `{"error":"storage_in_use","storages":["fast"]}` {
		t.Errorf("a storage with volumes: %s", code(err))
	}
	f.kube.Put(t, "/api/v1/persistentvolumes/pvc-1", "")
	f.done(f.uninstall("root", "csi"))
	if len(f.pve.Users)+len(f.pve.ACL)+len(f.pve.Tokens)+len(f.pve.Roles) != 0 {
		t.Errorf("Proxmox still has %v %v %v %v", f.pve.Users, f.pve.ACL, f.pve.Tokens, f.pve.Roles)
	}
	if f.brick("csi") != "" || f.kube.Object(class+"proxmox-fast") != "" {
		t.Error("the driver is still there")
	}
}

// A run that failed goes on where it was, and makes no second user or token.
func TestDriverGoesOn(t *testing.T) {
	f := setUp(t)
	f.pve.Refuse("PUT /access/acl", 500)
	run, err := f.install("root", csi(map[string]any{"storages": []string{"fast"}}, 102))
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := k8stest.Story(t, f.k, run); status != k8sruns.Failed || !strings.HasPrefix(f.brick("csi"), "failed") {
		t.Fatalf("%s, %s", status, f.brick("csi"))
	}
	f.pve.Refuse("PUT /access/acl", 0)
	f.again(run)
	f.done(run, nil)
	calls := strings.Join(f.pve.Calls(), "\n")
	if strings.Count(calls, "POST /access/users comment") != 1 || strings.Count(calls, "/token/csi") != 1 {
		t.Errorf("Proxmox got\n%s", calls)
	}
	// Nothing was the default class, so ours is.
	if o := f.kube.Object(class + "proxmox-fast"); !strings.Contains(o, `"true"`) || f.brick("csi") != "installed" {
		t.Errorf("the class is %s and the brick %s", o, f.brick("csi"))
	}
}

func (f *fixture) again(run string) {
	f.t.Helper()
	c := apitest.Call(f.t, f.k, "", "run", run)
	if err := f.runs.Resume(c, false); err != nil {
		f.t.Fatal(err)
	}
	f.runs.Wait()
}

// ProxCenter takes over no user and no role that it did not make.
func TestStrangers(t *testing.T) {
	f := setUp(t)
	want := csi(map[string]any{"storages": []string{"fast"}}, 102)
	f.pve.Users = []string{"pxc-csi-one-one@pve"}
	run, err := f.install("root", want)
	if err != nil {
		t.Fatal(err)
	}
	if status, story := k8stest.Story(t, f.k, run); status != k8sruns.Failed || !strings.Contains(story, "no record of making it") {
		t.Errorf("a user of someone else: %s %s", status, story)
	}
	f.pve.Users, f.pve.Roles["PxcCsi"] = nil, "Sys.Modify"
	run, err = f.install("root", want)
	if err != nil {
		t.Fatal(err)
	}
	if status, story := k8stest.Story(t, f.k, run); status != k8sruns.Failed || !strings.Contains(story, "other privileges") || f.pve.Roles["PxcCsi"] != "Sys.Modify" || len(f.pve.Users) > 0 {
		t.Errorf("a role of someone else: %s %s", status, story)
	}
}

// An account without the rights gets the commands, and the token from them works.
func TestTokenByHand(t *testing.T) {
	f := setUp(t)
	f.pve.Refuse("POST /access/roles", 403)
	run, err := f.install("root", csi(map[string]any{"storages": []string{"fast"}}, 102))
	if err != nil {
		t.Fatal(err)
	}
	status, story := k8stest.Story(t, f.k, run)
	for _, line := range []string{`pveum role add PxcCsi --privs "Datastore.Allocate,`, "pveum user add pxc-csi-one-one@pve", "--privsep 1", "pveum acl modify /vms/101 --roles PxcCsi --users pxc-csi-one-one@pve --tokens 'pxc-csi-one-one@pve!csi'"} {
		if status != k8sruns.Failed || !strings.Contains(story, line) {
			t.Errorf("%s, without %q", status, line)
		}
	}
	const secret = "made-by-hand-0815"
	story = f.done(f.install("root", csi(map[string]any{"storages": []string{"fast"}, "pastedToken": map[string]string{"tokenId": "driver@pve!csi", "secret": secret}}, 102)))
	if strings.Contains(story, secret) {
		t.Error("the secret is in the run")
	}
	f.pve.Users = []string{"driver@pve"}
	story = f.done(f.uninstall("root", "csi"))
	if !slices.Contains(f.pve.Users, "driver@pve") || !strings.Contains(story, "pveum user delete driver@pve") {
		t.Errorf("a user made by hand: %v\n%s", f.pve.Users, story)
	}
}

func TestRights(t *testing.T) {
	f := setUp(t)
	k8stest.Person(t, f.k, "viewer", "k8s.view", "connection.manage", "connection.view", "vm.view")
	k8stest.Person(t, f.k, "manager", "k8s.manage", "k8s.view", "vm.view")
	k8stest.Person(t, f.k, "both", "k8s.manage", "connection.manage", "connection.view", "vm.view")
	driver := csi(map[string]any{"storages": []string{"fast"}}, 102)
	balancer := map[string]any{"brick": "metallb", "options": map[string]any{"range": "10.0.0.50-10.0.0.60", "cidr": "10.0.0.0/24"}}
	for _, body := range []any{driver, balancer} {
		if _, err := f.install("viewer", body); !strings.Contains(code(err), "Permission denied: k8s.manage") {
			t.Errorf("without k8s.manage: %s", code(err))
		}
	}
	if _, err := f.install("manager", driver); code(err) != "connection_manage_required" {
		t.Errorf("a user in Proxmox without connection.manage: %s", code(err))
	}
	if len(f.pve.Calls()) > 0 || len(f.kube.Changes()) > 0 {
		t.Fatalf("something changed: %v %v", f.pve.Calls(), f.kube.Changes())
	}
	f.done(f.install("manager", balancer))
	f.done(f.install("both", driver))
	if _, err := f.uninstall("viewer", "metallb"); !strings.Contains(code(err), "Permission denied: k8s.manage") {
		t.Errorf("an uninstall without k8s.manage: %s", code(err))
	}
	f.done(f.uninstall("manager", "metallb"))
}

func TestBalancer(t *testing.T) {
	f := setUp(t)
	ask := func(addresses, cidr, gateway string) string {
		_, err := f.install("root", map[string]any{"brick": "metallb", "options": map[string]any{"range": addresses, "cidr": cidr, "gateway": gateway}})
		return code(err)
	}
	for _, c := range [][3]string{
		{"10.0.0.5-10.0.0.20", "", `{"address":"10.0.0.11","error":"range_conflict","reason":"reserved"}`}, // a node
		{"10.0.0.50-10.0.0.60", "10.0.0.55", `{"address":"10.0.0.55","error":"range_conflict","reason":"reserved"}`},
		{"10.0.1.50-10.0.1.60", "", `{"error":"range_conflict","reason":"outside_subnet"}`},
		{"10.0.0.240-10.0.0.255", "", `{"address":"10.0.0.255","error":"range_conflict","reason":"reserved"}`},
		{"10.0.0.60-10.0.0.50", "", `{"error":"invalid_range","reason":"reversed"}`},
		{"10.0.0.0/16", "", `{"error":"invalid_range","reason":"too_large"}`},
		{"fd00::1-fd00::5", "", `{"error":"invalid_range","reason":"not_ipv4"}`},
		{"ten", "", `{"error":"invalid_range","reason":"invalid_format"}`},
	} {
		if got := ask(c[0], "10.0.0.0/24", c[1]); got != c[2] {
			t.Errorf("%s: %s", c[0], got)
		}
	}
	if got := ask("10.0.0.64/28", "10.0.0.0/24", "10.0.0.1"); got != "accepted" {
		t.Fatal(got)
	}
	f.done("", nil)
	if o := f.kube.Object("/apis/metallb.io/v1beta1/namespaces/metallb-system/ipaddresspools/proxcenter"); !strings.Contains(o, `"10.0.0.64-10.0.0.79"`) {
		t.Errorf("the pool is %s", o)
	}
	if p := f.kube.Paths("frr"); len(p) > 0 && strings.Contains(strings.Join(p, " "), "daemonsets/frr") {
		t.Errorf("the part for BGP is there: %v", p)
	}
	f.done(f.uninstall("root", "metallb"))
	f.kube.Put(t, "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/ipaddresspools.metallb.io", `{"kind":"CustomResourceDefinition","apiVersion":"apiextensions.k8s.io/v1","spec":{"group":"metallb.io","names":{"plural":"ipaddresspools","kind":"IPAddressPool"},"versions":[{"name":"v1beta1","served":true}]}}`)
	if got := ask("10.0.0.64/28", "10.0.0.0/24", ""); got != "present_foreign" {
		t.Errorf("a MetalLB of someone else: %s", got)
	}
	apitest.Exec(t, f.k, `INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'one', 'one', now(), now())`,
		`INSERT INTO k8s_project_namespaces (id, project_id, cluster_id, namespace) VALUES ('n1', 'p1', 'one', 'kyverno')`)
	if _, err := f.install("root", map[string]any{"brick": "kyverno", "options": map[string]any{"replicas": 1, "excluded": []string{}}}); code(err) != "namespace_in_project" {
		t.Errorf("the namespace of a project: %s", code(err))
	}
}

const policy = "/apis/policies.kyverno.io/v1/validatingpolicies/"

func TestKyverno(t *testing.T) {
	f := setUp(t)
	body := map[string]any{"brick": "kyverno", "options": map[string]any{"replicas": 1, "excluded": []string{"shop"}, "mirror": "mirror.test/kyverno"}}
	apitest.Exec(t, f.k, `INSERT INTO k8s_policy_settings (cluster_id, tenant_id, rules, fail_closed, updated_at) VALUES ('one', 'default', '{"disallow-latest":{"enabled":true,"mode":"Audit","excluded":[]}}', false, now())`)
	f.done(f.install("root", body))
	ours := f.kube.Paths("disallow-latest")
	if len(ours) != 1 || !strings.HasPrefix(ours[0], policy) {
		t.Fatalf("the policies are %v", ours)
	}
	if o := f.kube.Object("/apis/apps/v1/namespaces/kyverno/deployments/kyverno-admission-controller"); !strings.Contains(o, `"mirror.test/kyverno/kyverno/kyverno:`) {
		t.Errorf("the mirror is not used: %s", o)
	}
	f.kube.Put(t, policy+"by-hand", `{"kind":"ValidatingPolicy","apiVersion":"policies.kyverno.io/v1"}`)

	// The uninstall fails, so the policies come back.
	f.kube.Refuse("DELETE /apis/apps/v1/namespaces/kyverno/deployments/kyverno-admission-controller", 403)
	run, err := f.uninstall("root", "kyverno")
	if err != nil {
		t.Fatal(err)
	}
	if status, story := k8stest.Story(t, f.k, run); status != k8sruns.Failed || len(f.kube.Paths("disallow-latest")) != 1 || !strings.HasPrefix(f.brick("kyverno"), "failed") {
		t.Fatalf("%s %s: %v\n%s", status, f.brick("kyverno"), f.kube.Paths("disallow-latest"), story)
	}
	f.kube.Refuse("DELETE /apis/apps/v1/namespaces/kyverno/deployments/kyverno-admission-controller", 0)
	hook := "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/"
	f.kube.Put(t, hook+"kyverno-left", `{"kind":"ValidatingWebhookConfiguration","apiVersion":"admissionregistration.k8s.io/v1","metadata":{"labels":{"webhook.kyverno.io/managed-by":"kyverno"}}}`,
		hook+"other", `{"kind":"ValidatingWebhookConfiguration","apiVersion":"admissionregistration.k8s.io/v1"}`)
	f.again(run)
	f.done(run, nil)
	if f.kube.Object(hook+"kyverno-left") != "" || f.kube.Object(hook+"other") == "" || f.kube.Object(policy+"by-hand") == "" || f.brick("kyverno") != "" {
		t.Errorf("after the uninstall: %v", f.kube.Paths("yverno"))
	}
}

// The charts are the ones this program was tested with, and make what it expects.
func TestCharts(t *testing.T) {
	all := maps.Clone(addOns)
	all["plugin"] = barman
	for name, a := range all {
		chart, err := a.Chart()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.TrimPrefix(chart.Metadata.AppVersion, "v"); got != a.version {
			t.Errorf("%s installs %s, not %s", name, got, a.version)
		}
	}
}
