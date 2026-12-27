package databases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sbricks"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

type obj = map[string]any

type fixture struct {
	*testing.T
	k      *api.Kit
	kube   *k8stest.Server
	pve    *k8stest.PVE
	bucket *k8stest.Bucket
	runs   *k8sruns.Engine
}

const (
	classes     = "/apis/storage.k8s.io/v1/storageclasses/"
	definitions = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"
	class       = `{"kind":"StorageClass","apiVersion":"storage.k8s.io/v1","provisioner":"csi.proxmox.sinextra.dev","reclaimPolicy":"Delete","allowVolumeExpansion":true,"parameters":{"storage":"fast"}}`
)

func aNode(name, zone, more string) string {
	return `{"kind":"Node","apiVersion":"v1","metadata":{"labels":{"topology.kubernetes.io/zone":"` + zone + `"}},"spec":{` + more + `},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.1` + name[1:] + `"}],"conditions":[{"type":"Ready","status":"True"}]}}`
}

// setUp makes a cluster that can serve databases, and two tenants with a virtual
// datacenter each.
func setUp(t *testing.T) *fixture {
	k := apitest.New(t)
	f := &fixture{T: t, k: k, kube: k8stest.New(t), pve: k8stest.NewPVE(t), bucket: k8stest.NewPlainBucket(t), runs: k8sruns.Of(k)}
	f.kube.Live()
	f.kube.Register(t, k, "one")
	f.pve.Register(t, k, "lab")
	f.bucket.Register(t, k, "store")
	k8sbricks.Register(k)
	Register(k)
	f.pve.Storages[0]["shared"] = 1
	for i := range 3 {
		name := fmt.Sprintf("n%d", i+1)
		f.kube.Put(t, "/api/v1/nodes/"+name, aNode(name, "pve"+name[1:], ""))
	}
	f.kube.Put(t, classes+"proxmox-fast", class,
		definitions+"ipaddresspools.metallb.io", `{"kind":"CustomResourceDefinition","apiVersion":"apiextensions.k8s.io/v1","spec":{"group":"metallb.io","names":{"plural":"ipaddresspools","kind":"IPAddressPool"},"versions":[{"name":"v1beta1","served":true}]}}`)
	apitest.Exec(t, k, `INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('m', 'default', 'one', 'metallb', 'installed', '{"range": "10.0.0.50-10.0.0.60"}', 'root', now())`,
		`INSERT INTO k8s_csi_identities (cluster_id, tenant_id, connection_id, pve_user, token_id, managed, storages, vmids, updated_at) VALUES ('one', 'default', 'lab', 'x@pve', 'x@pve!csi', true, '{fast}', '{}', now())`,
		`INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now()), ('rival', 'rival', 'Rival', 'iaas', now(), now())`,
		`INSERT INTO vdcs (id, tenant_id, connection_id, name, slug, pve_pool_name, enabled, created_at, updated_at) VALUES ('shop', 'acme', 'lab', 'Shop', 'shop', 'pool-shop', true, now(), now()), ('other', 'rival', 'lab', 'Other', 'other', 'pool-other', true, now(), now())`)
	return f
}

// wish is a platform that fits the cluster of setUp.
func wish(change ...func(obj)) obj {
	w := obj{"name": "Main", "cluster": "one", "storageClass": "proxmox-fast", "addresses": obj{"range": "10.0.0.64/28", "cidr": "10.0.0.0/24", "gateway": "10.0.0.1"}, "target": "store", "versions": []string{"17", "18"}, "instances": []int{1, 3},
		"sizes": []obj{{"name": "small", "vcpus": 1, "memoryMb": 2048}, {"name": "large", "vcpus": 4, "memoryMb": 16384}}, "days": 7, "keepDays": 14, "allow": obj{"addresses": true, "networks": true, "shared": []string{"192.0.2.10"}}}
	for _, f := range change {
		f(w)
	}
	return w
}

const base = "/api/v1/admin/database-platforms"

func (f *fixture) ask(user, method, path string, body any, headers ...string) (status int, out obj) {
	f.Helper()
	text := ""
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			f.Fatal(err)
		}
		text = string(raw)
	}
	w := apitest.Ask(f.T, f.k, user, method, path, text, headers...)
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		f.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
	}
	return w.Code, out
}

// made makes the platform, and returns its id.
func (f *fixture) made(change ...func(obj)) string {
	f.Helper()
	status, out := f.ask("root", "POST", base, wish(change...))
	if status != http.StatusAccepted {
		f.Fatalf("%d %v", status, out)
	}
	f.runs.Wait()
	if status, story := k8stest.Story(f.T, f.k, ""); status != k8sruns.Done {
		f.Fatalf("%s: %s", status, story)
	}
	return out["data"].(obj)["id"].(string)
}

// written stores a platform without a run, for tests that are not about it.
func (f *fixture) written() {
	apitest.Exec(f.T, f.k, `INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, lets_addresses, lets_networks, nat_addresses, created_at, updated_at)
		VALUES ('p', 'one', 'Main', 'proxmox-fast', 'store', '{17,18}', '{1,3}', 7, 14, true, true, '{192.0.2.10}', now(), now())`, `INSERT INTO database_sizes VALUES ('p', 'small', 1, 2048)`)
}

func (f *fixture) count(sql string) (n int) {
	f.Helper()
	if err := f.k.DB.QueryRow(f.Context(), sql).Scan(&n); err != nil {
		f.Fatal(err)
	}
	return n
}

func codes(v any) (out []string) {
	all, _ := v.([]any)
	for _, one := range all {
		out = append(out, one.(obj)["code"].(string))
	}
	slices.Sort(out)
	return out
}

func (f *fixture) check(change ...func(obj)) (problems, warnings []string, all obj) {
	f.Helper()
	status, out := f.ask("root", "POST", base+"/check", wish(change...))
	if status != http.StatusOK {
		f.Fatalf("%d %v", status, out)
	}
	all = out["data"].(obj)
	return codes(all["problems"]), codes(all["warnings"]), all
}

func set(key string, v any) func(obj) { return func(w obj) { w[key] = v } }

// version makes the cluster say another version.
func (f *fixture) version(minor string) {
	f.kube.Answer("GET /version", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"major":"1","minor":"%s"}`, minor)
	})
}

func TestPlatformCheck(t *testing.T) {
	plain := []string{"BUCKET_PLAIN"} // the bucket of the test has no certificate
	for name, c := range map[string]struct {
		before             func(*fixture)
		wish               []func(obj)
		problems, warnings []string
	}{
		"a good one":             {warnings: plain},
		"one instance, one node": {before: func(f *fixture) { f.kube.Put(f.T, "/api/v1/nodes/n2", "", "/api/v1/nodes/n3", "") }, wish: []func(obj){set("instances", []int{1})}, warnings: plain},
		"projects": {before: func(f *fixture) {
			apitest.Exec(f.T, f.k, `INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'one', 'web', now(), now())`)
		}, problems: []string{"HAS_PROJECTS"}, warnings: plain},
		"a platform already":           {before: (*fixture).written, problems: []string{"CLUSTER_TAKEN"}, warnings: plain},
		"an old Kubernetes":            {before: func(f *fixture) { f.version("32") }, problems: []string{"KUBERNETES_TOO_OLD"}, warnings: plain},
		"an untested one":              {before: func(f *fixture) { f.version("34+") }, warnings: []string{"BUCKET_PLAIN", "KUBERNETES_UNTESTED"}},
		"a very new one":               {before: func(f *fixture) { f.version("38") }, warnings: []string{"BUCKET_PLAIN", "KUBERNETES_UNTESTED"}},
		"the oldest that is supported": {before: func(f *fixture) { f.version("35") }, warnings: plain},
		"no MetalLB": {before: func(f *fixture) {
			apitest.Exec(f.T, f.k, `DELETE FROM k8s_infra_bricks`)
			f.kube.Put(f.T, definitions+"ipaddresspools.metallb.io", "")
		}, problems: []string{"NO_METALLB"}, warnings: plain},
		"a MetalLB of others, and no pool": {before: func(f *fixture) { apitest.Exec(f.T, f.k, `DELETE FROM k8s_infra_bricks`) }, problems: []string{"POOL_REQUIRED"}, warnings: plain},
		"a pool of others":                 {before: others("quay.io/metallb/controller:v0.14.9"), wish: []func(obj){set("addresses", obj{"pool": "public"})}, warnings: plain},
		"a MetalLB of others, too old":     {before: others("quay.io/metallb/controller:v0.14.8"), wish: []func(obj){set("addresses", obj{"pool": "public"})}, problems: []string{"METALLB_TOO_OLD"}, warnings: plain},
		"an old one from somebody else":    {before: others("registry.example.test:5000/bitnami/metallb-controller:0.13.12-debian-11-r0"), wish: []func(obj){set("addresses", obj{"pool": "public"})}, problems: []string{"METALLB_TOO_OLD"}, warnings: plain},
		"one that does not say its age":    {before: others("quay.io/metallb/controller@sha256:0123"), wish: []func(obj){set("addresses", obj{"pool": "public"})}, warnings: []string{"BUCKET_PLAIN", "METALLB_UNKNOWN"}},
		"no controller in sight":           {before: others("example.test/web:v0.1.0"), wish: []func(obj){set("addresses", obj{"pool": "public"})}, warnings: []string{"BUCKET_PLAIN", "METALLB_UNKNOWN"}},
		"addresses of MetalLB":             {wish: []func(obj){set("addresses", obj{"range": "10.0.0.55-10.0.0.70", "cidr": "10.0.0.0/24"})}, problems: []string{"RANGE_CONFLICT"}, warnings: plain},
		"addresses of another cluster": {before: func(f *fixture) {
			apitest.Exec(f.T, f.k, `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('two', 'default', 'Second', 'https://x', 'x', 'token', now()), ('far', 'acme', 'Far', 'https://x', 'x', 'token', now())`,
				`INSERT INTO k8s_infra_bricks (id, tenant_id, cluster_id, brick, status, options, updated_by, updated_at) VALUES ('d2', 'default', 'two', 'databases', 'installed', '{"range": "10.0.0.72-10.0.0.90"}', 'root', now()), ('m2', 'acme', 'far', 'metallb', 'installed', '{"range": "10.0.0.64/28"}', 'root', now())`)
		}, problems: []string{"RANGE_CONFLICT"}, warnings: plain},
		"no range":         {wish: []func(obj){set("addresses", obj{"range": "x", "cidr": "10.0.0.0/24"})}, problems: []string{"INVALID_RANGE"}, warnings: plain},
		"an unknown class": {wish: []func(obj){set("storageClass", "none")}, problems: []string{"NO_STORAGE_CLASS"}, warnings: plain},
		"a class that cannot grow": {before: func(f *fixture) {
			f.kube.Put(f.T, classes+"proxmox-fast", strings.Replace(class, `"allowVolumeExpansion":true`, `"allowVolumeExpansion":false`, 1))
		}, problems: []string{"STORAGE_CANNOT_GROW"}, warnings: plain},
		"a class that keeps volumes": {before: func(f *fixture) {
			f.kube.Put(f.T, classes+"proxmox-fast", strings.Replace(class, "Delete", "Retain", 1))
		}, problems: []string{"STORAGE_KEEPS_VOLUMES"}, warnings: plain},
		"a class without a word about it": {before: func(f *fixture) {
			f.kube.Put(f.T, classes+"proxmox-fast", strings.Replace(class, `"reclaimPolicy":"Delete",`, "", 1))
		}, warnings: plain},
		"a storage of one node": {before: func(f *fixture) { f.pve.Storages[0]["shared"] = 0 }, warnings: []string{"BUCKET_PLAIN", "STORAGE_ON_ONE_NODE"}},
		"a bucket that is gone": {wish: []func(obj){set("target", "none")}, problems: []string{"NO_BUCKET"}},
		"a bucket of a tenant":  {before: func(f *fixture) { apitest.Exec(f.T, f.k, `UPDATE backup_targets SET tenant_id = 'acme'`) }, problems: []string{"NO_BUCKET"}},
		"a bucket that does not answer": {before: func(f *fixture) {
			f.bucket.Trouble = func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(http.StatusForbidden); return true }
		}, problems: []string{"BUCKET"}, warnings: plain},
		"a certificate nobody checks": {before: func(f *fixture) {
			k8stest.NewBucket(f.T).Register(f.T, f.k, "unchecked")
		}, wish: []func(obj){set("target", "unchecked")}, problems: []string{"BUCKET_UNCHECKED"}},
		"a certificate that cannot be checked": {before: func(f *fixture) {
			k8stest.NewBucket(f.T).Register(f.T, f.k, "unknown")
			apitest.Exec(f.T, f.k, `UPDATE backup_targets SET skip_tls_verify = false WHERE id = 'unknown'`)
		}, wish: []func(obj){set("target", "unknown")}, problems: []string{"BUCKET"}},
		"the bucket of Velero": {before: func(f *fixture) {
			apitest.Exec(f.T, f.k, `INSERT INTO kubernetes_clusters (id, tenant_id, name, api_server_url, credential_enc, credential_type, updated_at) VALUES ('two', 'default', 'Second', 'https://x', 'x', 'token', now())`,
				`INSERT INTO k8s_velero_settings (cluster_id, tenant_id, target_id, status, updated_at) VALUES ('two', 'default', 'store', 'installed', now())`)
		}, problems: []string{"BUCKET_IN_USE"}, warnings: plain},
		"an operator of others": {before: func(f *fixture) {
			f.kube.Put(f.T, definitions+"clusters.postgresql.cnpg.io", `{"kind":"CustomResourceDefinition","apiVersion":"apiextensions.k8s.io/v1","spec":{"group":"postgresql.cnpg.io","names":{"plural":"clusters","kind":"Cluster"},"versions":[{"name":"v1"}]}}`,
				"/apis/apps/v1/namespaces/pg/deployments/cnpg", `{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"labels":{"app.kubernetes.io/name":"cloudnative-pg"}}}`)
		}, problems: []string{"PRESENT_FOREIGN"}, warnings: plain},
		"two nodes that take pods": {before: func(f *fixture) {
			f.kube.Put(f.T, "/api/v1/nodes/n3", aNode("n3", "pve3", `"taints":[{"key":"node-role.kubernetes.io/control-plane","effect":"NoSchedule"}]`))
		}, problems: []string{"TOO_FEW_NODES"}, warnings: plain},
		"a cordoned node":   {before: func(f *fixture) { f.kube.Put(f.T, "/api/v1/nodes/n3", aNode("n3", "pve3", `"unschedulable":true`)) }, problems: []string{"TOO_FEW_NODES"}, warnings: plain},
		"two Proxmox nodes": {before: func(f *fixture) { f.kube.Put(f.T, "/api/v1/nodes/n3", aNode("n3", "pve2", "")) }, warnings: []string{"BUCKET_PLAIN", "ON_FEW_HOSTS"}},
		"rules that refuse": {before: func(f *fixture) {
			apitest.Exec(f.T, f.k, `INSERT INTO k8s_policy_settings (cluster_id, tenant_id, rules, fail_closed, updated_at) VALUES ('one', 'default', '{"require-resources":{"enabled":true,"mode":"Enforce"},"disallow-latest":{"enabled":true,"mode":"Audit"}}', false, now())`)
		}, warnings: []string{"BUCKET_PLAIN", "RULES"}},
		"a cluster that is down": {before: func(f *fixture) { f.kube.Close() }, problems: []string{"UNREACHABLE"}, warnings: plain},
		"all at once": {before: func(f *fixture) {
			f.version("30")
			apitest.Exec(f.T, f.k, `DELETE FROM k8s_infra_bricks`, `INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'one', 'web', now(), now())`)
			f.kube.Put(f.T, definitions+"ipaddresspools.metallb.io", "", "/api/v1/nodes/n3", "", classes+"proxmox-fast", `{"kind":"StorageClass","apiVersion":"storage.k8s.io/v1","reclaimPolicy":"Retain"}`,
				definitions+"clusters.postgresql.cnpg.io", `{"kind":"CustomResourceDefinition","apiVersion":"apiextensions.k8s.io/v1","spec":{"group":"postgresql.cnpg.io","names":{"plural":"clusters","kind":"Cluster"},"versions":[{"name":"v1"}]}}`,
				"/apis/postgresql.cnpg.io/v1/namespaces/shop/clusters/pg", `{"kind":"Cluster"}`)
		}, wish: []func(obj){set("target", "none")}, problems: []string{"HAS_PROJECTS", "KUBERNETES_TOO_OLD", "NO_BUCKET", "NO_METALLB", "PRESENT_FOREIGN", "STORAGE_CANNOT_GROW", "STORAGE_KEEPS_VOLUMES", "TOO_FEW_NODES"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := setUp(t)
			if c.before != nil {
				c.before(f)
			}
			problems, warnings, all := f.check(c.wish...)
			if !slices.Equal(problems, c.problems) || !slices.Equal(warnings, c.warnings) {
				t.Fatalf("%v", all)
			}
			if name != "a cluster that is down" && len(f.kube.Changes()) > 0 || f.count(`SELECT count(*) FROM k8s_runs`) > 0 {
				t.Error("a check changed something")
			}
			if len(problems) == 0 {
				return // TestPlatform makes one
			}
			// Making one refuses exactly what the check found.
			status, out := f.ask("root", "POST", base, wish(c.wish...))
			if status != http.StatusConflict || out["code"] != "NOT_FIT" || !slices.Equal(codes(out["check"].(obj)["problems"]), c.problems) || f.count(`SELECT count(*) FROM database_platforms WHERE id <> 'p'`) > 0 {
				t.Errorf("making it: %d %v", status, out)
			}
		})
	}
}

// others makes a MetalLB with an image that somebody else installed, with the pool “public”.
func others(image string) func(*fixture) {
	return func(f *fixture) {
		apitest.Exec(f.T, f.k, `DELETE FROM k8s_infra_bricks WHERE brick = 'metallb'`)
		f.kube.Put(f.T, "/apis/metallb.io/v1beta1/namespaces/metallb-system/ipaddresspools/public", `{"kind":"IPAddressPool","apiVersion":"metallb.io/v1beta1","spec":{"addresses":["fd00::/64","10.0.0.66/31","10.0.0.80 - 10.0.0.90"]}}`,
			"/apis/apps/v1/namespaces/metallb-system/deployments/controller", `{"kind":"Deployment","apiVersion":"apps/v1","spec":{"template":{"spec":{"containers":[{"name":"controller","image":"`+image+`"}]}}}}`)
	}
}

// The words say what stands in the way.
func TestWordsOfTheCheck(t *testing.T) {
	f := setUp(t)
	for want, addresses := range map[string]obj{
		"10.0.0.12 belongs to a node, the API server, the gateway or the network itself": {"range": "10.0.0.12-10.0.0.20", "cidr": "10.0.0.0/24"},
		"MetalLB gives some of these addresses to other Services":                        {"range": "10.0.0.60-10.0.0.70", "cidr": "10.0.0.0/24"},
		"The addresses are not in their network":                                         {"range": "10.0.0.70-10.0.0.80", "cidr": "10.9.0.0/24"},
		"This is no range of up to 256 IPv4 addresses, such as 10.20.0.0/26":             {"range": "10.0.0.0/16", "cidr": "10.0.0.0/8"},
		"Name the addresses that databases get":                                          {"pool": "x"},
	} {
		if _, _, all := f.check(set("addresses", addresses)); len(all["problems"].([]any)) != 1 || all["problems"].([]any)[0].(obj)["text"] != want {
			t.Errorf("%v: %v", addresses, all["problems"])
		}
	}
}

func TestPlatform(t *testing.T) {
	f := setUp(t)
	for field, w := range map[string]func(obj){
		"name": set("name", "<b>"), "sizes": set("sizes", []obj{}), "versions": set("versions", []string{"16"}), "instances": set("instances", []int{2}), "days": set("days", 91), "keepDays": set("keepDays", 400),
		"allow": set("allow", obj{"shared": []string{"10.0.0.0/8"}}), "storageClass": set("storageClass", "../x"),
	} {
		if status, out := f.ask("root", "POST", base, wish(w)); status != http.StatusBadRequest || out["field"] != field {
			t.Errorf("%s: %d %v", field, status, out)
		}
	}
	if status, out := f.ask("root", "POST", base, wish(set("sizes", []obj{{"name": "a", "vcpus": 1, "memoryMb": 1024}, {"name": "a", "vcpus": 2, "memoryMb": 1024}}))); status != http.StatusBadRequest || out["field"] != "sizes" {
		t.Errorf("a size twice: %d %v", status, out)
	}
	if status, _ := f.ask("root", "POST", base, wish(set("cluster", "none"))); status != http.StatusNotFound {
		t.Errorf("a cluster that is not there: %d", status)
	}
	apitest.Exec(t, f.k, `UPDATE kubernetes_clusters SET tenant_id = 'acme'`)
	if status, _ := f.ask("root", "POST", base, wish()); status != http.StatusNotFound {
		t.Errorf("the cluster of a tenant: %d", status)
	}
	apitest.Exec(t, f.k, `UPDATE kubernetes_clusters SET tenant_id = 'default'`)

	id := f.made()
	if f.kube.Object("/apis/apps/v1/namespaces/cnpg-system/deployments/cloudnative-pg") == "" {
		t.Error("the operator is not there")
	}
	_, out := f.ask("root", "GET", base, nil)
	p := out["data"].([]any)[0].(obj)
	if p["id"] != id || p["clusterName"] != "one" || p["targetName"] != "store" || p["addOn"].(obj)["status"] != "installed" || p["addresses"].(obj)["range"] != "10.0.0.64/28" || len(p["sizes"].([]any)) != 2 || p["check"] != nil {
		t.Errorf("the list has %v", p)
	}
	if text := fmt.Sprint(p); strings.Contains(text, k8stest.BucketKey) {
		t.Error("the keys of the bucket are shown")
	}
	if status, out := f.ask("root", "GET", base+"/"+id, nil); status != 200 || len(codes(out["data"].(obj)["check"].(obj)["problems"])) > 0 {
		t.Errorf("one platform: %d %v", status, out)
	}

	// Another one is not made, and a change goes to the cluster only when it must.
	if status, _ := f.ask("root", "POST", base, wish(set("name", "Second"))); status != http.StatusConflict {
		t.Errorf("a second platform on the cluster: %d", status)
	}
	runs := f.count(`SELECT count(*) FROM k8s_runs`)
	if status, out := f.ask("root", "PUT", base+"/"+id, wish(set("name", "Other name"), set("sizes", []obj{{"name": "tiny", "vcpus": 1, "memoryMb": 512}}))); status != http.StatusAccepted || out["data"].(obj)["name"] != "Other name" || f.count(`SELECT count(*) FROM database_sizes`) != 1 || f.count(`SELECT count(*) FROM k8s_runs`) != runs {
		t.Errorf("a change: %d %v", status, out)
	}
	if status, out := f.ask("root", "PUT", base+"/"+id, wish(set("addresses", obj{"range": "10.0.0.64/27", "cidr": "10.0.0.0/24"}))); status != http.StatusAccepted {
		t.Errorf("more addresses: %d %v", status, out)
	}
	f.runs.Wait()
	if o := f.kube.Object("/apis/metallb.io/v1beta1/namespaces/metallb-system/ipaddresspools/pxc-databases"); !strings.Contains(o, "10.0.0.64-10.0.0.95") {
		t.Errorf("the pool is %s", o)
	}
	if status, _ := f.ask("root", "PUT", base+"/"+id, wish(set("cluster", "two"))); status != http.StatusBadRequest {
		t.Errorf("another cluster: %d", status)
	}
	if status, _ := f.ask("root", "PUT", base+"/none", wish()); status != http.StatusNotFound {
		t.Errorf("one that is not there: %d", status)
	}

	// With databases, what they rest on stays.
	f.k8sTarget("second")
	apitest.Exec(t, f.k, aDatabase("d1", id, "shop", "acme", "one", 1), `UPDATE databases SET allowed_shared = true, allowed_networks = '{x}', allowed_addresses = '{y}'`)
	for name, w := range map[string]func(obj){"another bucket": set("target", "second"), "no networks": set("allow", obj{"addresses": true, "shared": []string{"192.0.2.10"}}), "no public addresses": set("allow", obj{"networks": true, "shared": []string{"192.0.2.10"}}),
		"other shared addresses": set("allow", obj{"addresses": true, "networks": true, "shared": []string{"192.0.2.11"}})} {
		if status, out := f.ask("root", "PUT", base+"/"+id, wish(w)); status != http.StatusConflict || out["code"] != "IN_USE" {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	apitest.Exec(t, f.k, `UPDATE databases SET allowed_shared = false, leaving_shared = true`)
	if status, out := f.ask("root", "PUT", base+"/"+id, wish(set("allow", obj{"addresses": true, "networks": true, "shared": []string{"192.0.2.11"}}))); status != http.StatusConflict || out["code"] != "IN_USE" {
		t.Errorf("other shared addresses, while the old ones may get through: %d %v", status, out)
	}
	if status, out := f.ask("root", "DELETE", base+"/"+id, nil); status != http.StatusConflict || out["code"] != "IN_USE" {
		t.Errorf("deleting it with a database: %d %v", status, out)
	}
	apitest.Exec(t, f.k, `UPDATE databases SET kept_until = now()`)
	if status, out := f.ask("root", "DELETE", base+"/"+id, nil); status != http.StatusConflict || out["code"] != "IN_USE" {
		t.Errorf("deleting it with the backups of a database: %d %v", status, out)
	}
	apitest.Exec(t, f.k, `DELETE FROM databases`)
	if status, _ := f.ask("root", "DELETE", base+"/"+id, nil); status != 200 || f.count(`SELECT count(*) FROM database_platforms`) != 0 || f.brick() != "installed" {
		t.Errorf("deleting it: %d, the add-on is %q", status, f.brick())
	}
}

func (f *fixture) k8sTarget(id string) { f.bucket.Register(f.T, f.k, id) }

func (f *fixture) brick() (status string) {
	_ = f.k.DB.QueryRow(f.Context(), `SELECT status FROM k8s_infra_bricks WHERE brick = 'databases'`).Scan(&status)
	return status
}

func aDatabase(id, platform, vdc, tenant, name string, instances int) string {
	return fmt.Sprintf(`INSERT INTO databases (id, vdc_id, tenant_id, platform_id, cluster_id, namespace, name, object, image, size, vcpus, memory_mb, storage_gb, storage_class, instances, created_at)
		VALUES ('%s', '%s', '%s', '%s', 'one', 'pxc-db-%s', '%s', 'db-%s', 'x', 'small', 1, 2048, 20, 'proxmox-fast', %d, now())`, id, vdc, tenant, platform, vdc, name, id, instances)
}

// The same request twice makes one platform.
func TestPlatformOnce(t *testing.T) {
	f := setUp(t)
	var all sync.WaitGroup
	answers := make([]*httptest.ResponseRecorder, 4)
	raw, _ := json.Marshal(wish())
	for i := range answers {
		all.Go(func() { answers[i] = apitest.Ask(t, f.k, "root", "POST", base, string(raw), once.Header, "one") })
	}
	all.Wait()
	f.runs.Wait()
	made := 0
	for _, w := range answers {
		switch {
		case w.Code == http.StatusAccepted && w.Header().Get(once.Replayed) == "false":
			made++
		case w.Code == http.StatusAccepted || w.Code == http.StatusConflict && strings.Contains(w.Body.String(), "ONCE_RUNNING"):
		default:
			t.Errorf("%d %s", w.Code, w.Body)
		}
	}
	if made != 1 || f.count(`SELECT count(*) FROM database_platforms`) != 1 || f.count(`SELECT count(*) FROM k8s_runs`) != 1 {
		t.Errorf("made %d times", made)
	}
	if w := apitest.Ask(t, f.k, "root", "POST", base, string(raw), once.Header, "one"); w.Code != http.StatusAccepted || w.Header().Get(once.Replayed) != "true" {
		t.Errorf("sent again later: %d %s", w.Code, w.Body)
	}
}

func TestWhoSettlesPlatforms(t *testing.T) {
	f := setUp(t)
	f.written()
	k8stest.Person(t, f.k, "looks", looks)
	k8stest.Person(t, f.k, "changes", looks, settles)
	k8stest.Person(t, f.k, "both", looks, settles, "k8s.manage", "k8s.view")
	apitest.Exec(t, f.k, `INSERT INTO users (id, email, role, created_at, updated_at) VALUES ('tenant', 'tenant@example.test', 'user', now(), now())`, `INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('tenant', 'acme', true, now())`,
		`INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('tenant', 'tenant', 'role_super_admin', 'global', 'acme', now())`)
	grant := obj{"databases": 1, "vcpus": 1, "memoryMb": 1024, "storageGb": 10}
	for _, r := range []struct {
		method, path string
		body         any
		looks        bool
	}{
		{"GET", base, nil, true}, {"GET", base + "/p", nil, true}, {"POST", base, wish(), false}, {"POST", base + "/check", wish(), false}, {"PUT", base + "/p", wish(), false},
		{"PUT", base + "/p/grants/shop", grant, false}, {"DELETE", base + "/p/grants/shop", nil, false},
		{"GET", base + "/p/databases", nil, true}, {"GET", base + "/p/databases/x", nil, true}, {"POST", base + "/p/databases/x/settle", obj{"name": "x", "as": "gone"}, false},
		{"DELETE", base + "/p/databases/x?name=x", nil, false}, {"DELETE", base + "/p/databases/x/backups?name=x", nil, false}, {"DELETE", base + "/p", nil, false},
	} {
		for _, user := range []string{"", "tenant", "looks", "changes", "both"} {
			status, out := f.ask(user, r.method, r.path, r.body)
			want := user == "both" || r.looks && (user == "looks" || user == "changes")
			if got := status != http.StatusUnauthorized && status != http.StatusForbidden; got != want {
				t.Errorf("%s %s as %q: %d %v", r.method, r.path, user, status, out)
			}
		}
	}
	f.runs.Wait()
}

func TestGrants(t *testing.T) {
	f := setUp(t)
	f.written()
	grant := obj{"databases": 2, "vcpus": 8, "memoryMb": 16384, "storageGb": 100}
	if status, out := f.ask("root", "PUT", base+"/p/grants/shop", grant); status != 200 {
		t.Fatalf("%d %v", status, out)
	}
	for name, path := range map[string]string{"a vDC that is not there": "/p/grants/none", "a platform that is not there": "/none/grants/shop"} {
		if status, _ := f.ask("root", "PUT", base+path, grant); status != http.StatusNotFound {
			t.Errorf("%s: %d", name, status)
		}
	}
	if status, _ := f.ask("root", "PUT", base+"/p/grants/shop", obj{"databases": -1, "vcpus": 8, "memoryMb": 16384, "storageGb": 100}); status != http.StatusBadRequest {
		t.Errorf("less than nothing: %d", status)
	}
	const space = "/api/v1/namespaces/pxc-db-shop"
	f.kube.Put(t, space, `{"kind":"Namespace","apiVersion":"v1","metadata":{"uid":"u1","labels":{"app.kubernetes.io/managed-by":"proxcenter"}}}`)
	apitest.Exec(t, f.k, aDatabase("d1", "p", "shop", "acme", "one", 3), `INSERT INTO database_spaces VALUES ('p', 'shop', 'one', 'pxc-db-shop', 'u1')`)
	_, out := f.ask("root", "GET", base, nil)
	g := out["data"].([]any)[0].(obj)["grants"].([]any)[0].(obj)
	if used := g["used"].(obj); g["vdcName"] != "Shop" || g["tenantName"] != "Acme" || used["databases"] != 1.0 || used["vcpus"] != 3.0 || used["memoryMb"] != 6144.0 || used["storageGb"] != 60.0 {
		t.Errorf("the grant is %v", g)
	}
	// A lower limit takes nothing away.
	if status, _ := f.ask("root", "PUT", base+"/p/grants/shop", obj{"databases": 0, "vcpus": 0, "memoryMb": 0, "storageGb": 0}); status != 200 || f.count(`SELECT count(*) FROM databases`) != 1 {
		t.Errorf("a lower limit: %d", status)
	}
	for _, state := range []string{`NULL`, `now()`} {
		apitest.Exec(t, f.k, `UPDATE databases SET kept_until = `+state)
		if status, out := f.ask("root", "DELETE", base+"/p/grants/shop", nil); status != http.StatusConflict || out["code"] != "IN_USE" || f.kube.Object(space) == "" {
			t.Errorf("a grant with a database (%s): %d %v", state, status, out)
		}
	}
	apitest.Exec(t, f.k, `DELETE FROM databases`)

	// The namespace goes with it only when it is ours, and has no database that the
	// server does not know.
	left := func(what string) {
		t.Helper()
		status, out := f.ask("root", "DELETE", base+"/p/grants/shop", nil)
		if status != 200 || f.kube.Object(space) == "" || fmt.Sprint(out["data"].(obj)["left"]) != "[pxc-db-shop]" {
			t.Errorf("%s: %d %v", what, status, out)
		}
		if status, _ := f.ask("root", "PUT", base+"/p/grants/shop", grant); status != 200 {
			t.Fatal(status)
		}
		apitest.Exec(t, f.k, `INSERT INTO database_spaces VALUES ('p', 'shop', 'one', 'pxc-db-shop', 'u1')`)
	}
	f.kube.Put(t, "/apis/postgresql.cnpg.io/v1/namespaces/pxc-db-shop/clusters/db-x", `{"kind":"Cluster"}`)
	left("a database that nobody knows")
	f.kube.Put(t, "/apis/postgresql.cnpg.io/v1/namespaces/pxc-db-shop/clusters/db-x", "", space+"/persistentvolumeclaims/old", `{"kind":"PersistentVolumeClaim"}`)
	left("a volume that somebody may miss")
	f.kube.Put(t, space+"/persistentvolumeclaims/old", "", space, "", space, `{"kind":"Namespace","apiVersion":"v1","metadata":{"uid":"u2","labels":{"app.kubernetes.io/managed-by":"proxcenter"}}}`)
	left("another uid")
	f.kube.Put(t, space, "", space, `{"kind":"Namespace","apiVersion":"v1","metadata":{"uid":"u1"}}`)
	left("no label of ours")
	f.kube.Put(t, space, "", space, `{"kind":"Namespace","apiVersion":"v1","metadata":{"uid":"u1","labels":{"app.kubernetes.io/managed-by":"proxcenter"}}}`)
	if status, out := f.ask("root", "DELETE", base+"/p/grants/shop", nil); status != 200 || f.kube.Object(space) != "" || len(out["data"].(obj)["left"].([]any)) != 0 || f.count(`SELECT (SELECT count(*) FROM database_grants) + (SELECT count(*) FROM database_spaces)`) != 0 {
		t.Errorf("without a database: %d %v", status, out)
	}
	if status, _ := f.ask("root", "DELETE", base+"/p/grants/shop", nil); status != http.StatusNotFound {
		t.Errorf("again: %d", status)
	}
}

// A project that is being made is waited for, and then keeps the platform away.
func TestPlatformWaitsForProjects(t *testing.T) {
	f := setUp(t)
	err := apitest.Behind(t, f.k, []string{`INSERT INTO k8s_projects (id, tenant_id, cluster_id, name, created_at, updated_at) VALUES ('p1', 'default', 'one', 'web', now(), now())`}, func() error {
		return pgx.BeginFunc(t.Context(), f.k.DB, func(tx pgx.Tx) error { return (&platform{Cluster: "one"}).alone(t.Context(), tx) })
	})
	if said(err) != "409 HAS_PROJECTS" {
		t.Errorf("a project that was made meanwhile: %v", err)
	}
}

// A database that is being made is waited for, and then keeps its grant and platform.
func TestRemoveWaits(t *testing.T) {
	f := setUp(t)
	f.written()
	apitest.Exec(t, f.k, `INSERT INTO database_grants VALUES ('p', 'shop', 5, 5, 5000, 50)`)
	for _, path := range []string{"/p/grants/shop", "/p"} {
		var status int
		var out obj
		if err := apitest.Behind(t, f.k, []string{`SELECT FROM database_grants WHERE vdc_id = 'shop' FOR UPDATE`, aDatabase("d1", "p", "shop", "acme", "one", 1)}, func() error {
			status, out = f.ask("root", "DELETE", base+path, nil)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if status != http.StatusConflict || out["code"] != "IN_USE" || f.count(`SELECT count(*) FROM database_grants`) != 1 {
			t.Errorf("%s: %d %v", path, status, out)
		}
		apitest.Exec(t, f.k, `DELETE FROM databases`)
	}
}

// Many requests at once never take more than a grant has, whichever limit is the
// tight one.
func TestLastPlace(t *testing.T) {
	const at = 20
	for name, c := range map[string]struct {
		grant string // databases, processors, memory and storage
		want  need
		fits  int
	}{
		"databases": {"3, 1000, 1000000, 100000", need{1, 1024, 10, 1}, 3},
		"vcpus":     {"100, 12, 1000000, 100000", need{2, 1024, 10, 3}, 2},
		"memoryMb":  {"100, 1000, 4096, 100000", need{1, 1024, 10, 1}, 4},
		"storageGb": {"100, 1000, 1000000, 59", need{1, 1024, 10, 3}, 1},
		"nothing":   {"0, 0, 0, 0", need{1, 1024, 10, 1}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			f := setUp(t)
			f.written()
			apitest.Exec(t, f.k, `INSERT INTO database_grants VALUES ('p', 'shop', `+c.grant+`), ('p', 'other', 100, 1000, 1000000, 100000)`, aDatabase("theirs", "p", "other", "rival", "x", 3))
			errs := make([]error, at)
			var all sync.WaitGroup
			for i := range errs {
				all.Go(func() {
					errs[i] = pgx.BeginFunc(t.Context(), f.k.DB, func(tx pgx.Tx) error {
						if err := reserve(t.Context(), tx, "p", "shop", need{}, c.want); err != nil {
							return err
						}
						_, err := tx.Exec(t.Context(), aDatabase(fmt.Sprintf("d%02d", i), "p", "shop", "acme", fmt.Sprintf("n%d", i), c.want.Instances)+"")
						if err == nil {
							_, err = tx.Exec(t.Context(), `UPDATE databases SET vcpus = $2, memory_mb = $3, storage_gb = $4 WHERE id = $1`, fmt.Sprintf("d%02d", i), c.want.VCPUs, c.want.MemoryMB, c.want.StorageGB)
						}
						return err
					})
				})
			}
			all.Wait()
			fits := 0
			for _, err := range errs {
				if err == nil {
					fits++
					continue
				}
				limit := name
				if name == "nothing" {
					limit = "databases"
				}
				if r, ok := err.(*api.Refusal); !ok || r.Status != http.StatusConflict || r.Body.(obj)["code"] != "DATABASE_LIMIT" || r.Body.(obj)["limit"] != limit {
					t.Errorf("%v", err)
				}
			}
			if fits != c.fits || f.count(`SELECT count(*) FROM databases WHERE vdc_id = 'shop'`) != c.fits {
				t.Errorf("%d fit", fits)
			}
		})
	}
}

// What a vDC has already never counts against making it smaller.
func TestReserveChange(t *testing.T) {
	f := setUp(t)
	f.written()
	apitest.Exec(t, f.k, `INSERT INTO database_grants VALUES ('p', 'shop', 1, 2, 4096, 40)`, aDatabase("d1", "p", "shop", "acme", "one", 3))
	was := need{1, 2048, 20, 3} // more than the grant by now
	try := func(want need) error {
		return pgx.BeginFunc(t.Context(), f.k.DB, func(tx pgx.Tx) error { return reserve(t.Context(), tx, "p", "shop", was, want) })
	}
	for want, ok := range map[need]bool{{1, 2048, 20, 3}: true, {1, 2048, 20, 1}: true, {1, 1024, 20, 3}: true, {2, 2048, 20, 3}: false, {1, 2048, 21, 3}: false, {2, 2048, 40, 1}: true, {2, 2048, 41, 1}: true, {2, 2048, 61, 1}: false} {
		if err := try(want); (err == nil) != ok {
			t.Errorf("%v: %v", want, err)
		}
	}
	apitest.Exec(t, f.k, `UPDATE databases SET kept_until = now()`)
	if err := pgx.BeginFunc(t.Context(), f.k.DB, func(tx pgx.Tx) error { return reserve(t.Context(), tx, "p", "shop", need{}, need{2, 4096, 40, 1}) }); err != nil {
		t.Errorf("a kept database takes room: %v", err)
	}
	if err := pgx.BeginFunc(t.Context(), f.k.DB, func(tx pgx.Tx) error { return reserve(t.Context(), tx, "p", "other", need{}, need{1, 1, 1, 1}) }); err == nil || err.(*api.Refusal).Status != http.StatusNotFound {
		t.Errorf("without a grant: %v", err)
	}
}
