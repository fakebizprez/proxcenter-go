package k8sbricks

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

const (
	operatorSpace = "/api/v1/namespaces/cnpg-system"
	operatorApps  = "/apis/apps/v1/namespaces/cnpg-system/deployments/"
	definition    = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"
	balancers     = "/apis/metallb.io/v1beta1/namespaces/metallb-system/"
)

func databases(options map[string]any) map[string]any {
	return map[string]any{"brick": "databases", "options": options}
}

func (f *fixture) object(path string) k8s.Object {
	f.t.Helper()
	o, err := k8s.Decode([]byte(f.kube.Object(path)))
	if err != nil {
		f.t.Fatalf("%s: %v", path, err)
	}
	return o.(k8s.Object)
}

// shown is what the page of the add-ons has.
func (f *fixture) shown() (out struct {
	Detection struct{ Databases string }
	Versions  map[string]string
}) {
	c := apitest.Call(f.t, f.k, "", "id", "one")
	if err := show(c); err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal(c.W.(*httptest.ResponseRecorder).Body.Bytes(), &out); err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *fixture) pair(name string) (cert, key []byte) {
	secret := f.object(operatorSpace + "/secrets/" + name)
	if k8s.Text(secret, "type") != "kubernetes.io/tls" || !k8s.Ours(secret) {
		f.t.Errorf("the Secret %s is %v", name, secret)
	}
	read := func(key string) []byte {
		if raw := k8s.Text(secret, "stringData", key); raw != "" {
			return []byte(raw)
		}
		raw, _ := base64.StdEncoding.DecodeString(k8s.Text(secret, "data", key))
		return raw
	}
	return read("tls.crt"), read("tls.key")
}

func TestDatabasesAddOn(t *testing.T) {
	f := setUp(t)
	balancer := map[string]any{"brick": "metallb", "options": map[string]any{"range": "10.0.0.50-10.0.0.60", "cidr": "10.0.0.0/24"}}
	want := databases(map[string]any{"range": "10.0.0.64/28", "cidr": "10.0.0.0/24", "gateway": "10.0.0.1"})
	if got := f.shown(); got.Detection.Databases != "" || got.Versions["databases"] != "1.31.0" {
		t.Errorf("before: %+v", got)
	}
	if _, err := f.install("root", want); code(err) != "no_metallb" {
		t.Fatalf("without MetalLB: %s", code(err))
	}
	f.done(f.install("root", balancer))
	for name, c := range map[string][2]string{
		"a node":               {"10.0.0.10-10.0.0.20", `{"address":"10.0.0.11","error":"range_conflict","reason":"reserved"}`},
		"the gateway":          {"10.0.0.1-10.0.0.5", `{"address":"10.0.0.1","error":"range_conflict","reason":"reserved"}`},
		"addresses of MetalLB": {"10.0.0.55-10.0.0.70", `{"error":"range_conflict","reason":"in_use"}`},
		"no range":             {"", "invalid_request"},
		"half a range":         {"10.0.0.9", `{"error":"invalid_range","reason":"invalid_format"}`},
	} {
		if _, err := f.install("root", databases(map[string]any{"range": c[0], "cidr": "10.0.0.0/24", "gateway": "10.0.0.1"})); code(err) != c[1] {
			t.Errorf("%s: %s", name, code(err))
		}
	}
	if _, err := f.install("root", databases(map[string]any{"pool": "public"})); code(err) != "range_required" {
		t.Errorf("a pool of our own MetalLB: %s", code(err))
	}

	// It stops between the two charts, and goes on there.
	f.kube.Refuse("PATCH "+operatorApps+"plugin-barman-cloud", 403)
	run, err := f.install("root", want)
	if err != nil {
		t.Fatal(err)
	}
	if status, story := k8stest.Story(t, f.k, run); status != k8sruns.Failed || f.kube.Object(operatorApps+"cloudnative-pg") == "" || f.kube.Object(balancers+"ipaddresspools/pxc-databases") != "" {
		t.Fatalf("%s: %s", status, story)
	}
	f.kube.Refuse("PATCH "+operatorApps+"plugin-barman-cloud", 0)
	cert, _ := f.pair("barman-cloud-server-tls")
	f.kube.Calls()
	f.again(run)
	f.done(run, nil)
	if calls := strings.Join(f.kube.Changes(), "\n"); strings.Contains(calls, "deployments/cloudnative-pg") || strings.Contains(calls, "barman-cloud-server-tls") {
		t.Errorf("the operator was installed twice:\n%s", calls)
	}

	// What is there now.
	if got := f.shown(); got.Detection.Databases != "proxcenter" || f.brick("databases") != "installed" {
		t.Errorf("after: %+v, %s", got, f.brick("databases"))
	}
	for name, image := range map[string]string{"cloudnative-pg": "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0", "plugin-barman-cloud": "ghcr.io/cloudnative-pg/plugin-barman-cloud:v0.16.0"} {
		pod := k8s.At(f.object(operatorApps+name), "spec", "template", "spec")
		// Without either of them, nobody replaces a lost primary.
		if n := k8s.Int(f.object(operatorApps+name), "spec", "replicas"); n != 2 || k8s.Text(k8s.Items(pod, "containers")[0], "image") != image {
			t.Errorf("%s has %d replicas of %v", name, n, pod)
		}
		spread := k8s.Items(pod, "topologySpreadConstraints")
		if len(spread) != 1 || k8s.Text(spread[0], "topologyKey") != "kubernetes.io/hostname" || k8s.Text(spread[0], "labelSelector", "matchLabels", "app.kubernetes.io/name") != k8s.Text(f.object(operatorApps+name), "spec", "selector", "matchLabels", "app.kubernetes.io/name") {
			t.Errorf("%s may stand on one node alone: %v", name, spread)
		}
	}
	if c := k8s.Texts(f.object(operatorSpace+"/configmaps/cnpg-controller-manager-config"), "data"); c["CERTIFICATE_DURATION"] != "3650" {
		t.Errorf("the settings are %v", c)
	}
	if c := k8s.Texts(f.object(operatorSpace+"/configmaps/plugin-barman-cloud-config"), "data"); c["SIDECAR_IMAGE"] != "ghcr.io/cloudnative-pg/plugin-barman-cloud-sidecar:v0.16.0" {
		t.Errorf("the settings of the plugin are %v", c)
	}
	if p := f.kube.Paths("cert-manager"); len(p) > 0 {
		t.Errorf("cert-manager is asked for %v", p)
	}
	pool := f.object(balancers + "ipaddresspools/pxc-databases")
	if got := k8s.Strings(pool, "spec", "addresses"); len(got) != 1 || got[0] != "10.0.0.64-10.0.0.79" || k8s.At(pool, "spec", "autoAssign") != false {
		t.Errorf("the pool is %v", pool)
	}
	if got := k8s.Strings(f.object(balancers+"l2advertisements/pxc-databases"), "spec", "ipAddressPools"); len(got) != 1 || got[0] != "pxc-databases" {
		t.Errorf("announced is %v", got)
	}
	// etcd takes no Secret above a mebibyte.
	for _, name := range []string{"cloudnative-pg", "plugin-barman-cloud"} {
		raw, _ := base64.StdEncoding.DecodeString(k8s.Text(f.object(operatorSpace+"/secrets/sh.helm.release.v1."+name+".v1"), "data", "release"))
		if len(raw) == 0 || len(raw) > 900<<10 {
			t.Errorf("the release %s has %d bytes", name, len(raw))
		}
	}
	f.trust()

	// Again: the certificate stays, and so do addresses that are in use.
	service := `{"kind":"Service","apiVersion":"v1","metadata":{"annotations":{"metallb.io/address-pool":"pxc-databases"}},"spec":{"type":"LoadBalancer"},"status":{"loadBalancer":{"ingress":[{"ip":"10.0.0.70"}]}}}`
	f.kube.Put(t, "/api/v1/namespaces/pxc-db-a/services/db-lb", service)
	if _, err := f.install("root", databases(map[string]any{"range": "10.0.0.64/30", "cidr": "10.0.0.0/24"})); code(err) != `{"address":"10.0.0.70","error":"range_conflict","reason":"address_in_use"}` {
		t.Errorf("a range without an address in use: %s", code(err))
	}
	f.done(f.install("root", databases(map[string]any{"range": "10.0.0.64/27", "cidr": "10.0.0.0/24"})))
	if now, _ := f.pair("barman-cloud-server-tls"); string(now) != string(cert) {
		t.Error("another installation made another certificate")
	}
	if got := k8s.Strings(f.object(balancers+"ipaddresspools/pxc-databases"), "spec", "addresses"); len(got) != 1 || got[0] != "10.0.0.64-10.0.0.95" {
		t.Errorf("the pool is %v", got)
	}
	// MetalLB is needed now, and may not take these addresses.
	if _, err := f.uninstall("root", "metallb"); code(err) != "needed_by_databases" {
		t.Errorf("MetalLB goes: %s", code(err))
	}
	balancer["options"] = map[string]any{"range": "10.0.0.60-10.0.0.66", "cidr": "10.0.0.0/24"}
	if _, err := f.install("root", balancer); code(err) != `{"error":"range_conflict","reason":"in_use"}` {
		t.Errorf("MetalLB takes the addresses of databases: %s", code(err))
	}

	// A database holds the operator, whoever made it.
	f.kube.Put(t, "/apis/postgresql.cnpg.io/v1/namespaces/shop/clusters/pg", `{"kind":"Cluster","apiVersion":"postgresql.cnpg.io/v1"}`)
	if _, err := f.uninstall("root", "databases"); code(err) != `{"databases":["shop/pg"],"error":"databases_exist"}` {
		t.Errorf("an uninstall with a database: %s", code(err))
	}
	f.kube.Put(t, "/apis/postgresql.cnpg.io/v1/namespaces/shop/clusters/pg", "")
	apitest.Exec(t, f.k, `INSERT INTO backup_targets (id, tenant_id, name, endpoint, bucket, access_key, secret_key_enc, updated_at) VALUES ('b', 'default', 'b', 'x', 'x', 'x', 'x', now())`,
		`INSERT INTO database_platforms (id, cluster_id, name, storage_class, target_id, versions, instances, days, keep_days, created_at, updated_at) VALUES ('p', 'one', 'Main', 'x', 'b', '{18}', '{1}', 7, 14, now(), now())`)
	if _, err := f.uninstall("root", "databases"); code(err) != "database_platform" {
		t.Errorf("an uninstall under a platform: %s", code(err))
	}
	apitest.Exec(t, f.k, `DELETE FROM database_platforms`)
	story := f.done(f.uninstall("root", "databases"))
	for _, gone := range []string{operatorApps, balancers + "ipaddresspools/pxc-databases", balancers + "l2advertisements/pxc-databases", operatorSpace + "/secrets/", "webhookconfigurations/cnpg"} {
		if left := f.kube.Paths(gone); len(left) > 0 {
			t.Errorf("there is still %v", left)
		}
	}
	// Deleting a kind would delete every object of it.
	if f.kube.Object(definition+"clusters.postgresql.cnpg.io") == "" || f.kube.Object(definition+"objectstores.barmancloud.cnpg.io") == "" || !strings.Contains(story, "clusters.postgresql.cnpg.io") {
		t.Errorf("the kinds are gone:\n%s", story)
	}
	if got := f.shown(); got.Detection.Databases != "" || f.brick("databases") != "" {
		t.Errorf("after the uninstall: %+v, %s", got, f.brick("databases"))
	}
	f.done(f.install("root", want))
}

// trust shows that the operator and the plugin accept each other: the operator knows
// only the certificate of the server, and the plugin only that of the client.
func (f *fixture) trust() {
	f.t.Helper()
	pool := func(cert []byte) *x509.CertPool {
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(cert) {
			f.t.Fatal("no certificate")
		}
		return p
	}
	server, serverKey := f.pair("barman-cloud-server-tls")
	client, clientKey := f.pair("barman-cloud-client-tls")
	serves, err := tls.X509KeyPair(server, serverKey)
	if err != nil {
		f.t.Fatal(err)
	}
	asks, err := tls.X509KeyPair(client, clientKey)
	if err != nil {
		f.t.Fatal(err)
	}
	if lasts := serves.Leaf.NotAfter.Sub(serves.Leaf.NotBefore).Hours() / 24; lasts < 3650 || lasts > 3655 {
		f.t.Errorf("the certificate lasts %.0f days", lasts)
	}
	meet := func(name string, roots, clients *x509.CertPool) error {
		a, b := net.Pipe()
		ended := make(chan error, 1)
		go func() {
			s := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{serves}, ClientCAs: clients, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13})
			_, err := io.WriteString(s, "hello")
			_ = a.Close()
			ended <- err
		}()
		c := tls.Client(b, &tls.Config{ServerName: name, RootCAs: roots, Certificates: []tls.Certificate{asks}, MinVersion: tls.VersionTLS13})
		_, err := io.ReadFull(c, make([]byte, 5))
		_ = b.Close()
		if theirs := <-ended; err == nil {
			err = theirs
		}
		return err
	}
	if err := meet("barman-cloud", pool(server), pool(client)); err != nil {
		f.t.Errorf("the plugin and the operator do not trust each other: %v", err)
	}
	if meet("other", pool(server), pool(client)) == nil || meet("barman-cloud", pool(client), pool(client)) == nil || meet("barman-cloud", pool(server), pool(server)) == nil {
		f.t.Error("another name or certificate was accepted")
	}
}

// A tenant cannot install it in a cluster of its own: the addresses are the provider's,
// and so are the databases.
func TestDatabasesOfTheProvider(t *testing.T) {
	f := setUp(t)
	apitest.Exec(t, f.k, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'msp', now(), now())`, `UPDATE kubernetes_clusters SET tenant_id = 'acme'`,
		`INSERT INTO user_tenants (user_id, tenant_id, joined_at) VALUES ('root', 'acme', now())`, `INSERT INTO rbac_user_roles (id, user_id, role_id, scope_type, tenant_id, granted_at) VALUES ('acme', 'root', 'role_super_admin', 'global', 'acme', now())`)
	c := apitest.Call(t, f.k, `{"brick": "databases", "options": {"range": "10.0.0.64/28", "cidr": "10.0.0.0/24"}}`, "id", "one")
	c.Caller.Tenant = "acme"
	if err := install(c); code(err) != "provider_only" || len(f.kube.Changes()) > 0 {
		t.Errorf("as a tenant: %v", err)
	}
}

// What others installed is shown and not touched, and their MetalLB can be used.
func TestForeignDatabases(t *testing.T) {
	f := setUp(t)
	kind := func(group, plural, name string) string {
		return `{"kind":"CustomResourceDefinition","apiVersion":"apiextensions.k8s.io/v1","spec":{"group":"` + group + `","names":{"plural":"` + plural + `","kind":"` + name + `"},"versions":[{"name":"v1","served":true},{"name":"v1beta1","served":true}]}}`
	}
	f.kube.Put(t, definition+"clusters.postgresql.cnpg.io", kind("postgresql.cnpg.io", "clusters", "Cluster"), definition+"ipaddresspools.metallb.io", kind("metallb.io", "ipaddresspools", "IPAddressPool"),
		balancers+"ipaddresspools/public", `{"kind":"IPAddressPool","apiVersion":"metallb.io/v1beta1"}`)
	want := databases(map[string]any{"pool": "public"})
	for name, path := range map[string][2]string{
		"an operator":          {"/apis/apps/v1/namespaces/pg/deployments/cnpg-controller-manager", `{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"labels":{"app.kubernetes.io/name":"cloudnative-pg"}}}`},
		"a database of others": {"/apis/postgresql.cnpg.io/v1/namespaces/shop/clusters/pg", `{"kind":"Cluster","apiVersion":"postgresql.cnpg.io/v1"}`},
	} {
		f.kube.Put(t, path[0], path[1])
		if _, err := f.install("root", want); code(err) != "present_foreign" || f.shown().Detection.Databases != "foreign" {
			t.Errorf("%s: %s", name, code(err))
		}
		f.kube.Put(t, path[0], "")
	}
	f.kube.Put(t, definition+"clusters.postgresql.cnpg.io", "")
	if _, err := f.install("root", databases(map[string]any{"pool": "other"})); code(err) != "unknown_pool" {
		t.Errorf("a pool that is not there: %s", code(err))
	}
	if _, err := f.install("root", databases(map[string]any{"range": "10.0.0.64/28", "cidr": "10.0.0.0/24"})); code(err) != "pool_required" {
		t.Errorf("a range for the MetalLB of others: %s", code(err))
	}
	const controller = "/apis/apps/v1/namespaces/lb/deployments/controller"
	f.kube.Put(t, controller, `{"kind":"Deployment","apiVersion":"apps/v1","spec":{"template":{"spec":{"containers":[{"name":"controller","image":"quay.io/metallb/controller:v0.13.12"}]}}}}`)
	if _, err := f.install("root", want); code(err) != "metallb_too_old" {
		t.Errorf("a MetalLB that does not know the annotations: %s", code(err))
	}
	f.kube.Put(t, controller, "")
	f.done(f.install("root", want))
	if p := f.kube.Paths("pxc-databases"); len(p) > 0 {
		t.Errorf("the MetalLB of others got %v", p)
	}
	f.done(f.uninstall("root", "databases"))
	if f.kube.Object(balancers+"ipaddresspools/public") == "" {
		t.Error("the pool of others is gone")
	}
}
