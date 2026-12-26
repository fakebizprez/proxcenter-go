package databases

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8s/k8stest"
	"github.com/fakebizprez/proxcenter-go/backend/k8stargets"
)

// To write the examples again after a wanted change:
//
//	go test ./backend/databases -run TestObjects -update
var update = flag.Bool("update", false, "write the stored examples")

func prefixes(all ...string) (out []netip.Prefix) {
	for _, p := range all {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func small() shape {
	return shape{ID: "c0123456789", Namespace: "pxc-db-abcdefghij", Name: "db-abcdefghijkl", Image: images["18"], Size: Size{"small", 1, 2048}, StorageGB: 20, Class: "proxmox-fast", Instances: 1, Pool: "pxc-databases", Days: 7, Server: "https://10.0.0.11:6443"}
}

func large() shape {
	s := small()
	s.Size, s.StorageGB, s.Instances, s.Spread, s.Address, s.Server = Size{"large", 4, 16384}, 500, 3, true, "10.20.0.15", "https://k8s.example.test:8443"
	s.From = prefixes("10.1.0.0/24", "203.0.113.10/32")
	return s
}

func again() shape {
	s, at := small(), time.Date(2026, 12, 24, 18, 30, 0, 123e6, time.UTC)
	s.Source, s.SourceAt = "db-zyxwvutsrqpo", &at
	return s
}

var (
	named   = &k8stargets.Target{Endpoint: "s3.example.test", Bucket: "backups", Folder: "pg", Region: "eu-1", AccessKey: "the-key", Secret: "the-secret"}
	numbers = &k8stargets.Target{Endpoint: "192.0.2.7:9000", Bucket: "backups", Insecure: true, AccessKey: "the-key", Secret: "the-secret"}
)

func object(t *testing.T, all []thing, kind string) k8s.Object {
	t.Helper()
	for _, one := range all {
		if one.Object["kind"] == kind {
			raw, err := json.Marshal(one.Object)
			if err != nil {
				t.Fatal(err)
			}
			o, err := k8s.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			return o.(k8s.Object)
		}
	}
	t.Fatalf("there is no %s", kind)
	return nil
}

// Everything that is sent, as stored examples.
func TestObjects(t *testing.T) {
	for name, all := range map[string][]thing{
		"space":    append(spaceThings("pxc-db-abcdefghij", grant{5, 16, 65536, 500}), keysThing("pxc-db-abcdefghij", named)),
		"one":      append([]thing{small().login("a-password")}, small().things(named)...),
		"restored": again().things(named),
		"three":    append([]thing{large().login("a-password")}, large().things(numbers)...),
	} {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.SetIndent("", "  ")
		if err := e.Encode(all); err != nil {
			t.Fatal(err)
		}
		file := "testdata/" + name + ".json"
		if *update {
			if err := os.WriteFile(file, b.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if want, err := os.ReadFile(file); err != nil || !bytes.Equal(want, b.Bytes()) {
			t.Errorf("%s is not what is made now, %v:\n%s", file, err, &b)
		}
		for _, one := range all {
			if one.Path == "" || !k8s.Ours(one.Object) || !strings.HasSuffix(one.Path, "/"+k8s.Name(one.Object)) {
				t.Errorf("%s: %q", name, one.Path)
			}
			if name != "space" && k8s.Text(one.Object, "metadata", "labels", label) != "c0123456789" {
				t.Errorf("%s does not say whose it is", one.Path)
			}
			for _, secret := range []string{"the-secret", "the-key", "a-password"} {
				raw, _ := json.Marshal(one.Object)
				if one.Object["kind"] != "Secret" && (bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString([]byte(secret))))) {
					t.Errorf("%s has a secret", one.Path)
				}
			}
		}
	}
}

// What one instance has and three do not may not decide where a pod runs or how
// PostgreSQL starts. Otherwise going from one to the other would restart the database.
func TestInstancesDoNotRestart(t *testing.T) {
	one, three := large(), large()
	one.Instances = 1
	a, b := object(t, one.things(named), "Cluster"), object(t, three.things(named), "Cluster")
	for _, path := range [][]string{{"spec", "affinity"}, {"spec", "topologySpreadConstraints"}, {"spec", "resources"}, {"spec", "postgresql", "parameters"}, {"spec", "imageName"}, {"spec", "inheritedMetadata"}} {
		if x, y := fmt.Sprint(k8s.At(a, path...)), fmt.Sprint(k8s.At(b, path...)); x != y || x == "<nil>" {
			t.Errorf("%v: %s and %s", path, x, y)
		}
	}
	if k8s.At(a, "spec", "postgresql", "synchronous") != nil || k8s.True(a, "spec", "enablePDB") || !k8s.True(b, "spec", "enablePDB") {
		t.Error("one instance waits for another one, or keeps its node from being emptied")
	}
}

// The kinds of the operator and its plugin, as the charts in this program bring them,
// know every field that is sent, and the stand-in for the operator makes a database of it.
func TestKindsKnowTheObjects(t *testing.T) {
	f := setUp(t)
	f.made()
	pg := f.kube.Postgres(f.bucket, "10.0.0.64", "10.0.0.65")
	schemas := map[string]any{}
	for _, plural := range []string{"clusters.postgresql.cnpg.io", "scheduledbackups.postgresql.cnpg.io", "backups.postgresql.cnpg.io", "objectstores.barmancloud.cnpg.io"} {
		o, err := k8s.Decode([]byte(f.kube.Object(definitions + plural)))
		if err != nil {
			t.Fatal(err)
		}
		schemas[k8s.Text(o, "spec", "names", "kind")] = k8s.At(k8s.Items(o, "spec", "versions")[0], "schema", "openAPIV3Schema")
	}
	target, err := k8stargets.OfProvider(apitest.Call(t, f.k, ""), f.k.DB, "store")
	if err != nil {
		t.Fatal(err)
	}
	client, err := k8s.Connect(k8s.Credential{Server: f.kube.URL, CA: f.kube.CA(), ServerName: "example.com", Kind: k8s.Token, Secret: k8stest.Token})
	if err != nil {
		t.Fatal(err)
	}
	fits := func(one thing) {
		t.Helper()
		raw, _ := json.Marshal(one.Object)
		o, _ := k8s.Decode(raw)
		if schema := schemas[k8s.Text(o, "kind")]; schema != nil {
			for _, wrong := range unknown(schema, o, "") {
				t.Errorf("%s: %s", k8s.Text(o, "kind"), wrong)
			}
		}
	}
	for _, one := range append(again().things(target), (&database{ID: "x", Namespace: "n", Object: "db-x", UID: "u"}).backupThing("db-x-1")) {
		fits(one)
	}
	put := func(all ...thing) {
		t.Helper()
		for _, one := range all {
			fits(one)
			if _, err := client.Send(t.Context(), http.MethodPatch, one.Path, one.Object, k8s.ApplyPatch); err != nil {
				t.Fatalf("%s: %v", one.Path, err)
			}
		}
	}
	put(append(spaceThings("pxc-db-abcdefghij", grant{5, 16, 65536, 500}), keysThing("pxc-db-abcdefghij", target))...)
	s := large()
	put(s.login("a-password"))
	put(s.things(target)...)
	cluster := func() any {
		o, err := client.Get(t.Context(), cnpg+"/"+s.Namespace+"/clusters/"+s.Name)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	if c := cluster(); k8s.Text(c, "status", "phase") != k8stest.Healthy || k8s.Int(c, "status", "readyInstances") != 3 || pg.Password(s.Name) != "a-password" {
		t.Fatalf("the database is %v", k8s.At(c, "status"))
	}
	if keys := f.bucket.Keys(); !slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, folderOf(s.Name)+"/"+s.Name+"/base/") }) {
		t.Errorf("the first backup is not in %v", keys)
	}
	if n := len(f.kube.Paths("/persistentvolumeclaims/" + s.Name)); n != 3 {
		t.Errorf("%d volumes", n)
	}
	// Another address stays away from a database that has one, and fewer instances or
	// other clients restart nothing.
	service, err := client.Get(t.Context(), core+"/"+s.Namespace+"/services/"+s.Name+"-lb")
	if err != nil || len(k8s.Items(service, "status", "loadBalancer", "ingress")) != 0 {
		t.Errorf("a fixed address that MetalLB does not have: %v %v", service["status"], err)
	}
	s.Address = ""
	put(s.things(target)...)
	if service, err = client.Get(t.Context(), core+"/"+s.Namespace+"/services/"+s.Name+"-lb"); err != nil || k8s.Text(k8s.Items(service, "status", "loadBalancer", "ingress")[0], "ip") != "10.0.0.64" {
		t.Errorf("the address is %v, %v", service["status"], err)
	}
	starts := pg.Restarts(s.Name)
	s.Instances, s.From, s.Address, s.StorageGB = 1, nil, "10.0.0.64", 600
	put(s.things(target)...)
	if c := cluster(); k8s.Int(c, "status", "readyInstances") != 1 || k8s.At(c, "spec", "postgresql", "synchronous") != nil || pg.Restarts(s.Name) != starts {
		t.Errorf("with one instance, after %d restarts: %v", pg.Restarts(s.Name)-starts, c)
	}
	s.Size = Size{"small", 1, 2048}
	put(s.things(target)...)
	if pg.Restarts(s.Name) != starts+1 {
		t.Errorf("another size: %d restarts", pg.Restarts(s.Name)-starts)
	}
}

// unknown compares a value with a schema of Kubernetes, and says what does not fit.
func unknown(schema, v any, at string) (out []string) {
	if k8s.True(schema, "x-kubernetes-preserve-unknown-fields") || k8s.True(schema, "x-kubernetes-int-or-string") {
		return nil
	}
	if all := k8s.Items(schema, "enum"); all != nil && !slices.Contains(all, v) {
		out = append(out, fmt.Sprintf("%s is %v, and not one of %v", at, v, all))
	}
	switch kind := k8s.Text(schema, "type"); v := v.(type) {
	case k8s.Object:
		if kind != "object" {
			return append(out, at+" is no "+kind)
		}
		for key, inner := range v {
			if of := k8s.At(schema, "properties", key); of != nil {
				out = append(out, unknown(of, inner, at+"."+key)...)
			} else if of := k8s.At(schema, "additionalProperties"); of != nil {
				out = append(out, unknown(of, inner, at+"."+key)...)
			} else if k8s.At(schema, "properties") != nil {
				out = append(out, at+"."+key+" is no field")
			}
		}
		for _, key := range k8s.Strings(schema, "required") {
			if v[key] == nil {
				out = append(out, at+"."+key+" is missing")
			}
		}
	case []any:
		if kind != "array" {
			return append(out, at+" is no "+kind)
		}
		for i, inner := range v {
			out = append(out, unknown(k8s.At(schema, "items"), inner, at+"["+strconv.Itoa(i)+"]")...)
		}
	case string:
		if kind != "string" {
			return append(out, at+" is no "+kind)
		}
		if form := k8s.Text(schema, "pattern"); form != "" && !regexp.MustCompile(form).MatchString(v) {
			out = append(out, at+" does not look like "+form)
		}
	case json.Number:
		if kind != "integer" && kind != "number" {
			out = append(out, at+" is no "+kind)
		}
	case bool:
		if kind != "boolean" {
			out = append(out, at+" is no "+kind)
		}
	}
	return out
}

// comesIn reports whether an address gets through both filters to the port of
// PostgreSQL, as Kubernetes reads them: an empty list lets everybody in.
func comesIn(t *testing.T, all []thing, ip string) (service, policy bool) {
	t.Helper()
	a := netip.MustParseAddr(ip)
	in := func(cidr string) bool { return netip.MustParsePrefix(cidr).Contains(a) }
	lb := k8s.Items(object(t, all, "Cluster"), "spec", "managed", "services", "additional")
	if len(lb) != 1 {
		t.Fatalf("%d services", len(lb))
	}
	ranges := k8s.Strings(lb[0], "serviceTemplate", "spec", "loadBalancerSourceRanges")
	service = len(ranges) == 0 || slices.ContainsFunc(ranges, in)
	for _, rule := range k8s.Items(object(t, all, "NetworkPolicy"), "spec", "ingress") {
		from := k8s.Items(rule, "from")
		policy = policy || len(from) == 0
		for _, peer := range from {
			if cidr := k8s.Text(peer, "ipBlock", "cidr"); cidr != "" && in(cidr) {
				policy = true
			} else if cidr == "" && k8s.Map(peer, "podSelector", "matchLabels") == nil {
				t.Errorf("any pod comes in: %v", peer)
			}
		}
	}
	return service, policy
}

func TestNobodyIsNotEverybody(t *testing.T) {
	for name, c := range map[string]struct {
		from    []netip.Prefix
		in, out []string
	}{
		"nobody":       {nil, nil, []string{"10.1.0.5", "203.0.113.10", "0.0.0.0", "192.0.2.10"}},
		"one address":  {prefixes("203.0.113.10/32"), []string{"203.0.113.10"}, []string{"203.0.113.11", "10.1.0.5"}},
		"also a range": {prefixes("10.1.0.0/24", "203.0.113.10/32"), []string{"203.0.113.10", "10.1.0.255"}, []string{"10.1.1.0", "203.0.113.9"}},
	} {
		s := large()
		s.From = c.from
		all := s.things(named)
		for want, list := range map[bool][]string{true: c.in, false: c.out} {
			for _, ip := range list {
				if service, policy := comesIn(t, all, ip); service != want || policy != want {
					t.Errorf("%s, %s: %v at the Service and %v at the pod", name, ip, service, policy)
				}
			}
		}
	}
	service := k8s.Items(object(t, small().things(named), "Cluster"), "spec", "managed", "services", "additional")[0]
	if k8s.Text(service, "serviceTemplate", "spec", "externalTrafficPolicy") != "Local" || k8s.At(service, "serviceTemplate", "spec", "allocateLoadBalancerNodePorts") != false {
		t.Error("the Service hides the address of a client, or has a port on the nodes")
	}
}

// The quota of a namespace has room for every pod that the grant allows, with the
// backup plugin beside it, and never less than what is there.
func TestQuota(t *testing.T) {
	hard := func(room grant) k8s.Object {
		return k8s.Map(object(t, spaceThings("n", room), "ResourceQuota"), "spec", "hard")
	}
	number := func(v any, unit string) int {
		n, err := strconv.Atoi(strings.TrimSuffix(v.(string), unit))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Two databases of three instances with 1 processor and 1 GiB each fill this.
	q := hard(grant{2, 6, 6144, 60})
	if cpu, memory := number(q["requests.cpu"], "m"), number(q["requests.memory"], "Mi"); cpu < 6*(1000+sidecarCPU) || memory < 6*(1024+sidecarMemory) || cpu > 6*(1000+sidecarCPU) || q["requests.storage"] != "60Gi" || q["persistentvolumeclaims"] != "6" || q["services.loadbalancers"] != "2" || q["services.nodeports"] != "0" {
		t.Errorf("the quota is %v", q)
	}
	if got := (grant{0, 0, 0, 1000}).more(grant{2, 6, 6144, 60}); got != (grant{2, 6, 6144, 1000}) {
		t.Errorf("a lowered grant leaves %v", got)
	}
}
