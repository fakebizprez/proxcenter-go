package lab

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// ask makes a call and returns the whole answer.
func ask(t *testing.T, c *Cluster, method, path string, form url.Values) (int, obj) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, c.URL+"/api2/json"+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "PVEAPIToken="+Token)
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // its own server
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out obj
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, out
}

// The network changes only when somebody applies it, and what waits is shown as
// Proxmox shows it.
func TestStagedNetwork(t *testing.T) {
	c := New(t, "pve1", nil)
	c.AddNode("pve2")
	want := func(what, path string, data any) {
		t.Helper()
		status, got := ask(t, c, "GET", path, nil)
		raw, _ := json.Marshal(data)
		var plain any
		_ = json.Unmarshal(raw, &plain)
		if status != 200 || !reflect.DeepEqual(got["data"], plain) {
			t.Errorf("%s: %d %v, want %v", what, status, got["data"], plain)
		}
	}
	do := func(status int, method, path, form string) obj {
		t.Helper()
		fields, _ := url.ParseQuery(form)
		got, answer := ask(t, c, method, path, fields)
		if got != status {
			t.Errorf("%s %s: %d %v", method, path, got, answer)
		}
		return answer
	}
	const zones, vnets = "/cluster/sdn/zones", "/cluster/sdn/vnets"

	do(200, "POST", zones, "zone=lab&type=vxlan&peers=10.0.0.1&mtu=1400")
	do(500, "POST", zones, "zone=lab&type=vxlan&peers=10.0.0.1")
	do(200, "POST", vnets, "vnet=web&zone=lab&tag=10&type=vnet")
	do(200, "POST", vnets+"/web/subnets", "subnet=10.1.0.0/24&gateway=10.1.0.1&type=subnet")
	want("a new zone", zones+"?pending=1", []obj{{"zone": "lab", "type": "vxlan", "state": "new", "pending": obj{"peers": "10.0.0.1", "mtu": "1400"}}})
	want("a new network", vnets+"?pending=1", []obj{{"vnet": "web", "type": "vnet", "state": "new", "pending": obj{"zone": "lab", "tag": "10"}}})
	want("a new subnet", vnets+"/web/subnets?pending=1", []obj{{"id": "lab-10.1.0.0-24", "subnet": "lab-10.1.0.0-24", "cidr": "10.1.0.0/24", "type": "subnet", "vnet": "web", "state": "new", "pending": obj{"gateway": "10.1.0.1"}}})
	want("without its state", zones, []obj{{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400"}})
	want("nothing runs", zones+"?running=1", []obj{})

	// The firewall of a network can be switched once the network runs.
	do(400, "PUT", vnets+"/web/firewall/options", "enable=1")
	task, _ := do(200, "PUT", "/cluster/sdn", "")["data"].(string)
	if !strings.HasPrefix(task, "UPID:pve1:") {
		t.Errorf("the task is %q", task)
	}
	want("applied", zones+"?pending=1", []obj{{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400"}})
	want("it runs", vnets+"?running=1", []obj{{"vnet": "web", "type": "vnet", "zone": "lab", "tag": "10"}})
	if c.Walled("web") {
		t.Error("a refused switch of a firewall counts")
	}
	do(200, "PUT", vnets+"/web/firewall/options", "enable=1")
	if !c.Walled("web") {
		t.Error("the firewall is not on")
	}
	do(200, "PUT", vnets+"/web/firewall/options", "enable=0")
	if c.Walled("web") {
		t.Error("the firewall is not off")
	}

	do(200, "PUT", zones+"/lab", "peers=10.0.0.1,10.0.0.2&delete=mtu")
	want("changed", zones+"?pending=1", []obj{{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400", "state": "changed", "pending": obj{"peers": "10.0.0.1,10.0.0.2", "mtu": "deleted"}}})
	want("one zone", zones+"/lab?pending=1", obj{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400", "state": "changed", "pending": obj{"peers": "10.0.0.1,10.0.0.2", "mtu": "deleted"}})
	do(200, "PUT", zones+"/lab", "peers=10.0.0.1&mtu=1400")
	want("changed back", zones+"?pending=1", []obj{{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400"}})

	// Proxmox gives an EVPN zone an address of its own, and another one when it is
	// made again.
	do(200, "POST", "/cluster/sdn/controllers", "controller=ec0&type=evpn&asn=65000")
	mac := func() any {
		t.Helper()
		do(200, "POST", zones, "zone=ev&type=evpn&controller=ec0")
		_, staged := c.Net("zones")
		do(200, "DELETE", zones+"/ev", "")
		return staged["ev"]["mac"]
	}
	if one, two := mac(), mac(); one == nil || one == two {
		t.Errorf("the addresses of an EVPN zone: %v and %v", one, two)
	}
	do(200, "DELETE", "/cluster/sdn/controllers/ec0", "")

	do(500, "DELETE", zones+"/lab", "")
	do(400, "DELETE", vnets+"/web", "")
	do(200, "DELETE", vnets+"/web/subnets/lab-10.1.0.0-24", "")
	do(200, "DELETE", vnets+"/web", "")
	do(400, "DELETE", vnets+"/web", "")
	want("deleted", vnets+"?pending=1", []obj{{"vnet": "web", "type": "vnet", "zone": "lab", "tag": "10", "state": "deleted", "pending": obj{}}})
	want("its subnets", vnets+"/web/subnets?pending=1", []obj{{"id": "lab-10.1.0.0-24", "subnet": "lab-10.1.0.0-24", "cidr": "10.1.0.0/24", "type": "subnet", "vnet": "web", "gateway": "10.1.0.1", "state": "deleted", "pending": obj{}}})
	do(400, "GET", vnets+"/nope/subnets", "")

	// What somebody else puts aside.
	c.Stage("fabrics", "f1", obj{"id": "f1", "protocol": "ospf"})
	c.Stage("nodes", "f1_pve1", obj{"fabric_id": "f1", "node_id": "pve1", "protocol": "ospf"})
	c.Stage("prefix-lists", "pl", obj{"id": "pl", "entries": []any{"action=permit"}})
	c.Stage("route-maps", "rm_10", obj{"route-map-id": "rm", "order": 10, "action": "permit"})
	c.Stage("controllers", "ec1", obj{"type": "evpn", "asn": 65000})
	want("fabrics", "/cluster/sdn/fabrics/all?pending=1", obj{"fabrics": []obj{{"state": "new", "pending": obj{"id": "f1", "protocol": "ospf"}}}, "nodes": []obj{{"state": "new", "pending": obj{"fabric_id": "f1", "node_id": "pve1", "protocol": "ospf"}}}})
	want("prefix lists", "/cluster/sdn/prefix-lists?pending=1", []obj{{"id": "pl", "state": "new"}})
	want("prefix lists in full", "/cluster/sdn/prefix-lists?pending=1&verbose=1", []obj{{"state": "new", "pending": obj{"id": "pl", "entries": []any{"action=permit"}}}})
	want("route maps", "/cluster/sdn/route-maps/entries?pending=1", []obj{{"state": "new", "pending": obj{"route-map-id": "rm", "order": 10, "action": "permit"}}})
	want("controllers", "/cluster/sdn/controllers?pending=1", []obj{{"controller": "ec1", "type": "evpn", "state": "new", "pending": obj{"asn": 65000}}})
	c.Settle()
	c.Stage("zones", "lab", obj{"nodes": "pve1"})
	want("changed by hand", zones+"?pending=1", []obj{{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400", "state": "changed", "pending": obj{"nodes": "pve1"}}})
	c.Stage("zones", "lab", nil)
	want("deleted by hand", zones+"?pending=1", []obj{{"zone": "lab", "type": "vxlan", "peers": "10.0.0.1", "mtu": "1400", "state": "deleted", "pending": obj{}}})
	c.Lacks("prefix-lists")
	do(501, "GET", "/cluster/sdn/prefix-lists?pending=1", "")
	do(501, "GET", "/cluster/sdn/nonsense", "")

	// The cards of a node.
	changes := func(node string) string {
		t.Helper()
		_, answer := ask(t, c, "GET", "/nodes/"+node+"/network", nil)
		text, _ := answer["changes"].(string)
		return text
	}
	if changes("pve1") != "" {
		t.Error("a node has changes nobody made")
	}
	c.Cards("pve2", "+auto vmbr7")
	if !strings.Contains(changes("pve2"), "+auto vmbr7") || changes("pve1") != "" {
		t.Errorf("the changes of the nodes: %q and %q", changes("pve1"), changes("pve2"))
	}
	do(200, "POST", "/nodes/pve1/network", "iface=eno1.7&type=vlan&cidr=10.7.0.1/24")
	if !strings.Contains(changes("pve1"), "eno1.7") {
		t.Errorf("a card that was made does not wait: %q", changes("pve1"))
	}
	do(200, "PUT", "/nodes/pve1/network", "")
	if changes("pve1") != "" || !strings.Contains(changes("pve2"), "vmbr7") {
		t.Error("one node loaded the network of another")
	}
	do(200, "PUT", "/cluster/sdn", "")
	if changes("pve2") != "" {
		t.Error("applying does not load the network of the nodes")
	}
	want("nothing is left", zones+"?pending=1", []obj{})
	if running, staged := c.Net("zones"); len(running)+len(staged) != 0 {
		t.Errorf("zones: %v and %v", running, staged)
	}
}
