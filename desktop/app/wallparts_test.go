package app

import (
	"net/url"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestFirewallParts(t *testing.T) {
	w, _, pve, _ := ada(t)
	const groups, sets = "/cluster/firewall/groups", "/cluster/firewall/ipset"
	rules := []any{
		map[string]any{"pos": 0, "type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "443", "digest": "g1"},
		map[string]any{"pos": 1, "type": "in", "action": "ACCEPT", "enable": 1, "proto": "tcp", "dport": "80", "digest": "g1"},
	}
	line := func(rest string) map[string]any {
		return map[string]any{"n": 1, "t": "0 6 PVEFW-HOST-IN " + time.Now().Add(-time.Minute).Format("02/Jan/2006:15:04:05 -0700") + " " + rest}
	}
	for call, answer := range map[string]any{
		"GET " + groups:                 []any{map[string]any{"group": "webservers", "comment": "Sites", "digest": "x"}},
		"GET " + groups + "/webservers": rules,
		"POST " + groups:                nil, "PUT " + groups + "/webservers/0": nil, "POST " + groups + "/webservers": nil, "DELETE " + groups + "/webservers": nil,
		"DELETE " + groups + "/webservers/1": harness.PVEReply(func(url.Values) any { rules = rules[:1]; pve.Answer("GET "+groups+"/webservers", rules); return nil }),
		"DELETE " + groups + "/webservers/0": harness.PVEReply(func(url.Values) any { pve.Answer("GET "+groups+"/webservers", []any{}); return nil }),
		"GET " + sets:                        []any{map[string]any{"name": "office", "comment": "Desks"}},
		"GET " + sets + "/office":            []any{map[string]any{"cidr": "10.0.0.0/24"}, map[string]any{"cidr": "10.0.0.9", "nomatch": 1, "comment": "printer"}},
		"POST " + sets + "/office":           nil, "DELETE " + sets + "/office": nil, "DELETE " + sets + "/office/10.0.0.0%2F24": nil, "DELETE " + sets + "/office/10.0.0.0/24": nil, "DELETE " + sets + "/office/10.0.0.9": nil,
		"GET /cluster/firewall/aliases":  []any{map[string]any{"name": "gateway", "cidr": "10.0.0.1"}},
		"POST /cluster/firewall/aliases": nil, "PUT /cluster/firewall/aliases/gateway": nil, "DELETE /cluster/firewall/aliases/gateway": nil,
		"GET /nodes/pve1/qemu/100/firewall/rules":  []any{map[string]any{"pos": 0, "type": "group", "action": "webservers", "enable": 1}},
		"GET /nodes/pve2/lxc/200/firewall/rules":   []any{},
		"GET /nodes/pve2/lxc/200/firewall/options": map[string]any{"enable": 1},
		"GET /nodes/pve2/lxc/200/config":           map[string]any{"hostname": "dns", "net0": "name=eth0,bridge=vmbr0,firewall=1"},
		"GET /nodes/pve1/firewall/log":             []any{line("DROP: IN=vmbr0 OUT= SRC=192.0.2.7 DST=10.0.0.5 PROTO=TCP SPT=5555 DPT=22"), line("policy DROP: IN=vmbr0 OUT= SRC=192.0.2.8 DST=10.0.0.5 PROTO=UDP SPT=53 DPT=53")},
		"GET /nodes/pve2/firewall/log":             []any{},
	} {
		pve.Answer(call, answer)
	}
	w.click("Firewall")
	w.until("in drop, out accept", true)
	w.click("Settings")
	w.until("Settings of the firewall", true)
	w.choose("Coming in", "info")
	w.picture("firewall-settings")
	pve.Calls()
	w.click("Save")
	w.until("The firewall is changed", true)
	sentOnce(t, pve, `"log_level_in":["info"]`)

	w.click("Groups")
	w.until("Sites", true)
	w.until("web", true)
	w.click("webservers")
	w.until("tcp port 443", true)
	w.picture("firewall-groups")
	w.click("Rule 1")
	w.click("Skip it")
	w.until("The rule is changed", true)
	sentOnce(t, pve, `"body":{"digest":["g1"],"enable":["0"]}`)
	w.click("New rule")
	w.until("Write to the log", true)
	w.until("Security group", false)
	w.fill("Protocol", "udp")
	w.fill("Port", "53")
	w.choose("Write to the log", "warning")
	w.picture("firewall-rule")
	w.click("Save")
	w.until("The rule is added at the end", true)
	sentOnce(t, pve, `"log":["warning"]`, `"pos":["2"]`)
	w.click("Delete the group")
	w.until("Its 2 rules go with it.", true)
	w.fill("Type its name to go on", "webservers")
	w.click("Delete it")
	w.until("“webservers” is deleted", true)
	sentOnce(t, pve, `"method":"DELETE","path":"/api2/json/cluster/firewall/groups/webservers/1","query":{"digest":["g1"]}`, `groups/webservers/0","query":{"digest":["g1"]}`, `"method":"DELETE","path":"/api2/json/cluster/firewall/groups/webservers","query"`)
	w.click("New group")
	w.fill("Name", "mail")
	w.click("Add it")
	w.until("“mail” is added", true)

	w.click("Address sets")
	w.until("Desks", true)
	w.click("office")
	w.until("printer", true)
	w.picture("firewall-sets")
	w.click("Add an address")
	w.fill("Address", "192.0.2.0/24")
	w.click("Leave it out of a larger network in this set")
	pve.Calls()
	w.click("Add it")
	w.until("192.0.2.0/24 is added", true)
	sentOnce(t, pve, `"cidr":["192.0.2.0/24"],"nomatch":["1"]`)
	w.click("10.0.0.9")
	w.click("Take out")
	w.until("Take 10.0.0.9 out of “office”?", true)
	w.click("Go on")
	w.until("10.0.0.9 is taken out", true)
	w.click("Delete the set")
	w.until("Its 2 addresses go with it.", true)
	w.fill("Type its name to go on", "office")
	w.click("Delete it")
	w.until("“office” is deleted", true)

	w.click("Aliases")
	w.until("10.0.0.1", true)
	w.click("gateway")
	w.click("Change")
	w.overwrite("Address or network", "10.0.0.254")
	pve.Calls()
	w.click("Save")
	w.until("“gateway” is saved", true)
	sentOnce(t, pve, `"cidr":["10.0.0.254"]`)

	w.click("Filtered guests")
	w.until("dns", true)
	w.until("Looking at every guest", false)
	w.click("web")
	w.picture("firewall-guests")
	w.click("Turn on")
	w.until("Turn the firewall of “web” on?", true)
	pve.Calls()
	w.click("Go on")
	w.until("The firewall of “web” is on", true)
	sentOnce(t, pve, `"enable":["1"]`, `firewall=1`)

	w.click("Rules")
	w.click("Log")
	w.until("192.0.2.7 port 5555", true)
	w.until("no rule named it", true)
	w.picture("firewall-log")
	w.fill("Search the log", "192.0.2.8")
	w.until("192.0.2.7 port 5555", false)
	w.click("1 day")
	w.click("Close")
	if u := w.Untracked(); len(u) > 0 {
		t.Errorf("read once: %v", u)
	}
}
