package nodes

import (
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func notes(r *request) error {
	config, err := fetch[Row](r, proxmox.Request{Path: r.at("/config")})
	if err != nil {
		return err
	}
	return r.data(map[string]any{"notes": or(config["description"], ""), "digest": or(config["digest"], nil)})
}

func writeNotes(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	_, err = r.send(http.MethodPut, r.at("/config"), proxmox.Form{{"description", text(or(in["notes"], ""))}})
	return succeed(r.Call, err)
}

var interfaceOrder = map[any]int{"OVSBridge": 1, "bond": 2, "eth": 3, "vlan": 4}

func system(r *request) error {
	section, out := r.R.URL.Query().Get("section"), map[string]any{}
	wants := func(name string) bool { return section == "" || section == "all" || section == name }
	table := func(path string, fields ...string) []Row {
		found, _ := r.get(r.at(path))
		out := []Row{}
		for _, row := range rows(found) {
			out = append(out, pick(row, fields...))
		}
		return out
	}
	object := func(path string, fields ...string) any {
		found, _ := r.get(r.at(path))
		if row, ok := found.(Row); ok {
			return pick(row, fields...)
		}
		return nil
	}
	if wants("network") {
		cards := table("/network", "iface", "type", "active", "autostart", "method", "method6", "address", "netmask", "gateway", "address6", "netmask6", "gateway6", "cidr",
			"bridge_ports", "bridge_stp", "bridge_fd", "bridge_vlan_aware", "bond_mode", "bond_primary", "bond_xmit_hash_policy", "slaves", "vlan_id=vlan-id", "vlan_raw_device=vlan-raw-device", "mtu", "comments", "families")
		// Linux bridges come last, after a mistake in Node.
		place := func(card Row) int {
			if n := interfaceOrder[card["type"]]; n != 0 {
				return n
			}
			return 5
		}
		slices.SortStableFunc(cards, func(a, b Row) int { return place(a) - place(b) })
		out["network"] = cards
	}
	if wants("certificates") {
		out["certificates"] = table("/certificates/info", "filename", "fingerprint", "issuer", "subject", "notBefore=notbefore", "notAfter=notafter", "san", "pem", "publicKeyBits=public-key-bits", "publicKeyType=public-key-type")
	}
	if wants("dns") {
		out["dns"] = object("/dns", "search", "dns1", "dns2", "dns3")
	}
	if wants("hosts") {
		out["hosts"] = object("/hosts", "data", "digest")
	}
	if wants("options") {
		out["options"] = object("/config", "acme", "acmedomain0", "acmedomain1", "description", "startall_onboot_delay=startall-onboot-delay", "wakeonlan")
	}
	if wants("time") {
		out["time"] = object("/time", "timezone", "localtime", "time")
		if section == "time" {
			zones, _ := r.get(r.at("/time/timezones"))
			out["timezones"] = list(zones)
		}
	}
	return r.data(out)
}

func changeSystem(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	if !loose.Truthy(in["section"]) || !loose.Truthy(in["data"]) {
		return api.Refuse(http.StatusBadRequest, "section and data are required")
	}
	values, _ := in["data"].(Row)
	form := proxmox.Form{}
	filled := func(names ...string) {
		for _, name := range names {
			if loose.Truthy(values[name]) {
				form.Add(name, text(values[name]))
			}
		}
	}
	var path string
	switch in["section"] {
	case "dns":
		path = "/dns"
		filled("search", "dns1", "dns2", "dns3")
	case "hosts":
		path = "/hosts"
		filled("data", "digest")
	case "time":
		path = "/time"
		filled("timezone")
	case "options":
		path = "/config"
		for _, name := range []string{"description", "wakeonlan", "startall-onboot-delay"} {
			if v, ok := values[name]; ok {
				form.Add(name, text(v))
			}
		}
	default:
		return api.Refuse(http.StatusBadRequest, "Invalid section")
	}
	_, err = r.send(http.MethodPut, r.at(path), form)
	return succeed(r.Call, err)
}

func interfaces(r *request) error {
	found, err := r.get(r.at("/network"))
	if err != nil {
		return err
	}
	return r.data(or(found, []any{}))
}

func addInterface(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	form := proxmox.Form{{"iface", field(in, "iface")}, {"type", field(in, "type")}}
	for _, name := range []string{"address", "netmask", "gateway", "address6", "netmask6", "gateway6", "cidr", "cidr6", "autostart", "mtu", "comments",
		"bridge_ports", "bridge_stp", "bridge_fd", "bridge_vlan_aware", "bond_mode", "bond_primary", "bond-xmit-hash-policy", "slaves",
		"vlan-id", "vlan-raw-device", "ovs_bridge", "ovs_options", "ovs_tag", "ovs_bonds", "ovs_ports"} {
		if in.Has(name) && in[name] != "" {
			form.Add(name, text(in[name]))
		}
	}
	_, err = r.send(http.MethodPost, r.at("/network"), form)
	return succeed(r.Call, err)
}

// networkAction applies the changes that wait on the node with PUT, and drops
// them with DELETE.
func networkAction(method string) func(*request) error {
	return func(r *request) error {
		_, err := r.send(method, r.at("/network"), nil)
		return succeed(r.Call, err)
	}
}

func (r *request) card() string { return r.at("/network/" + proxmox.Escape(r.Param("iface"))) }

func readInterface(r *request) error {
	found, err := r.get(r.card())
	if err != nil {
		return err
	}
	return r.data(found)
}

func deleteInterface(r *request) error {
	_, err := r.send(http.MethodDelete, r.card(), nil)
	return succeed(r.Call, err)
}

func changeInterface(r *request) error {
	in, err := body(r.Call)
	if err != nil {
		return err
	}
	kind, isText := in["type"].(string)
	if in["type"] != nil && !isText {
		return api.Refuse(http.StatusInternalServerError, "The type of an interface must be a text")
	}
	form := proxmox.Form{{"type", field(in, "type")}}
	// An address with a prefix goes in one field.
	for _, v := range []string{"", "6"} {
		if address := in.String("address" + v); strings.Contains(address, "/") {
			in["cidr"+v] = address
			delete(in, "address"+v)
			delete(in, "netmask"+v)
		}
	}
	flag := func(v any) string {
		if loose.Truthy(v) {
			return "1"
		}
		return "0"
	}
	if in.Has("autostart") {
		form.Add("autostart", flag(in["autostart"]))
	}
	fields := []string{"address", "netmask", "gateway", "address6", "netmask6", "gateway6", "cidr", "cidr6", "mtu", "comments"}
	switch kind {
	case "bridge", "OVSBridge":
		fields = append(fields, "bridge_ports", "bridge_vlan_aware")
	case "bond", "OVSBond":
		fields = append(fields, "bond_mode", "bond-primary", "bond_xmit_hash_policy", "slaves")
	case "vlan", "OVSIntPort":
		fields = append(fields, "vlan-id", "vlan-raw-device")
	}
	if strings.HasPrefix(kind, "OVS") {
		fields = append(fields, "ovs_bridge", "ovs_options", "ovs_tag", "ovs_bonds", "ovs_ports")
	}
	for _, name := range fields {
		switch v := in[name]; {
		case !in.Has(name) || v == "":
		case name == "bridge_vlan_aware":
			form.Add(name, flag(v))
		default:
			form.Add(name, text(v))
		}
	}
	_, err = r.send(http.MethodPut, r.card(), form)
	return succeed(r.Call, err)
}
