package sdn

import (
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

func vnetPath(name string) string { return "/cluster/sdn/vnets/" + proxmox.Escape(name) }

func vnets(r *request) error {
	rows, err := get[[]Row](r, "/cluster/sdn/vnets?pending=1")
	if err != nil {
		return err
	}
	if r.own != nil {
		return r.data(http.StatusOK, Row{"vnets": r.ownVNets(rows)})
	}
	byNet, err := r.managedVNets()
	if err != nil {
		return err
	}
	byZone, err := r.managedZones()
	if err != nil {
		return err
	}
	for _, v := range rows {
		zone := v["zone"]
		if changes, ok := v["pending"].(Row); ok && zone == nil {
			zone = changes["zone"]
		}
		name, _ := v["vnet"].(string)
		inside, _ := zone.(string)
		by, ok := byNet[name]
		if !ok {
			by, ok = byZone[inside]
		}
		if ok {
			v["managedBy"] = by
		}
	}
	return r.data(http.StatusOK, Row{"vnets": some(rows)})
}

var (
	aliasText = regexp.MustCompile(`^[\w ()*+,\-./:;<=>?@\[\]^]{0,256}$`)
	anyVNet   = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]{0,31}$`) // as Proxmox allows them, however made
	subnetID  = regexp.MustCompile(`^[a-z][a-z0-9]{0,7}-[0-9a-fA-F.:]+-\d{1,3}$`)
	dnsLabel  = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	rangeEnds = regexp.MustCompile(`[\n,;]+`)
)

func vnetID(v any) (string, error) {
	s, _ := v.(string)
	if s = strings.TrimSpace(s); !sdnID.MatchString(s) {
		return "", bad("VNet ID: 2 to 8 lowercase letters or digits, starting with a letter.")
	}
	return s, nil
}

// trimmed returns a field as a text without space around it.
func trimmed(v any) string { return strings.TrimSpace(loose.Text(v)) }

// on reports whether a switch is set, in the forms the page sends.
func on(v any) bool { return v == true || v == float64(1) || v == "1" }

// vnetForm checks the wishes for a network. The type of its zone says what the
// tag means: a VLAN, a VNI or nothing.
func vnetForm(o loose.Object, create bool, zoneType string) (proxmox.Form, error) {
	f := &form{create: create}
	if create {
		id, err := vnetID(o["vnet"])
		if err != nil {
			return nil, err
		}
		zone := strings.TrimSpace(o.String("zone"))
		if !sdnID.MatchString(zone) {
			return nil, bad("Zone: select the zone of the VNet.")
		}
		f.Add("vnet", id)
		f.Add("zone", zone)
	}
	alias := trimmed(o["alias"])
	if !aliasText.MatchString(alias) {
		return nil, bad("Alias: up to 256 letters, digits, spaces and common punctuation.")
	}
	f.set("alias", alias)

	highest, meaning := 0, ""
	switch zoneType {
	case "vlan", "qinq":
		highest, meaning = 4094, "VLAN id"
	case "vxlan", "evpn":
		highest, meaning = vdc.MaxVNI, "VNI"
	}
	if highest > 0 {
		tag, ok := loose.Whole(o["tag"])
		if blank(o["tag"]) || !ok || tag < 1 || tag > highest {
			return nil, bad(fmt.Sprintf("Tag: the %s of the VNet, between 1 and %d.", meaning, highest))
		}
		f.Add("tag", strconv.Itoa(tag))
	} else if !blank(o["tag"]) {
		return nil, bad("Tag: a VNet of a Simple zone carries no tag.")
	}
	aware := ""
	if on(o["vlanaware"]) {
		if aware = "1"; zoneType == "evpn" {
			return nil, bad("VLAN aware: not available on an EVPN zone.")
		}
	}
	f.set("vlanaware", aware)
	return f.done(), nil
}

func addVNet(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	id, err := vnetID(o["vnet"])
	if err != nil {
		return err
	}
	owners, err := r.managedVNets()
	if err != nil {
		return err
	}
	if by, ok := owners[id]; ok {
		return managed(elsewhere(by, "VNet", id))
	}
	zone := strings.TrimSpace(o.String("zone"))
	if err := r.openZone(zone); err != nil {
		return err
	}
	kind, err := r.zoneType(zone)
	if err != nil {
		return err
	}
	form, err := vnetForm(o, true, kind)
	if err != nil {
		return err
	}
	if err := r.send("POST", "/cluster/sdn/vnets", form); err != nil {
		return err
	}
	return r.data(http.StatusCreated, Row{"vnet": id})
}

func changeVNet(r *request) error {
	id, err := vnetID(r.Param("vnet"))
	if err != nil {
		return err
	}
	kind, err := r.writable(id, false)
	if err != nil {
		return err
	}
	o, err := r.body()
	if err != nil {
		return err
	}
	form, err := vnetForm(o, false, kind)
	if err != nil {
		return err
	}
	if err := r.send("PUT", vnetPath(id), form); err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"vnet": id})
}

func deleteVNet(r *request) error {
	id, err := vnetID(r.Param("vnet"))
	if err != nil {
		return err
	}
	if _, err := r.writable(id, true); err != nil {
		return err
	}
	if err := r.send("DELETE", vnetPath(id), nil); err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"vnet": id})
}

// addressRange is a part of a subnet that Proxmox hands out by DHCP.
type addressRange struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// wantedRanges reads "first-last" or an object with start and end.
func wantedRanges(v any, network netip.Prefix) ([]addressRange, error) {
	items, isList := v.([]any)
	if !isList && !blank(v) {
		for _, s := range rangeEnds.Split(loose.Text(v), -1) {
			items = append(items, s)
		}
	}
	var out []addressRange
	for _, item := range items {
		var one addressRange
		if o, ok := item.(Row); ok {
			one = addressRange{trimmed(o["start"]), trimmed(o["end"])}
		} else if text := trimmed(item); text != "" {
			first, last, ok := strings.Cut(text, "-")
			if !ok || strings.Contains(last, "-") {
				return nil, bad(fmt.Sprintf(`DHCP range "%s": write it as first-last address.`, text))
			}
			one = addressRange{strings.TrimSpace(first), strings.TrimSpace(last)}
		}
		if one == (addressRange{}) {
			continue
		}
		if !vdc.Inside(one.Start, network) || !vdc.Inside(one.End, network) {
			return nil, bad(fmt.Sprintf(`DHCP range "%s-%s": both addresses must be inside %s.`, one.Start, one.End, network))
		}
		out = append(out, one)
	}
	return out, nil
}

// readRanges reads the ranges Proxmox lists.
func readRanges(v any) []addressRange {
	out := []addressRange{}
	items, _ := v.([]any)
	for _, item := range items {
		fields, ok := item.(Row)
		if !ok {
			fields = Row{}
			for part := range strings.SplitSeq(loose.Text(item), ",") {
				if key, value, ok := strings.Cut(part, "="); ok {
					fields[strings.TrimSpace(key)] = strings.TrimSpace(value)
				}
			}
		}
		one := addressRange{loose.Text(fields["start-address"]), loose.Text(fields["end-address"])}
		if one.Start != "" && one.End != "" {
			out = append(out, one)
		}
	}
	return out
}

func dnsName(s string) bool {
	for label := range strings.SplitSeq(s, ".") {
		if !dnsLabel.MatchString(label) {
			return false
		}
	}
	return len(s) <= 253
}

// subnetForm checks the wishes for a subnet, whose network never changes.
func subnetForm(o loose.Object, create bool, cidr any) (proxmox.Form, string, error) {
	network, ok := vdc.CIDR(loose.Text(cidr))
	if !ok {
		return nil, "", bad("CIDR: a network such as 10.20.0.0/24.")
	}
	f := &form{create: create}
	if create {
		f.Add("type", "subnet")
		f.Add("subnet", network.String())
	}
	gateway := trimmed(o["gateway"])
	if gateway != "" && !vdc.Inside(gateway, network) {
		return nil, "", bad("Gateway: an address inside " + network.String() + ".")
	}
	f.set("gateway", gateway)
	snat := ""
	if on(o["snat"]) {
		if snat = "1"; gateway == "" {
			return nil, "", bad("SNAT needs a gateway.")
		}
	}
	f.set("snat", snat)
	ranges, err := wantedRanges(o["dhcpRanges"], network)
	if err != nil {
		return nil, "", err
	}
	for _, one := range ranges {
		f.Add("dhcp-range", "start-address="+one.Start+",end-address="+one.End)
	}
	if len(ranges) == 0 {
		f.set("dhcp-range", "")
	}
	prefix := trimmed(o["dnszoneprefix"])
	if prefix != "" && !dnsName(prefix) {
		return nil, "", bad("DNS zone prefix: a domain name such as tenant.example.")
	}
	f.set("dnszoneprefix", prefix)
	return f.done(), network.String(), nil
}

func subnets(r *request) error {
	id, err := vnetID(r.Param("vnet"))
	if err != nil {
		return err
	}
	rows, err := get[[]Row](r, vnetPath(id)+"/subnets?pending=1")
	if err != nil {
		return err
	}
	out := []Row{}
	for _, row := range rows {
		s := staged(row)
		view := Row{"gateway": s["gateway"], "snat": truth(s["snat"]), "dhcpRanges": readRanges(s["dhcp-range"]), "dnszoneprefix": s["dnszoneprefix"], "state": row["state"]}
		if v := s["subnet"]; v != nil {
			view["subnet"] = v
		} else if v, ok := s["id"]; ok {
			view["subnet"] = v
		}
		if v, ok := s["cidr"]; ok {
			view["cidr"] = v
		}
		out = append(out, view)
	}
	return r.data(http.StatusOK, Row{"subnets": out})
}

func addSubnet(r *request) error {
	id, err := vnetID(r.Param("vnet"))
	if err != nil {
		return err
	}
	if _, err := r.writable(id, false); err != nil {
		return err
	}
	o, err := r.body()
	if err != nil {
		return err
	}
	form, cidr, err := subnetForm(o, true, o["cidr"])
	if err != nil {
		return err
	}
	if err := r.send("POST", vnetPath(id)+"/subnets", form); err != nil {
		return err
	}
	return r.data(http.StatusCreated, Row{"vnet": id, "cidr": cidr})
}

// subnet returns the network and the subnet in the path, when they may be
// changed here.
func (r *request) subnet() (vnet, id, path string, err error) {
	if vnet, err = vnetID(r.Param("vnet")); err != nil {
		return "", "", "", err
	}
	if id = strings.TrimSpace(r.Param("subnet")); !subnetID.MatchString(id) {
		return "", "", "", bad("Not a subnet id.")
	}
	_, err = r.writable(vnet, false)
	return vnet, id, vnetPath(vnet) + "/subnets/" + proxmox.Escape(id), err
}

func changeSubnet(r *request) error {
	vnet, id, path, err := r.subnet()
	if err != nil {
		return err
	}
	now, err := get[Row](r, path+"?pending=1")
	if err != nil {
		return err
	}
	o, err := r.body()
	if err != nil {
		return err
	}
	cidr := now["cidr"]
	if changes, ok := now["pending"].(Row); ok && cidr == nil {
		cidr = changes["cidr"]
	}
	form, _, err := subnetForm(o, false, cidr)
	if err != nil {
		return err
	}
	if err := r.send("PUT", path, form); err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"vnet": vnet, "subnet": id})
}

func deleteSubnet(r *request) error {
	vnet, id, path, err := r.subnet()
	if err != nil {
		return err
	}
	if err := r.send("DELETE", path, nil); err != nil {
		return err
	}
	return r.data(http.StatusOK, Row{"vnet": vnet, "subnet": id})
}
