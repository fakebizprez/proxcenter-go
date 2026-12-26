package portal

import (
	"cmp"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/portal/ui"
)

// A network has at most one subnet, which is chosen when it is made. Its address in
// the portal has its id, because a name can come back with another network.
func init() {
	const (
		all    = "/api/v1/vdcs/{id}/vnets"
		one    = all + "/{vnet}"
		shared = "/api/v1/vdcs/{id}/evpn-networks"
	)
	look := []string{"GET " + all, "GET " + shared}
	add(area{path: "networks", title: "Networks", menu: network, order: 10, needs: "sdn.vnet.view", wide: true, pages: []page{
		{show: networks, asks: look},
		{at: "{vdc}/new", show: askNetwork, send: makeNetwork, asks: append([]string{"POST " + all}, look...)},
		{at: "{vdc}/{network}", show: oneNetwork, asks: append([]string{"GET " + one + "/ipam", "GET " + one + "/ipam/next-free"}, look...)},
		{at: "{vdc}/{network}/change", show: askNetworkChange, send: changeNetwork, asks: append([]string{"PUT " + one}, look...)},
		{at: "{vdc}/{network}/places", show: askPlaces, send: placeNetwork, asks: append([]string{"PUT " + shared + "/{networkId}"}, look...)},
		{at: "{vdc}/{network}/delete", show: askNetworkGone, send: deleteNetwork, asks: append([]string{"DELETE " + one}, look...)},
	}, words: map[string]words{"IN_USE": {}}})
}

// vnet is a network as one virtual datacenter has it.
type vnet struct {
	ID          string
	Name        string `json:"displayName"`
	Inside      string `json:"pveName"` // its name in the cluster
	Description string
	Type        string // vxlan, vlan or evpn
	Tag         int
	Bridge      string
	Subnet      *struct {
		CIDR, Gateway string
		NameServers   []string `json:"dnsServers"`
		HandsOut      bool     `json:"ipamEnabled"` // ProxCenter chooses the addresses
	}
	// Spans is there when the same network is in several virtual datacenters.
	Spans *struct {
		ID     string
		Shared bool // the tenant made it, and not the provider
	} `json:"tenantNetwork"`
	Usage struct{ Used, Usable int } `json:"ipamUsage"`
	Made  time.Time                  `json:"createdAt"`

	// Where it is, when it is a shared one.
	in     []place
	hidden []string // ids of others, which are switched off
	lost   *problem // nobody could look
}

// netChange is the answer to a change of a network. NotApplied says that a cluster has
// it written down and does not use it yet, see docs/network-guard.md.
type netChange struct {
	Data       vnet
	NotApplied bool
}

// netDone is done for a network. A change that waits must not look as if it was there.
func (v *visit) netDone(c netChange, to, said, more string) templ.Component {
	if !c.NotApplied {
		return v.done(to, said, more)
	}
	v.note(ui.Note{Kind: ui.Care, Title: "This is written down, but the cluster does not use it yet.", Text: "It waits until the network of the cluster can be changed. Ask the provider when that is."})
	return v.goTo(to)
}

// place is a virtual datacenter by its name.
type place struct{ ID, Name string }

func namesOf(places []place) (out []string) {
	for _, p := range places {
		out = append(out, p.Name)
	}
	return out
}

// vlanRange is what the provider gives of a bridge.
type vlanRange struct {
	Bridge     string
	RangeStart int
	RangeEnd   int
}

func (n vnet) ofProvider() bool { return n.Spans != nil && !n.Spans.Shared }
func (n vnet) shared() bool     { return n.Spans != nil && n.Spans.Shared }

func (n vnet) at(v *visit, more ...string) string {
	return address(append([]string{"networks", v.vdc.ID, n.ID}, more...)...)
}

// where says who else is on it.
func (n vnet) where(v *visit) string {
	switch {
	case n.ofProvider():
		return "Made by the provider"
	case len(n.in)+len(n.hidden) > 1:
		return "In " + n.places()
	case n.Type == "vlan":
		return "On a VLAN of the provider (" + n.Bridge + ", " + strconv.Itoa(n.Tag) + ")"
	}
	return "Only in " + v.vdc.Name
}

// switchedOff stands for a virtual datacenter that is in no list.
const switchedOff = "one that is switched off"

// places are the names of all the places where a shared network is.
func (n vnet) places() string { return listed(withHidden(namesOf(n.in), n.hidden)) }

func withHidden(names, hidden []string) []string {
	switch n := len(hidden); n {
	case 0:
		return names
	case 1:
		return append(names, switchedOff)
	default:
		return append(names, strconv.Itoa(n)+" that are switched off")
	}
}

func (n vnet) addresses() templ.Component {
	switch {
	case n.Subnet == nil:
		return nil
	case !n.Subnet.HandsOut:
		return ui.Text("Not chosen here")
	}
	return ui.Text(strconv.Itoa(n.Usage.Used) + " of " + strconv.Itoa(n.Usage.Usable))
}

// sharedNets are the networks that a tenant has in several virtual datacenters, and
// the places where it can have them.
type sharedNets struct {
	Places   []place `json:"vdcs"`
	Networks []struct {
		ID     string
		Places []string `json:"vdcIds"`
	}
}

// vnets returns the networks of the open virtual datacenter, and where all of them
// could be. noZone is why that is not known. The networks are there all the same.
func (v *visit) vnets() (list []vnet, zone sharedNets, no, noZone *problem) {
	var (
		all  data[[]vnet]
		wide data[sharedNets]
	)
	atOnce(
		func() { all, no = ask[data[[]vnet]](v, get("/api/v1/vdcs/", v.vdc.ID, "/vnets")) },
		func() {
			if v.vdc.SharedZone != "" {
				wide, noZone = ask[data[sharedNets]](v, get("/api/v1/vdcs/", v.vdc.ID, "/evpn-networks"))
			}
		},
	)
	for i, n := range all.Data {
		if n.shared() {
			all.Data[i].lost = noZone
		}
		for _, s := range wide.Data.Networks {
			if n.Spans == nil || s.ID != n.Spans.ID {
				continue
			}
			for _, id := range s.Places {
				if !slices.ContainsFunc(wide.Data.Places, func(p place) bool { return p.ID == id }) {
					all.Data[i].hidden = append(all.Data[i].hidden, id)
				}
			}
			for _, p := range wide.Data.Places {
				if slices.Contains(s.Places, p.ID) {
					all.Data[i].in = append(all.Data[i].in, p)
				}
			}
		}
	}
	return all.Data, wide.Data, no, noZone
}

// vnet returns the network that a page is about.
func (v *visit) vnet() (vnet, sharedNets, *problem) {
	list, zone, no, _ := v.vnets()
	if no != nil {
		return vnet{}, zone, no
	}
	if i := slices.IndexFunc(list, func(n vnet) bool { return n.ID == v.param("network") }); i >= 0 {
		return list[i], zone, nil
	}
	return vnet{}, zone, v.gone()
}

// changeable is vnet for a page that changes it.
func (v *visit) changeable(right string) (vnet, sharedNets, *problem) {
	if !v.mayWide(right) {
		return vnet{}, sharedNets{}, v.lacks(right)
	}
	n, zone, no := v.vnet()
	if no == nil && n.ofProvider() {
		no = &problem{status: http.StatusForbidden, say: "The provider made this network and takes care of it.", do: "Ask the provider to change it.", link: ui.Link{Word: n.Name, To: n.at(v)}}
	}
	return n, zone, no
}

// movable is changeable for a page that has to know where the network is.
func (v *visit) movable(right string) (vnet, sharedNets, *problem) {
	n, zone, no := v.changeable(right)
	return n, zone, cmp.Or(no, n.lost)
}

// toNetwork is the name of a network that a machine is in. It leads to its page when
// there is one, which is not so for those that the provider shares.
func (v *visit) toNetwork(key string) templ.Component {
	i := slices.IndexFunc(v.vdc.Networks, func(n vdcNetwork) bool { return n.Key == key })
	if i < 0 || !v.mayWide("sdn.vnet.view") {
		return ui.Text(v.vdc.network(key))
	}
	return ui.Name(address("networks", v.vdc.ID, v.vdc.Networks[i].ID), v.vdc.Networks[i].Name, "")
}

func networks(v *visit) templ.Component {
	list, _, no, _ := v.vnets()
	if no != nil {
		return v.failed(no)
	}
	return networksPage(v, list)
}

// allowed counts what is there, with the limit when there is one.
func allowed(n int, most *float64, one string) string {
	if most == nil {
		return count(n, one)
	}
	return strconv.Itoa(n) + " of " + count(*most, one)
}

// lease is an address that ProxCenter gave to a machine.
type lease struct {
	IP, MAC, Hostname string
	Number            int       `json:"vmid"`
	Since             time.Time `json:"createdAt"`
	// Machine is there when it is one of the open virtual datacenter.
	Machine *struct{ Name, Status, Type string } `json:"vm"`
}

// leases are all addresses that a network has given. Unread says that nobody knows which
// of the machines are there.
type leases struct {
	Allocations []lease
	Unread      bool `json:"guestsUnread"`
}

func (a lease) name() string {
	switch {
	case a.Machine != nil:
		return a.Machine.Name
	case a.Hostname != "":
		return a.Hostname
	case a.Number != 0:
		return "Machine " + strconv.Itoa(a.Number)
	}
	return "Reserved"
}

func oneNetwork(v *visit) templ.Component {
	n, _, no := v.vnet()
	if no != nil {
		return v.failed(no)
	}
	v.title = n.Name
	if n.Subnet == nil || !n.Subnet.HandsOut {
		return networkPage(v, n, leases{}, nil, nil)
	}
	var (
		given     data[leases]
		next      data[struct{ IP string }]
		noLeases  *problem
		noAddress *problem
		free      templ.Component
	)
	atOnce(
		func() {
			given, noLeases = ask[data[leases]](v, get("/api/v1/vdcs/", v.vdc.ID, "/vnets/", n.ID, "/ipam"))
		},
		func() {
			next, noAddress = ask[data[struct{ IP string }]](v, get("/api/v1/vdcs/", v.vdc.ID, "/vnets/", n.ID, "/ipam/next-free"))
		},
	)
	switch {
	case noAddress == nil:
		free = ui.Mono(next.Data.IP)
	case noAddress.status == http.StatusConflict:
		free = ui.Text("None. The subnet is full.")
	default:
		free = ui.Unknown()
	}
	return networkPage(v, n, given.Data, noLeases, free)
}

// maxName is the most that a route takes as the name of a network.
const maxName = 20

// networkSentences are what the routes for networks say, by its field.
var networkSentences = []reading{
	{like: regexp.MustCompile(`already exists (in this vDC|for this tenant|in vDC)|VNI already exists`), fields: []string{"displayName"}, say: "There is a network of this name already."},
	{like: regexp.MustCompile(`Invalid VNet name|invalid name`), fields: []string{"displayName"}, say: "Use 1 to 20 small letters, digits and dashes, beginning with a letter."},
	{like: regexp.MustCompile(`displayName required`), fields: []string{"displayName"}, say: "Give it a name."},
	{like: regexp.MustCompile(`(?i)invalid CIDR`), fields: []string{"cidr"}, say: "This is no subnet.", do: "Write it like 10.42.0.0/24."},
	{like: regexp.MustCompile(`(?i)gateway "[^"]*" is not a usable host`), fields: []string{"gateway"}, say: "This is no address in the subnet that a machine can have.", do: "Mostly it is the first one, such as 10.42.0.1."},
	{like: regexp.MustCompile(`cidr and subnet.gateway are required`), fields: []string{"gateway"}, say: "A subnet needs a gateway too, and a gateway its subnet."},
	{like: regexp.MustCompile(`define the subnet`), fields: []string{"cidr"}, say: "The provider connects this network to the internet, so it needs a subnet and a gateway."},
	{like: regexp.MustCompile(`Quota exceeded on vDC "([^"]*)"`), say: "There are as many networks in $1 as there may be.", do: "Delete one there, or ask the provider for more."},
	{like: regexp.MustCompile(`Quota exceeded`), say: "You have as many networks as you may have here.", do: "Delete one, or ask the provider for more."},
	{like: regexp.MustCompile(`No free VLAN tag`), say: "All VLANs of the provider are in use."},
	{like: regexp.MustCompile(`^Cannot (choose a number|tell whether the network)`), say: "Not possible at the moment, because a cluster does not answer.", do: "Try again later."},
	{like: regexp.MustCompile(`must stay on at least one vDC`), fields: []string{"vdcIds"}, say: "It has to stay in one of them.", do: "To be rid of it, delete it."},
	{like: regexp.MustCompile(`: 1 guest NIC\(s\) still use "[^"]*" on vDC "([^"]*)"`), say: "1 network card of a machine in $1 is still on it.", do: "Take it off or delete the machine first."},
	{like: regexp.MustCompile(`: (\d+) guest NIC\(s\) still use "[^"]*" on vDC "([^"]*)"`), say: "$1 network cards of machines in $2 are still on it.", do: "Take them off or delete the machines first."},
	{like: regexp.MustCompile(`in use by 1 NIC`), say: "1 network card of a machine is still on it.", do: "Take it off or delete the machine first."},
	{like: regexp.MustCompile(`in use by (\d+) NIC`), say: "$1 network cards of machines are still on it.", do: "Take them off or delete the machines first."},
}

// notMade words a refused change of a network.
func (v *visit) notMade(no *problem) *problem { return no.read(networkSentences).lost(v.back()) }

// kinds are the ways in which a new network can be connected.
func (v *visit) kinds() (out []ui.Choice) {
	if v.vdc.Zone != "" || v.vdc.SharedZone != "" {
		out = append(out, ui.Choice{Value: "own", Word: "Only between your machines", Under: "The usual choice. Nobody else reaches it.", Chosen: true})
	}
	ranges := map[string][]string{}
	var bridges []string
	for _, r := range v.vdc.VLANs {
		if ranges[r.Bridge] == nil {
			bridges = append(bridges, r.Bridge)
		}
		ranges[r.Bridge] = append(ranges[r.Bridge], strconv.Itoa(r.RangeStart)+" to "+strconv.Itoa(r.RangeEnd))
	}
	for _, bridge := range bridges {
		out = append(out, ui.Choice{Value: "vlan " + bridge, Word: "On a VLAN of the provider", Under: "It leads to what the provider has connected to " + bridge + ". It gets the next free number of " + listed(ranges[bridge]) + ".", Chosen: len(out) == 0})
	}
	return out
}

func askNetwork(v *visit) templ.Component {
	const right = "sdn.vnet.create"
	if !v.mayWide(right) {
		return v.failed(v.lacks(right))
	}
	_, zone, no, noZone := v.vnets()
	if no := cmp.Or(no, noZone); no != nil {
		return v.failed(no)
	}
	v.title = "New network"
	return newNetworkPage(v, v.kinds(), slices.DeleteFunc(zone.Places, func(p place) bool { return p.ID == v.vdc.ID }))
}

// nameServers reads the field for them. The route takes any text for one, so here
// is the only place that finds a mistake.
func (v *visit) nameServers() ([]string, *problem) {
	list := strings.FieldsFunc(v.typed("dnsServers"), func(r rune) bool { return r == ',' || r == ';' || r <= ' ' })
	for _, s := range list {
		if ip, err := netip.ParseAddr(s); err != nil || ip.Zone() != "" {
			return nil, wrongField("dnsServers", "“"+s+"” is no address. Write them like 10.20.0.2, 1.1.1.1.")
		}
	}
	return append([]string{}, list...), nil
}

func makeNetwork(v *visit) templ.Component {
	servers, no := v.nameServers()
	if no != nil {
		return v.again(no)
	}
	type subnet struct {
		CIDR        string   `json:"cidr"`
		Gateway     string   `json:"gateway"`
		NameServers []string `json:"dnsServers"`
	}
	wish := struct {
		Name        string   `json:"displayName"`
		Description string   `json:"description"`
		Type        string   `json:"type"`
		Bridge      string   `json:"bridge,omitempty"`
		Places      []string `json:"vdcIds,omitempty"`
		Subnet      *subnet  `json:"subnet,omitempty"`
		External    bool     `json:"externalAddressing"`
	}{Name: v.typed("displayName"), Description: v.typed("description"), Type: "vxlan", External: v.typed("handsOut") == ""}
	bridge, isVLAN := strings.CutPrefix(v.typed("kind"), "vlan ")
	also := v.chosen("also")
	switch {
	case isVLAN && len(also) > 0:
		return v.again(wrongField("also", "One on a VLAN of the provider is only in "+v.vdc.Name+"."))
	case isVLAN:
		wish.Type, wish.Bridge = "vlan", bridge
	case len(also) > 0, v.vdc.Zone == "":
		wish.Type, wish.Places = "evpn", append([]string{v.vdc.ID}, also...)
	}
	s := subnet{strings.TrimSpace(v.typed("cidr")), strings.TrimSpace(v.typed("gateway")), servers}
	if s.CIDR != "" || s.Gateway != "" || len(servers) > 0 {
		wish.Subnet = &s
	}
	made, no := ask[netChange](v, post("/api/v1/vdcs/", v.vdc.ID, "/vnets").with(wish))
	if no != nil {
		return v.again(v.notMade(no))
	}
	return v.netDone(made, made.Data.at(v), "The network "+made.Data.Name+" is there.", "You can choose it for machines now.")
}

func askNetworkChange(v *visit) templ.Component {
	n, _, no := v.changeable("sdn.vnet.edit")
	if no != nil {
		return v.failed(no)
	}
	v.title = "Change " + n.Name
	return networkChangePage(v, n)
}

func changeNetwork(v *visit) templ.Component {
	n, _, no := v.changeable("sdn.vnet.edit")
	if no != nil {
		return v.failed(no)
	}
	wish := map[string]any{"description": v.typed("description")}
	if n.Subnet != nil {
		servers, no := v.nameServers()
		if no != nil {
			return v.again(no)
		}
		wish["subnet"] = map[string]any{"dnsServers": servers}
	}
	made, no := ask[netChange](v, put("/api/v1/vdcs/", v.vdc.ID, "/vnets/", n.ID).with(wish))
	if no != nil {
		return v.again(v.notMade(no))
	}
	return v.netDone(made, n.at(v), n.Name+" is changed.", "")
}

func askPlaces(v *visit) templ.Component {
	n, zone, no := v.movable("sdn.vnet.edit")
	if no != nil {
		return v.failed(no)
	}
	if !n.shared() {
		return v.goTo(n.at(v))
	}
	v.title = "Where " + n.Name + " is"
	return placesPage(v, n, zone.Places)
}

func placeNetwork(v *visit) templ.Component {
	n, zone, no := v.movable("sdn.vnet.edit")
	if no != nil {
		return v.failed(no)
	}
	if !n.shared() {
		return v.goTo(n.at(v))
	}
	// Where nobody can look, it stays.
	wanted := slices.Concat(v.chosen("vdcIds"), n.hidden)
	made, no := ask[netChange](v, put("/api/v1/vdcs/", v.vdc.ID, "/evpn-networks/", n.Spans.ID).with(map[string][]string{"vdcIds": wanted}))
	if no != nil {
		return v.again(v.notMade(no))
	}
	in := withHidden(namesOf(slices.DeleteFunc(zone.Places, func(p place) bool { return !slices.Contains(wanted, p.ID) })), n.hidden)
	said, to := "It is in "+listed(in)+" now.", n.at(v)
	if len(in) == 1 {
		said = "It is only in " + in[0] + " now."
	}
	if !slices.Contains(wanted, v.vdc.ID) {
		to, said = v.area.address(), n.Name+": "+said
	}
	return v.netDone(made, to, said, "")
}

func askNetworkGone(v *visit) templ.Component {
	n, _, no := v.movable("sdn.vnet.delete")
	if no != nil {
		return v.failed(no)
	}
	v.title, _ = n.removal(v)
	return networkGonePage(v, n)
}

// others are the places besides this one where a shared network is.
func (n vnet) others(v *visit) []string {
	return withHidden(namesOf(slices.DeleteFunc(slices.Clone(n.in), func(p place) bool { return p.ID == v.vdc.ID })), n.hidden)
}

// goes is what a deletion takes. A network that is in other places too only goes from
// this one.
func (n vnet) goes(v *visit) (out ui.Changes) {
	if others := n.others(v); len(others) > 0 {
		return ui.Changes{
			{Is: ui.Text("Machines in " + v.vdc.Name + " cannot use it any more."), Sign: ui.Goes},
			{Is: ui.Text("It stays in " + listed(others) + ", with its subnet and its addresses.")},
		}
	}
	if out = append(out, ui.Change{Is: ui.Text("The network " + n.Name + " goes."), Sign: ui.Goes}); n.Subnet != nil {
		out = append(out, ui.Change{Is: templ.Join(ui.Text("Its subnet goes too: "), ui.Mono(n.Subnet.CIDR)), Sign: ui.Goes})
	}
	return out
}

// removal is how the button that leads to a deletion is called, and the one that does
// it.
func (n vnet) removal(v *visit) (lead, do string) {
	if len(n.others(v)) > 0 {
		return "Take " + n.Name + " out of " + v.vdc.Name, "Take it out"
	}
	return "Delete " + n.Name, "Delete " + n.Name
}

func deleteNetwork(v *visit) templ.Component {
	n, _, no := v.movable("sdn.vnet.delete")
	if no != nil {
		return v.failed(no)
	}
	if !v.named(n.Name) {
		return askNetworkGone(v)
	}
	made, no := ask[netChange](v, del("/api/v1/vdcs/", v.vdc.ID, "/vnets/", n.ID))
	if no != nil {
		return v.again(v.notMade(no))
	}
	if others := n.others(v); len(others) > 0 {
		return v.netDone(made, v.area.address(), n.Name+" is not in "+v.vdc.Name+" any more.", "It stays in "+listed(others)+".")
	}
	return v.netDone(made, v.area.address(), "The network "+n.Name+" is deleted.", "")
}
